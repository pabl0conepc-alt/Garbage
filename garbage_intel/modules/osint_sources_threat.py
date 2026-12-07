"""Threat intel e feeds — conectores OSINT de indicadores de ameaça.

Cobre URLhaus, ThreatFox, MalwareBazaar, Feodo Tracker, SSLBL, YARAify,
PhishTank, OpenPhish, FishFish, Spamhaus DROP, SANS ISC / DShield,
AlienVault OTX, CIRCL hashlookup, Malpedia, Ransomwatch, HudsonRock,
Kaspersky OpenTIP, Google Safe Browsing, VirusTotal, AbuseIPDB e
Intelligence X.

Limitação LGPD: este módulo só consulta fontes públicas de indicadores
de ameaça — IPs, domínios, hashes, URLs e certificados — e nunca trata
dado pessoal além do estritamente necessário para confirmar exposição:
as funções de HudsonRock e Intelligence X devolvem só a confirmação de
que um e-mail, domínio ou indicador aparece em registros de infostealer
ou vazamento, sem entregar senhas, credenciais ou conteúdo de vazamento.
Nada de doxxing, nada de dado restrito e nada que burle autenticação.
Chaves de API são lidas só de variáveis de ambiente e nunca fixadas no
código. O download de amostra do MalwareBazaar só acontece com
autorização explícita do operador (``allow_download=True``) e com limite
de tamanho. O Ransomwatch foi arquivado em 2025: os dados servidos aqui
são o arquivo público congelado em junho de 2025, útil como histórico,
não como feed ao vivo.
"""

from __future__ import annotations

import base64
import csv
import io
import ipaddress
import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError, NetworkPolicyError

FETCH: Callable[..., FetchResult] = net.fetch

# ---------------------------------------------------------------------------
# Constantes

_USER_AGENT_DSHIELD = "garbage-intel"
_MAX_TEXT_BYTES = 2_000_000
_MAX_FEED_BYTES = 4_000_000
_MAX_BULK_BYTES = 32_000_000
_MAX_SAMPLE_BYTES = 1_000_000
_MAX_URLS_SAFE_BROWSING = 500
_MAX_HASHES_BULK = 100
_MAX_FEED_ENTRIES = 10_000
_MAX_CSV_ROWS = 5_000

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

_ABUSECH_HOSTS = {
    "urlhaus": "urlhaus-api.abuse.ch",
    "threatfox": "threatfox-api.abuse.ch",
    "malwarebazaar": "mb-api.abuse.ch",
    "yaraify": "yaraify-api.abuse.ch",
}


# ---------------------------------------------------------------------------
# Validação de entrada local (levanta ValidationError)


def _require_text(value: Any, label: str) -> str:
    """Exige texto não vazio e devolve a versão sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} vazio ou inválido")
    return value.strip()


def _validate_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Valida um endereço IP (v4 ou v6)."""
    text = _require_text(value, "endereço IP")
    try:
        return ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValidationError(f"endereço IP inválido: {value!r}") from exc


def _validate_domain(value: Any) -> str:
    """Valida um domínio e devolve em minúsculas."""
    text = _require_text(value, "domínio").lower()
    if not _DOMAIN_RE.match(text):
        raise ValidationError(f"domínio inválido: {value!r}")
    return text


def _validate_url(value: Any) -> str:
    """Valida uma URL http(s) e devolve o texto sem espaços nas bordas."""
    text = _require_text(value, "URL")
    parsed = urlsplit(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValidationError(f"URL inválida: {value!r}")
    return text


def _validate_hash(value: Any, lengths: tuple[int, ...] = (32, 40, 64)) -> str:
    """Valida um hash hexadecimal (MD5, SHA-1 ou SHA-256 por padrão)."""
    text = _require_text(value, "hash").lower()
    if len(text) not in lengths or not _HEX_RE.match(text):
        raise ValidationError(
            f"hash inválido: {value!r} (esperado hexadecimal MD5, SHA-1 ou SHA-256)"
        )
    return text


def _validate_email(value: Any) -> str:
    """Valida um e-mail e devolve em minúsculas."""
    text = _require_text(value, "e-mail").lower()
    if not _EMAIL_RE.match(text):
        raise ValidationError(f"e-mail inválido: {value!r}")
    return text


def _validate_limit(value: Any, label: str, maximum: int, default: int) -> int:
    """Valida um limite inteiro positivo dentro do máximo permitido."""
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(f"{label} precisa ser um inteiro positivo")
    if value > maximum:
        raise ValidationError(f"{label} excede o máximo de {maximum}")
    return value


def _validate_search_id(value: Any) -> str:
    """Valida um identificador de busca (ex.: o id de uma busca IntelX)."""
    text = _require_text(value, "identificador de busca")
    if len(text) > 128 or any(ch.isspace() for ch in text):
        raise ValidationError(f"identificador de busca inválido: {value!r}")
    return text


# ---------------------------------------------------------------------------
# Respostas padronizadas e HTTP


def _fail(
    source: str,
    error: str,
    *,
    rate_limited: bool = False,
    retry_after: int | None = None,
    status: int | None = None,
) -> dict[str, Any]:
    """Monta o retorno de erro: ``ok`` False e o motivo, sem exceção."""
    payload: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if rate_limited:
        payload["rate_limited"] = True
    if retry_after is not None:
        payload["retry_after"] = retry_after
    if status is not None:
        payload["http_status"] = status
    return payload


def _success(source: str, result: FetchResult | None, **data: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso, incluindo o rate limit quando informado."""
    payload: dict[str, Any] = {"source": source, "ok": True}
    payload.update(data)
    if result is not None:
        remaining = result.headers.get("x-ratelimit-remaining")
        reset = result.headers.get("x-ratelimit-reset")
        if remaining is not None:
            payload["rate_limit_remaining"] = remaining
        if reset is not None:
            payload["rate_limit_reset"] = reset
    return payload


def _parse_retry_after(headers: dict[str, str]) -> int | None:
    """Lê ``Retry-After`` em segundos; datas HTTP devolvem ``None``."""
    raw = headers.get("retry-after")
    if raw is None:
        return None
    raw = raw.strip()
    if raw.isdigit():
        return int(raw)
    return None


def _resolve_fetcher(
    fetcher: Callable[..., FetchResult] | None,
) -> Callable[..., FetchResult]:
    """Usa o fetcher passado ou o FETCH do módulo (mockável nos testes)."""
    return fetcher if fetcher is not None else FETCH


def _call(
    source: str,
    url: str,
    *,
    hosts: tuple[str, ...],
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
    max_bytes: int = _MAX_TEXT_BYTES,
    allow_http: bool = False,
    not_found_ok: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Faz uma chamada HTTP e devolve ``(resultado, None)`` ou ``(None, erro)``.

    Erro remoto nunca levanta exceção: HTTP 429/401/403/404/5xx, JSON
    inválido e falha de rede viram dict com ``ok`` False. Quando a fonte
    devolve 429, o ``Retry-After`` (em segundos) vai no retorno para o
    operador aguardar antes de tentar de novo — a função não dorme.
    """
    fetch = _resolve_fetcher(fetcher)
    try:
        result = fetch(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=hosts,
            timeout=timeout,
            max_bytes=max_bytes,
            allow_http=allow_http,
        )
    except (NetworkError, NetworkPolicyError) as exc:
        return None, _fail(source, f"erro de rede ao consultar {source}: {exc}")
    if result.status == 429:
        retry_after = _parse_retry_after(result.headers)
        return None, _fail(
            source,
            "limite de requisições atingido (HTTP 429); aguarde antes de tentar de novo",
            rate_limited=True,
            retry_after=retry_after,
            status=429,
        )
    if result.status == 404:
        if not_found_ok:
            return None, None
        return None, _fail(source, "recurso não encontrado (HTTP 404)", status=404)
    if result.status == 401:
        return None, _fail(
            source, "não autorizado (HTTP 401); confira a chave de API", status=401
        )
    if result.status == 403:
        return None, _fail(
            source, "acesso negado (HTTP 403); confira a chave de API", status=403
        )
    if result.status >= 400:
        return None, _fail(
            source, f"a fonte respondeu HTTP {result.status}", status=result.status
        )
    return result, None


def _json_body(
    result: FetchResult, source: str
) -> tuple[Any, dict[str, Any] | None]:
    """Decodifica o corpo JSON ou devolve o erro padronizado."""
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _fail(source, "a fonte devolveu JSON inválido")


def _text_body(result: FetchResult, source: str) -> tuple[str, dict[str, Any] | None]:
    """Decodifica o corpo como texto ou devolve o erro padronizado."""
    try:
        return result.body.decode("utf-8"), None
    except UnicodeDecodeError:
        return "", _fail(source, "a fonte devolveu texto inválido")


def _api_key(env_name: str, source: str) -> tuple[str | None, dict[str, Any] | None]:
    """Lê a chave de API da variável de ambiente (nunca fixa no código)."""
    key = os.environ.get(env_name)
    if not key:
        return None, _fail(
            source,
            f"chave de API ausente: defina a variável de ambiente {env_name}",
        )
    return key, None


def _as_list(value: Any) -> list[Any]:
    """Normaliza lista, dict de valores ou escalar em lista."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return list(value.values())
    if value is None:
        return []
    return [value]


def _abusech_post(
    source: str,
    path: str,
    payload: dict[str, Any],
    *,
    fetcher: Callable[..., FetchResult] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """POST JSON autenticado numa API abuse.ch (uma chave cobre as quatro).

    Devolve ``(dados, None)`` ou ``(None, erro)``. O ``query_status``
    ``no_results`` não é erro: vira ``{"query_status": "no_results"}``
    para o chamador tratar como busca sem achado.
    """
    host = _ABUSECH_HOSTS[source]
    key, err = _api_key("ABUSECH_API_KEY", source)
    if err is not None:
        return None, err
    result, err = _call(
        source,
        f"https://{host}{path}",
        hosts=(host,),
        method="POST",
        headers={"Content-Type": "application/json", "Auth-Key": key},
        body=json.dumps(payload).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return None, err
    assert result is not None
    data, err = _json_body(result, source)
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, _fail(source, "a fonte devolveu uma resposta inesperada")
    return data, None


def _check_query_status(source: str, data: dict[str, Any]) -> dict[str, Any] | None:
    """Valida o ``query_status`` do abuse.ch; ``None`` quando está ok."""
    status = data.get("query_status")
    if status in ("ok", "no_results"):
        return None
    return _fail(source, f"a fonte respondeu query_status={status!r}")


# ---------------------------------------------------------------------------
# URLhaus — URLs maliciosas e payloads (chave grátis ABUSECH_API_KEY)


def urlhaus_lookup_url(
    url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta uma URL no URLhaus (maliciosa, com ameaça e payload)."""
    target = _validate_url(url)
    data, err = _abusech_post(
        "urlhaus", "/v1/url/", {"url": target}, fetcher=fetcher
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("urlhaus", data)
    if status_err is not None:
        return status_err
    if data.get("query_status") == "no_results":
        return _success("urlhaus", None, found=False, url=target, threat=None)
    return _success(
        "urlhaus",
        None,
        found=True,
        url=target,
        threat=data.get("threat"),
        date_added=data.get("date_added"),
        url_status=data.get("url_status"),
        reporter=data.get("reporter"),
        payloads=data.get("payloads") or [],
        tags=data.get("tags") or [],
    )


def urlhaus_lookup_host(
    host: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Lista as URLs maliciosas de um host (domínio ou IP) no URLhaus."""
    target = _require_text(host, "host")
    data, err = _abusech_post(
        "urlhaus", "/v1/host/", {"host": target}, fetcher=fetcher
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("urlhaus", data)
    if status_err is not None:
        return status_err
    if data.get("query_status") == "no_results":
        return _success("urlhaus", None, found=False, host=target, urls=[])
    return _success(
        "urlhaus",
        None,
        found=True,
        host=target,
        first_seen=data.get("firstseen"),
        last_seen=data.get("lastseen"),
        url_count=data.get("url_count"),
        urls=data.get("urls") or [],
    )


def urlhaus_lookup_payload(
    file_hash: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta um hash de payload (MD5 ou SHA-256) no URLhaus."""
    digest = _validate_hash(file_hash, (32, 64))
    key = "md5_hash" if len(digest) == 32 else "sha256_hash"
    data, err = _abusech_post(
        "urlhaus", "/v1/payload/", {key: digest}, fetcher=fetcher
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("urlhaus", data)
    if status_err is not None:
        return status_err
    if data.get("query_status") == "no_results":
        return _success("urlhaus", None, found=False, hash=digest, urls=[])
    return _success(
        "urlhaus",
        None,
        found=True,
        hash=digest,
        first_seen=data.get("firstseen"),
        last_seen=data.get("lastseen"),
        file_type=data.get("file_type"),
        file_size=data.get("file_size"),
        signature=data.get("signature"),
        urls=data.get("urls") or [],
    )


def urlhaus_recent_urls(
    limit: int = 100, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Baixa o feed público recente de URLs maliciosas do URLhaus.

    O feed é texto puro, uma URL por linha; linhas de comentário (``#``)
    são ignoradas. Não exige chave.
    """
    count = _validate_limit(limit, "limit", _MAX_FEED_ENTRIES, 100)
    result, err = _call(
        "urlhaus",
        "https://urlhaus.abuse.ch/downloads/text/",
        hosts=("urlhaus.abuse.ch",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "urlhaus")
    if err is not None:
        return err
    urls: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        urls.append(line)
        if len(urls) >= count:
            break
    return _success("urlhaus", result, urls=urls, count=len(urls))


# ---------------------------------------------------------------------------
# ThreatFox — IOCs com contexto (chave grátis ABUSECH_API_KEY)


def threatfox_search_ioc(
    ioc: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca um IOC (IP, domínio, hash ou URL) no ThreatFox, com contexto."""
    term = _require_text(ioc, "IOC")
    data, err = _abusech_post(
        "threatfox", "/v1/", {"query": "search_ioc", "search_term": term},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("threatfox", data)
    if status_err is not None:
        return status_err
    if data.get("query_status") == "no_results":
        return _success("threatfox", None, found=False, ioc=term, data=[])
    return _success(
        "threatfox", None, found=True, ioc=term, data=data.get("data") or []
    )


def threatfox_search_iocs_by_tag(
    tag: str, limit: int = 100, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Lista IOCs do ThreatFox associados a uma tag (ex.: família de malware)."""
    term = _require_text(tag, "tag")
    count = _validate_limit(limit, "limit", 1000, 100)
    data, err = _abusech_post(
        "threatfox",
        "/v1/",
        {"query": "search_iocs_by_tag", "search_term": term},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("threatfox", data)
    if status_err is not None:
        return status_err
    entries = data.get("data") or []
    if not isinstance(entries, list):
        entries = [entries]
    return _success(
        "threatfox",
        None,
        found=bool(entries),
        tag=term,
        iocs=entries[:count],
        count=min(len(entries), count),
    )


def threatfox_ioc_by_id(
    ioc_id: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca um IOC do ThreatFox pelo id numérico dele."""
    term = _require_text(ioc_id, "id do IOC")
    if not term.isdigit():
        raise ValidationError(f"id do IOC inválido: {ioc_id!r} (esperado número)")
    data, err = _abusech_post(
        "threatfox", "/v1/", {"query": "get_ioc", "search_term": term},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("threatfox", data)
    if status_err is not None:
        return status_err
    if data.get("query_status") == "no_results":
        return _success("threatfox", None, found=False, ioc_id=term, data=[])
    return _success(
        "threatfox", None, found=True, ioc_id=term, data=data.get("data") or []
    )


# ---------------------------------------------------------------------------
# MalwareBazaar — amostras e hashes (chave grátis ABUSECH_API_KEY)


def malwarebazaar_lookup_hash(
    file_hash: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta um hash de amostra (MD5, SHA-1 ou SHA-256) no MalwareBazaar."""
    digest = _validate_hash(file_hash, (32, 40, 64))
    data, err = _abusech_post(
        "malwarebazaar", "/api/v1/", {"query": "get_info", "hash": digest},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("malwarebazaar", data)
    if status_err is not None:
        return status_err
    if data.get("query_status") == "no_results":
        return _success("malwarebazaar", None, found=False, hash=digest, data=[])
    return _success(
        "malwarebazaar", None, found=True, hash=digest, data=data.get("data") or []
    )


def malwarebazaar_search_tag(
    tag: str, limit: int = 100, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Lista amostras do MalwareBazaar associadas a uma tag."""
    term = _require_text(tag, "tag")
    count = _validate_limit(limit, "limit", 1000, 100)
    data, err = _abusech_post(
        "malwarebazaar", "/api/v1/", {"query": "get_taginfo", "tag": term},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("malwarebazaar", data)
    if status_err is not None:
        return status_err
    entries = data.get("data") or []
    if not isinstance(entries, list):
        entries = [entries]
    return _success(
        "malwarebazaar",
        None,
        found=bool(entries),
        tag=term,
        samples=entries[:count],
        count=min(len(entries), count),
    )


def malwarebazaar_download_sample(
    sha256: str,
    *,
    allow_download: bool = False,
    max_bytes: int = _MAX_SAMPLE_BYTES,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa uma amostra do MalwareBazaar (ZIP com senha ``infected``).

    Nunca baixa automaticamente: só com ``allow_download=True`` explícito
    do operador e com limite de tamanho (padrão 1 MB). Devolve a amostra
    em base64 — nunca grave o arquivo sem analisar antes.
    """
    digest = _validate_hash(sha256, (64,))
    if not allow_download:
        raise ValidationError(
            "download de amostra desativado: passe allow_download=True para baixar"
        )
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= 10_000_000:
        raise ValidationError("max_bytes precisa ser um inteiro entre 1 e 10000000")
    key, err = _api_key("ABUSECH_API_KEY", "malwarebazaar")
    if err is not None:
        return err
    result, err = _call(
        "malwarebazaar",
        "https://mb-api.abuse.ch/api/v1/",
        hosts=("mb-api.abuse.ch",),
        method="POST",
        headers={"Content-Type": "application/json", "Auth-Key": key},
        body=json.dumps({"query": "get_file", "sha256_hash": digest}).encode("utf-8"),
        max_bytes=max_bytes,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    return _success(
        "malwarebazaar",
        result,
        sha256=digest,
        size=len(result.body),
        sample_b64=base64.b64encode(result.body).decode("ascii"),
    )


# ---------------------------------------------------------------------------
# Feodo Tracker — C2 de botnets (feeds sem chave)


def feodo_ip_blocklist(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa a blocklist JSON de C2 do Feodo Tracker (IP, porta, malware)."""
    result, err = _call(
        "feodotracker",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        hosts=("feodotracker.abuse.ch",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "feodotracker")
    if err is not None:
        return err
    entries = _as_list(data)
    cleaned: list[dict[str, Any]] = []
    for item in entries:
        if not isinstance(item, dict) or not item.get("ip_address"):
            continue
        cleaned.append(
            {
                "ip": str(item.get("ip_address")),
                "port": item.get("port"),
                "status": str(item.get("status") or ""),
                "hostname": str(item.get("hostname") or ""),
                "malware": str(item.get("malware") or ""),
                "first_seen": str(item.get("first_seen") or ""),
                "last_online": str(item.get("last_online") or ""),
            }
        )
    return _success("feodotracker", result, entries=cleaned, count=len(cleaned))


def feodo_lookup_ip(
    ip: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Verifica se um IP está na blocklist de C2 do Feodo Tracker."""
    address = _validate_ip(ip)
    blocklist = feodo_ip_blocklist(fetcher=fetcher)
    if not blocklist.get("ok"):
        return blocklist
    matches = [e for e in blocklist["entries"] if e["ip"] == str(address)]
    return _success(
        "feodotracker",
        None,
        found=bool(matches),
        ip=str(address),
        entries=matches,
    )


# ---------------------------------------------------------------------------
# SSLBL — certificados SSL/TLS maliciosos (feeds sem chave)


def _parse_sslbl_csv(text: str) -> list[dict[str, Any]]:
    """Parseia o CSV do SSLBL (firstseen, SHA1, listingdate, reason)."""
    entries: list[dict[str, Any]] = []
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if len(row) < 2 or row[0].startswith("#"):
            continue
        sha1 = row[1].strip().lower()
        if len(sha1) != 40 or not _HEX_RE.match(sha1):
            continue
        entries.append(
            {
                "sha1": sha1,
                "first_seen": row[0].strip(),
                "listing_date": row[2].strip() if len(row) > 2 else "",
                "reason": row[3].strip() if len(row) > 3 else "",
            }
        )
    return entries


def sslbl_blocklist(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa a blocklist de certificados maliciosos do SSLBL (SHA-1)."""
    result, err = _call(
        "sslbl",
        "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
        hosts=("sslbl.abuse.ch",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "sslbl")
    if err is not None:
        return err
    entries = _parse_sslbl_csv(text)
    return _success("sslbl", result, entries=entries, count=len(entries))


def sslbl_lookup_sha1(
    sha1: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Verifica se um SHA-1 de certificado está na blocklist do SSLBL."""
    digest = _validate_hash(sha1, (40,))
    blocklist = sslbl_blocklist(fetcher=fetcher)
    if not blocklist.get("ok"):
        return blocklist
    matches = [e for e in blocklist["entries"] if e["sha1"] == digest]
    return _success(
        "sslbl", None, found=bool(matches), sha1=digest, entries=matches
    )


# ---------------------------------------------------------------------------
# YARAify — regras YARA que casaram com amostras (chave ABUSECH_API_KEY)


def yaraify_lookup_hash(
    file_hash: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta um hash (MD5, SHA-1 ou SHA-256) no YARAify."""
    digest = _validate_hash(file_hash, (32, 40, 64))
    data, err = _abusech_post(
        "yaraify", "/api/v1/", {"query": "lookup_hash", "search_term": digest},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("yaraify", data)
    if status_err is not None:
        return status_err
    if data.get("query_status") == "no_results":
        return _success("yaraify", None, found=False, hash=digest, data=[])
    return _success(
        "yaraify", None, found=True, hash=digest, data=data.get("data") or []
    )


def yaraify_search_rule(
    rule: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca amostras que casaram com uma regra YARA no YARAify."""
    term = _require_text(rule, "regra YARA")
    data, err = _abusech_post(
        "yaraify", "/api/v1/", {"query": "search_yara_rule", "search_term": term},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert data is not None
    status_err = _check_query_status("yaraify", data)
    if status_err is not None:
        return status_err
    if data.get("query_status") == "no_results":
        return _success("yaraify", None, found=False, rule=term, data=[])
    return _success(
        "yaraify", None, found=True, rule=term, data=data.get("data") or []
    )


# ---------------------------------------------------------------------------
# PhishTank — URLs de phishing verificadas (sem chave)


def phishtank_check_url(
    url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta uma URL no PhishTank (phishing verificado pela comunidade)."""
    target = _validate_url(url)
    result, err = _call(
        "phishtank",
        "https://checkurl.phishtank.com/checkurl/",
        hosts=("checkurl.phishtank.com",),
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=urlencode({"url": target, "format": "json"}).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "phishtank")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("phishtank", "a fonte devolveu uma resposta inesperada")
    results = data.get("results")
    if not isinstance(results, dict):
        return _fail("phishtank", "a fonte devolveu uma resposta inesperada")
    return _success(
        "phishtank",
        result,
        url=target,
        in_database=bool(results.get("in_database")),
        verified=bool(results.get("verified")),
        is_phishing=bool(results.get("valid")),
        phish_id=results.get("phish_id"),
        verified_at=results.get("verification_time"),
    )


def phishtank_fetch_verified(
    limit: int = 1000,
    max_bytes: int = _MAX_BULK_BYTES,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Baixa o CSV bulk de phishing verificado do PhishTank.

    O arquivo é grande: o padrão baixa até 32 MB e parseia até ``limit``
    linhas. Use o retorno em ``phishtank_check_url_local`` para consultas
    locais sem bater na rede de novo.
    """
    count = _validate_limit(limit, "limit", _MAX_CSV_ROWS, 1000)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= 96_000_000:
        raise ValidationError("max_bytes precisa ser um inteiro entre 1 e 96000000")
    result, err = _call(
        "phishtank",
        "https://data.phishtank.com/data/online-valid.csv",
        hosts=("data.phishtank.com",),
        max_bytes=max_bytes,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "phishtank")
    if err is not None:
        return err
    rows: list[dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        if not isinstance(row, dict) or not row.get("url"):
            continue
        rows.append(
            {
                "phish_id": row.get("phish_id") or "",
                "url": (row.get("url") or "").strip(),
                "verified": (row.get("verified") or "").strip().lower() == "yes",
                "online": (row.get("online") or "").strip().lower() == "yes",
                "target": (row.get("target") or "").strip(),
                "submission_time": row.get("submission_time") or "",
            }
        )
        if len(rows) >= count:
            break
    return _success("phishtank", result, rows=rows, count=len(rows))


def phishtank_check_url_local(url: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Consulta uma URL contra linhas já baixadas por ``phishtank_fetch_verified``.

    Consulta local, sem rede: ``rows`` é a lista de dicionários devolvida
    por ``phishtank_fetch_verified``.
    """
    target = _validate_url(url)
    if not isinstance(rows, (list, tuple)):
        raise ValidationError("as linhas do CSV precisam ser uma lista")
    matches = [row for row in rows if isinstance(row, dict) and row.get("url") == target]
    return _success(
        "phishtank",
        None,
        url=target,
        listed=bool(matches),
        rows=matches,
    )


# ---------------------------------------------------------------------------
# OpenPhish — feed ao vivo de URLs de phishing (sem chave)


def _parse_url_feed(text: str, limit: int) -> list[str]:
    """Parseia um feed de texto com uma URL por linha."""
    urls: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        urls.append(line)
        if len(urls) >= limit:
            break
    return urls


def openphish_feed(
    limit: int = 10000, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Baixa o feed ao vivo de URLs de phishing do OpenPhish."""
    count = _validate_limit(limit, "limit", _MAX_FEED_ENTRIES, 10000)
    result, err = _call(
        "openphish",
        "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt",
        hosts=("raw.githubusercontent.com",),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "openphish")
    if err is not None:
        return err
    urls = _parse_url_feed(text, count)
    return _success("openphish", result, urls=urls, count=len(urls))


def openphish_check_url(
    url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Verifica se uma URL está no feed ao vivo do OpenPhish."""
    target = _validate_url(url)
    feed = openphish_feed(fetcher=fetcher)
    if not feed.get("ok"):
        return feed
    return _success(
        "openphish", None, url=target, listed=target in feed["urls"]
    )


# ---------------------------------------------------------------------------
# FishFish — lista JSON de domínios de phishing/scam (consulta local)


def fishfish_load_list(data: Any) -> dict[str, Any]:
    """Normaliza uma lista FishFish (JSON do operador) em entradas de domínio.

    Aceita lista de strings, lista de dicionários (``domain``/``name``/
    ``url``) ou dicionário com uma dessas chaves. Não faz rede.
    """
    if isinstance(data, dict):
        for key in ("domains", "entries", "list", "data"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            raise ValidationError(
                "o JSON da lista precisa ser uma lista ou ter a chave 'domains'"
            )
    if not isinstance(data, (list, tuple)):
        raise ValidationError("a lista FishFish precisa ser uma lista JSON")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in data:
        domain: str | None = None
        extra: dict[str, Any] = {}
        if isinstance(item, str):
            domain = item.strip().lower()
        elif isinstance(item, dict):
            for key in ("domain", "name", "url", "host"):
                value = item.get(key)
                if isinstance(value, str) and value.strip():
                    domain = value.strip().lower()
                    break
            extra = {k: v for k, v in item.items() if k not in ("domain", "name", "url", "host")}
        if not domain:
            continue
        domain = domain.removeprefix("http://").removeprefix("https://").split("/")[0]
        try:
            domain = _validate_domain(domain)
        except ValidationError:
            continue
        if domain in seen:
            continue
        seen.add(domain)
        entries.append({"domain": domain, **extra})
    return _success("fishfish", None, entries=entries, count=len(entries))


def fishfish_fetch_list(
    url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Baixa a lista FishFish da URL informada pelo operador (GitHub raw).

    A URL precisa ser do GitHub (raw ou api); o conteúdo precisa ser JSON
    no formato aceito por ``fishfish_load_list``.
    """
    target = _validate_url(url)
    host = (urlsplit(target).hostname or "").lower()
    if host not in ("raw.githubusercontent.com", "github.com"):
        raise ValidationError(
            "a URL da lista precisa ser do GitHub (raw.githubusercontent.com)"
        )
    result, err = _call(
        "fishfish",
        target,
        hosts=("raw.githubusercontent.com", "github.com"),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "fishfish")
    if err is not None:
        return err
    return fishfish_load_list(data)


def fishfish_check_domain(domain: str, entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Consulta um domínio na lista FishFish já carregada (consulta local)."""
    target = _validate_domain(domain)
    if not isinstance(entries, (list, tuple)):
        raise ValidationError("as entradas precisam ser uma lista")
    matches = [
        entry
        for entry in entries
        if isinstance(entry, dict) and entry.get("domain") == target
    ]
    return _success(
        "fishfish", None, domain=target, listed=bool(matches), entries=matches
    )


# ---------------------------------------------------------------------------
# Spamhaus DROP — redes IP de spammers (feed TXT sem chave)


def _parse_drop_feed(text: str) -> list[dict[str, Any]]:
    """Parseia um feed DROP/EDROP (``CIDR ; SBLxxxx`` por linha)."""
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        cidr = line.split(";")[0].strip()
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        entries.append({"network": str(network), "cidr": str(network)})
    return entries


def spamhaus_drop_list(
    version: str = "v4", fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Baixa o feed Spamhaus DROP (v4) ou DROPv6 com as redes de spammers."""
    if version not in ("v4", "v6"):
        raise ValidationError("version precisa ser 'v4' ou 'v6'")
    filename = "drop.txt" if version == "v4" else "dropv6.txt"
    result, err = _call(
        "spamhaus",
        f"https://www.spamhaus.org/drop/{filename}",
        hosts=("www.spamhaus.org", "spamhaus.org"),
        max_bytes=_MAX_FEED_BYTES,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    text, err = _text_body(result, "spamhaus")
    if err is not None:
        return err
    entries = _parse_drop_feed(text)
    return _success(
        "spamhaus", result, version=version, entries=entries, count=len(entries)
    )


def spamhaus_drop_check(
    ip: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Verifica se um IP está numa rede do feed Spamhaus DROP (v4 ou v6)."""
    address = _validate_ip(ip)
    feed = spamhaus_drop_list(version=f"v{address.version}", fetcher=fetcher)
    if not feed.get("ok"):
        return feed
    matches: list[dict[str, Any]] = []
    for entry in feed["entries"]:
        try:
            if address in ipaddress.ip_network(entry["network"], strict=False):
                matches.append(entry)
        except ValueError:
            continue
    return _success(
        "spamhaus", None, found=bool(matches), ip=str(address), networks=matches
    )


# ---------------------------------------------------------------------------
# SANS ISC / DShield — IPs reportados e portas atacadas (sem chave)


def dshield_ip_info(
    ip: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Relatório de um IP no SANS ISC / DShield (ataques, ASN, país)."""
    address = _validate_ip(ip)
    result, err = _call(
        "dshield",
        f"https://isc.sans.edu/api/ip/{address}?json",
        hosts=("isc.sans.edu",),
        headers={"User-Agent": _USER_AGENT_DSHIELD},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "dshield")
    if err is not None:
        return err
    info = data.get("ip") if isinstance(data, dict) else None
    if not isinstance(info, dict):
        return _fail("dshield", "a fonte devolveu uma resposta inesperada")
    return _success(
        "dshield",
        result,
        ip=str(address),
        attacks=info.get("attacks"),
        asn=info.get("asnumber"),
        asn_name=info.get("asname"),
        country=info.get("ascountry"),
        first_seen=info.get("mindate"),
        last_seen=info.get("maxdate"),
        updated=info.get("updated"),
        comment=info.get("comment"),
    )


def dshield_top_ips(
    days: int = 1, limit: int = 20, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """IPs de origem mais reportados no DShield nos últimos ``days`` dias."""
    days = _validate_limit(days, "days", 30, 1)
    count = _validate_limit(limit, "limit", 100, 20)
    result, err = _call(
        "dshield",
        f"https://isc.sans.edu/api/topips/{days}?json",
        hosts=("isc.sans.edu",),
        headers={"User-Agent": _USER_AGENT_DSHIELD},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "dshield")
    if err is not None:
        return err
    raw = data.get("topips") if isinstance(data, dict) else None
    entries: list[dict[str, Any]] = []
    for item in _as_list(raw):
        if not isinstance(item, dict) or not item.get("ip"):
            continue
        entries.append({"ip": str(item.get("ip")), "count": item.get("count")})
    return _success(
        "dshield", result, days=days, entries=entries[:count], count=len(entries[:count])
    )


def dshield_top_ports(
    limit: int = 20, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Portas mais atacadas segundo o DShield (com serviço, quando há)."""
    count = _validate_limit(limit, "limit", 100, 20)
    result, err = _call(
        "dshield",
        "https://isc.sans.edu/api/topports/?json",
        hosts=("isc.sans.edu",),
        headers={"User-Agent": _USER_AGENT_DSHIELD},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "dshield")
    if err is not None:
        return err
    raw = data.get("topports") if isinstance(data, dict) else None
    entries: list[dict[str, Any]] = []
    for item in _as_list(raw):
        if not isinstance(item, dict) or item.get("port") is None:
            continue
        entries.append(
            {
                "port": item.get("port"),
                "count": item.get("count"),
                "service": str(item.get("service") or ""),
            }
        )
    return _success(
        "dshield", result, entries=entries[:count], count=len(entries[:count])
    )


# ---------------------------------------------------------------------------
# AlienVault OTX — pulsos de TI (consultas de indicador sem chave)


_OTX_TYPES = {"IPv4", "IPv6", "domain", "hostname", "URL", "File"}


def otx_indicator(
    indicator_type: str,
    indicator: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta um indicador no OTX (pulsos, reputação e validação)."""
    kind = _require_text(indicator_type, "tipo de indicador")
    if kind not in _OTX_TYPES:
        raise ValidationError(
            f"tipo de indicador inválido: {indicator_type!r} "
            "(IPv4, IPv6, domain, hostname, URL ou File)"
        )
    if kind in ("IPv4", "IPv6"):
        value = str(_validate_ip(indicator))
    elif kind in ("domain", "hostname"):
        value = _validate_domain(indicator)
    elif kind == "URL":
        value = _validate_url(indicator)
    else:
        value = _validate_hash(indicator, (32, 40, 64))
    encoded = quote(value, safe="")
    result, err = _call(
        "otx",
        f"https://otx.alienvault.com/api/v1/indicators/{kind}/{encoded}/general",
        hosts=("otx.alienvault.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "otx")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("otx", "a fonte devolveu uma resposta inesperada")
    pulse_info = data.get("pulse_info") or {}
    pulses = pulse_info.get("pulses") or [] if isinstance(pulse_info, dict) else []
    return _success(
        "otx",
        result,
        indicator_type=kind,
        indicator=value,
        pulse_count=pulse_info.get("count", 0) if isinstance(pulse_info, dict) else 0,
        pulses=[
            {"name": p.get("name"), "id": p.get("id")}
            for p in pulses
            if isinstance(p, dict)
        ][:20],
        reputation=data.get("reputation"),
        validation=data.get("validation") or [],
    )


def otx_search_pulses(
    query: str, limit: int = 10, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca pulsos de TI no OTX por termo (nome, tag ou indicador)."""
    term = _require_text(query, "consulta")
    count = _validate_limit(limit, "limit", 50, 10)
    url = "https://otx.alienvault.com/api/v1/search/pulses?" + urlencode(
        {"q": term, "limit": count}
    )
    result, err = _call(
        "otx", url, hosts=("otx.alienvault.com",), fetcher=fetcher
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "otx")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("otx", "a fonte devolveu uma resposta inesperada")
    pulses: list[dict[str, Any]] = []
    for item in _as_list(data.get("results")):
        if not isinstance(item, dict):
            continue
        pulses.append(
            {
                "name": item.get("name"),
                "id": item.get("id"),
                "author": item.get("author_name"),
                "created": item.get("created"),
                "tags": item.get("tags") or [],
            }
        )
    return _success("otx", result, query=term, pulses=pulses, count=len(pulses))


# ---------------------------------------------------------------------------
# CIRCL hashlookup — hash para nome do arquivo e origem (sem chave)


def hashlookup_lookup(
    file_hash: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta um hash no CIRCL hashlookup (nome do arquivo e origem)."""
    digest = _validate_hash(file_hash, (32, 40, 64))
    algo = {32: "md5", 40: "sha1", 64: "sha256"}[len(digest)]
    result, err = _call(
        "hashlookup",
        f"https://hashlookup.circl.lu/lookup/{algo}/{digest}",
        hosts=("hashlookup.circl.lu",),
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return err
    if result is None:
        return _success("hashlookup", None, found=False, hash=digest)
    data, err = _json_body(result, "hashlookup")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("hashlookup", "a fonte devolveu uma resposta inesperada")
    return _success(
        "hashlookup",
        result,
        found=True,
        hash=digest,
        file_name=data.get("FileName"),
        file_size=data.get("FileSize"),
        md5=data.get("MD5"),
        sha1=data.get("SHA1"),
        sha256=data.get("SHA256"),
        known_malicious=data.get("KnownMalicious"),
        record_source=data.get("source"),
    )


def hashlookup_bulk_sha256(
    hashes: list[str], fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Consulta até 100 hashes SHA-256 de uma vez no CIRCL hashlookup."""
    if not isinstance(hashes, (list, tuple)):
        raise ValidationError("a lista de hashes precisa ser uma lista")
    if not hashes:
        raise ValidationError("a lista de hashes está vazia")
    if len(hashes) > _MAX_HASHES_BULK:
        raise ValidationError(f"o limite é {_MAX_HASHES_BULK} hashes por chamada")
    digests = [_validate_hash(item, (64,)) for item in hashes]
    result, err = _call(
        "hashlookup",
        "https://hashlookup.circl.lu/bulk/sha256",
        hosts=("hashlookup.circl.lu",),
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"hashes": digests}).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "hashlookup")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("hashlookup", "a fonte devolveu uma resposta inesperada")
    found = sum(1 for value in data.values() if value)
    return _success(
        "hashlookup",
        result,
        queried=len(digests),
        found_count=found,
        results=data,
    )


# ---------------------------------------------------------------------------
# Malpedia — perfil de famílias de malware com YARA (endpoints públicos sem chave)


def _malpedia_get(
    path: str, fetcher: Callable[..., FetchResult] | None
) -> tuple[Any, dict[str, Any] | None, FetchResult | None]:
    """GET num endpoint público do Malpedia; devolve (dados, erro, resultado)."""
    result, err = _call(
        "malpedia",
        f"https://malpedia.caad.fkie.fraunhofer.de{path}",
        hosts=("malpedia.caad.fkie.fraunhofer.de",),
        fetcher=fetcher,
    )
    if err is not None:
        return None, err, None
    assert result is not None
    data, err = _json_body(result, "malpedia")
    if err is not None:
        return None, err, None
    return data, None, result


def malpedia_list_families(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista os ids de todas as famílias de malware catalogadas no Malpedia."""
    data, err, result = _malpedia_get("/api/list/families", fetcher)
    if err is not None:
        return err
    families = [str(item) for item in _as_list(data)]
    return _success("malpedia", result, families=families, count=len(families))


def malpedia_find_family(
    needle: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Busca famílias de malware por parte do nome (com sinônimos)."""
    term = _require_text(needle, "termo de busca")
    data, err, result = _malpedia_get(
        f"/api/find/family/{quote(term, safe='')}", fetcher
    )
    if err is not None:
        return err
    matches = _as_list(data)
    return _success(
        "malpedia", result, query=term, families=matches, count=len(matches)
    )


def malpedia_family(
    family_id: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Perfil de uma família de malware (ex.: ``win.emotet``) no Malpedia."""
    family = _require_text(family_id, "família")
    data, err, result = _malpedia_get(
        f"/api/get/family/{quote(family, safe='')}", fetcher
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("malpedia", "a fonte devolveu uma resposta inesperada")
    return _success(
        "malpedia",
        result,
        family=family,
        name=data.get("name"),
        common_name=data.get("common_name"),
        aliases=data.get("alt_names") or data.get("synonyms") or [],
        description=data.get("description"),
        actors=data.get("actors") or [],
        urls=data.get("urls") or [],
        data=data,
    )


def malpedia_family_yara(
    family_id: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Regras YARA públicas (TLP:WHITE/GREEN) de uma família no Malpedia."""
    family = _require_text(family_id, "família")
    result, err = _call(
        "malpedia",
        f"https://malpedia.caad.fkie.fraunhofer.de/api/get/yara/{quote(family, safe='')}",
        hosts=("malpedia.caad.fkie.fraunhofer.de",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, json_err = _json_body(result, "malpedia")
    if json_err is None and data is not None:
        rules = _as_list(data)
        return _success(
            "malpedia", result, family=family, rules=rules, count=len(rules)
        )
    text, text_err = _text_body(result, "malpedia")
    if text_err is not None:
        return text_err
    return _success("malpedia", result, family=family, rules_text=text)


# ---------------------------------------------------------------------------
# Ransomwatch — grupos de ransomware, vítimas e leaks (arquivo público)


def _ransomwatch_json(
    filename: str, fetcher: Callable[..., FetchResult] | None
) -> tuple[Any, dict[str, Any] | None, FetchResult | None]:
    """Baixa um JSON estático do arquivo Ransomwatch (projeto arquivado).

    O projeto foi arquivado em 2025 e os dados estão congelados em
    junho de 2025: servem como histórico, não como feed ao vivo.
    """
    result, err = _call(
        "ransomwatch",
        f"https://raw.githubusercontent.com/joshhighet/ransomwatch/main/{filename}",
        hosts=("raw.githubusercontent.com",),
        max_bytes=_MAX_BULK_BYTES,
        timeout=60.0,
        fetcher=fetcher,
    )
    if err is not None:
        return None, err, None
    assert result is not None
    data, err = _json_body(result, "ransomwatch")
    if err is not None:
        return None, err, None
    return data, None, result


def ransomwatch_groups(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista os grupos de ransomware monitorados pelo Ransomwatch."""
    data, err, result = _ransomwatch_json("groups.json", fetcher)
    if err is not None:
        return err
    groups: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        groups.append(
            {
                "name": item.get("name"),
                "locations": item.get("locations") or [],
                "profile": item.get("profile") or [],
            }
        )
    return _success("ransomwatch", result, groups=groups, count=len(groups))


def ransomwatch_recent_posts(
    limit: int = 50, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Vítimas de ransomware mais recentes do arquivo Ransomwatch."""
    count = _validate_limit(limit, "limit", 1000, 50)
    data, err, result = _ransomwatch_json("posts.json", fetcher)
    if err is not None:
        return err
    posts: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        posts.append(
            {
                "post_title": item.get("post_title"),
                "group_name": item.get("group_name"),
                "discovered": item.get("discovered"),
                "description": item.get("description"),
            }
        )
    return _success(
        "ransomwatch", result, posts=posts[:count], count=len(posts[:count])
    )


def ransomwatch_posts_by_group(
    group: str, limit: int = 50, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Vítimas publicadas por um grupo de ransomware (arquivo Ransomwatch)."""
    name = _require_text(group, "grupo").lower()
    count = _validate_limit(limit, "limit", 1000, 50)
    data, err, result = _ransomwatch_json("posts.json", fetcher)
    if err is not None:
        return err
    posts: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        group_name = str(item.get("group_name") or "").lower()
        if group_name != name:
            continue
        posts.append(
            {
                "post_title": item.get("post_title"),
                "group_name": item.get("group_name"),
                "discovered": item.get("discovered"),
                "description": item.get("description"),
            }
        )
    return _success(
        "ransomwatch",
        result,
        group=name,
        posts=posts[:count],
        count=len(posts[:count]),
    )


# ---------------------------------------------------------------------------
# HudsonRock — infostealer logs (só confirmação de exposição, sem chave)


def _hudsonrock_extract_stealers(stealers: Any) -> dict[str, Any]:
    """Resume registros de infostealer sem expor credenciais ou conteúdo.

    Devolve só contagem, datas e sistemas operacionais — nunca senhas,
    logins, IPs, nomes de máquina ou caminhos de malware.
    """
    items = _as_list(stealers)
    dates: list[str] = []
    systems: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        date = item.get("date_compromised")
        if isinstance(date, str) and date:
            dates.append(date)
        system = item.get("operating_system")
        if isinstance(system, str) and system and system not in systems:
            systems.append(system)
    dates.sort()
    return {
        "stealer_count": len(items),
        "first_seen": dates[0] if dates else None,
        "last_seen": dates[-1] if dates else None,
        "operating_systems": systems,
    }


def hudsonrock_check_email(
    email: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Confirma se um e-mail aparece em logs de infostealer (sem conteúdo)."""
    address = _validate_email(email)
    result, err = _call(
        "hudsonrock",
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?"
        + urlencode({"email": address}),
        hosts=("cavalier.hudsonrock.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "hudsonrock")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("hudsonrock", "a fonte devolveu uma resposta inesperada")
    summary = _hudsonrock_extract_stealers(data.get("stealers"))
    return _success(
        "hudsonrock",
        result,
        email=address,
        compromised=summary["stealer_count"] > 0,
        **summary,
    )


def hudsonrock_check_domain(
    domain: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Confirma a exposição de um domínio em logs de infostealer (totais)."""
    target = _validate_domain(domain)
    result, err = _call(
        "hudsonrock",
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?"
        + urlencode({"domain": target}),
        hosts=("cavalier.hudsonrock.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "hudsonrock")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("hudsonrock", "a fonte devolveu uma resposta inesperada")
    detail = data.get("data") or {}
    urls: list[dict[str, Any]] = []
    if isinstance(detail, dict):
        for key in ("employees_urls", "users_urls", "third_parties_urls"):
            for item in _as_list(detail.get(key)):
                if isinstance(item, dict) and item.get("url"):
                    urls.append(
                        {"url": str(item.get("url")), "occurrence": item.get("occurrence")}
                    )
    urls.sort(key=lambda item: item.get("occurrence") or 0, reverse=True)
    return _success(
        "hudsonrock",
        result,
        domain=target,
        total=data.get("total"),
        employees=data.get("employees"),
        users=data.get("users"),
        third_parties=data.get("third_parties"),
        exposed_urls=urls[:20],
    )


def hudsonrock_check_username(
    username: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Confirma se um nome de usuário aparece em logs de infostealer."""
    name = _require_text(username, "nome de usuário")
    result, err = _call(
        "hudsonrock",
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?"
        + urlencode({"username": name}),
        hosts=("cavalier.hudsonrock.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "hudsonrock")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("hudsonrock", "a fonte devolveu uma resposta inesperada")
    summary = _hudsonrock_extract_stealers(data.get("stealers"))
    return _success(
        "hudsonrock",
        result,
        username=name,
        compromised=summary["stealer_count"] > 0,
        **summary,
    )


# ---------------------------------------------------------------------------
# Kaspersky OpenTIP — reputação de arquivo, IP, URL e domínio (OPENTIP_API_KEY)


def opentip_lookup(
    kind: str, value: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Reputação de um indicador no Kaspersky OpenTIP.

    ``kind`` é um de ``hash``, ``ip``, ``url`` ou ``domain``.
    """
    kind = _require_text(kind, "tipo de indicador").lower()
    if kind not in ("hash", "ip", "url", "domain"):
        raise ValidationError(
            f"tipo inválido: {kind!r} (hash, ip, url ou domain)"
        )
    if kind == "hash":
        target = _validate_hash(value, (32, 40, 64))
    elif kind == "ip":
        target = str(_validate_ip(value))
    elif kind == "url":
        target = _validate_url(value)
    else:
        target = _validate_domain(value)
    key, err = _api_key("OPENTIP_API_KEY", "opentip")
    if err is not None:
        return err
    result, err = _call(
        "opentip",
        "https://opentip.kaspersky.com/api/v1/search/" + kind + "?"
        + urlencode({"request": target}),
        hosts=("opentip.kaspersky.com",),
        headers={"x-api-key": key},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "opentip")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("opentip", "a fonte devolveu uma resposta inesperada")
    return _success(
        "opentip",
        result,
        kind=kind,
        indicator=target,
        zone=data.get("Zone"),
        status=data.get("Status"),
        data=data,
    )


# ---------------------------------------------------------------------------
# Google Safe Browsing — URL é phishing/malware (SAFEBROWSING_API_KEY)


def safebrowsing_check_urls(
    urls: list[str], fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Verifica até 500 URLs no Google Safe Browsing (phishing/malware)."""
    if not isinstance(urls, (list, tuple)):
        raise ValidationError("a lista de URLs precisa ser uma lista")
    if not urls:
        raise ValidationError("a lista de URLs está vazia")
    if len(urls) > _MAX_URLS_SAFE_BROWSING:
        raise ValidationError(
            f"o limite é {_MAX_URLS_SAFE_BROWSING} URLs por chamada"
        )
    targets = [_validate_url(item) for item in urls]
    key, err = _api_key("SAFEBROWSING_API_KEY", "safebrowsing")
    if err is not None:
        return err
    payload = {
        "client": {"clientId": "garbage-intel", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": item} for item in targets],
        },
    }
    result, err = _call(
        "safebrowsing",
        "https://safebrowsing.googleapis.com/v4/threatMatches:find?"
        + urlencode({"key": key}),
        hosts=("safebrowsing.googleapis.com",),
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps(payload).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "safebrowsing")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("safebrowsing", "a fonte devolveu uma resposta inesperada")
    matches = data.get("matches") or []
    return _success(
        "safebrowsing",
        result,
        checked=len(targets),
        flagged=bool(matches),
        matches=matches if isinstance(matches, list) else [],
    )


# ---------------------------------------------------------------------------
# VirusTotal — veredito multi-engine (VIRUSTOTAL_API_KEY)


def _virustotal_get(
    path: str, fetcher: Callable[..., FetchResult] | None
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, FetchResult | None]:
    """GET na API v3 do VirusTotal; devolve (dados, erro, resultado)."""
    key, err = _api_key("VIRUSTOTAL_API_KEY", "virustotal")
    if err is not None:
        return None, err, None
    result, err = _call(
        "virustotal",
        f"https://www.virustotal.com/api/v3/{path}",
        hosts=("www.virustotal.com", "virustotal.com"),
        headers={"x-apikey": key, "Accept": "application/json"},
        not_found_ok=True,
        fetcher=fetcher,
    )
    if err is not None:
        return None, err, None
    if result is None:
        return {"__not_found__": True}, None, None
    data, err = _json_body(result, "virustotal")
    if err is not None:
        return None, err, None
    if not isinstance(data, dict):
        return None, _fail("virustotal", "a fonte devolveu uma resposta inesperada"), None
    return data, None, result


def _virustotal_stats(data: dict[str, Any]) -> dict[str, Any]:
    """Extrai as estatísticas de detecção do bloco ``attributes`` do VT."""
    attributes = data.get("data", {}).get("attributes", {}) if isinstance(data.get("data"), dict) else {}
    stats = attributes.get("last_analysis_stats") or {}
    return {
        "malicious": stats.get("malicious"),
        "suspicious": stats.get("suspicious"),
        "harmless": stats.get("harmless"),
        "undetected": stats.get("undetected"),
        "reputation": attributes.get("reputation"),
        "last_analysis_date": attributes.get("last_analysis_date"),
    }


def virustotal_file_report(
    file_hash: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Veredito multi-engine de um arquivo (hash) no VirusTotal."""
    digest = _validate_hash(file_hash, (32, 40, 64))
    data, err, result = _virustotal_get(f"files/{digest}", fetcher)
    if err is not None:
        return err
    assert data is not None
    if data.get("__not_found__"):
        return _success("virustotal", None, found=False, hash=digest)
    stats = _virustotal_stats(data)
    return _success("virustotal", result, found=True, hash=digest, **stats)


def virustotal_url_report(
    url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Veredito multi-engine de uma URL no VirusTotal."""
    target = _validate_url(url)
    url_id = base64.urlsafe_b64encode(target.encode("utf-8")).decode("ascii").rstrip("=")
    data, err, result = _virustotal_get(f"urls/{url_id}", fetcher)
    if err is not None:
        return err
    assert data is not None
    if data.get("__not_found__"):
        return _success("virustotal", None, found=False, url=target)
    stats = _virustotal_stats(data)
    return _success("virustotal", result, found=True, url=target, **stats)


def virustotal_domain_report(
    domain: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Veredito multi-engine de um domínio no VirusTotal."""
    target = _validate_domain(domain)
    data, err, result = _virustotal_get(f"domains/{target}", fetcher)
    if err is not None:
        return err
    assert data is not None
    if data.get("__not_found__"):
        return _success("virustotal", None, found=False, domain=target)
    stats = _virustotal_stats(data)
    return _success("virustotal", result, found=True, domain=target, **stats)


def virustotal_ip_report(
    ip: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Veredito multi-engine de um IP no VirusTotal."""
    address = _validate_ip(ip)
    data, err, result = _virustotal_get(f"ip_addresses/{address}", fetcher)
    if err is not None:
        return err
    assert data is not None
    if data.get("__not_found__"):
        return _success("virustotal", None, found=False, ip=str(address))
    stats = _virustotal_stats(data)
    return _success("virustotal", result, found=True, ip=str(address), **stats)


def virustotal_scan_url(
    url: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Submete uma URL para análise no VirusTotal e devolve o id da análise."""
    target = _validate_url(url)
    key, err = _api_key("VIRUSTOTAL_API_KEY", "virustotal")
    if err is not None:
        return err
    result, err = _call(
        "virustotal",
        "https://www.virustotal.com/api/v3/urls",
        hosts=("www.virustotal.com", "virustotal.com"),
        method="POST",
        headers={
            "x-apikey": key,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        body=urlencode({"url": target}).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "virustotal")
    if err is not None:
        return err
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        return _fail("virustotal", "a fonte devolveu uma resposta inesperada")
    return _success(
        "virustotal",
        result,
        url=target,
        analysis_id=data["data"].get("id"),
        analysis_type=data["data"].get("type"),
    )


# ---------------------------------------------------------------------------
# AbuseIPDB — reputação de IP com score (ABUSEIPDB_API_KEY)


def abuseipdb_check_ip(
    ip: str,
    max_age_days: int = 90,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Reputação de um IP no AbuseIPDB (score de confiança e relatórios)."""
    address = _validate_ip(ip)
    age = _validate_limit(max_age_days, "max_age_days", 365, 90)
    key, err = _api_key("ABUSEIPDB_API_KEY", "abuseipdb")
    if err is not None:
        return err
    url = "https://api.abuseipdb.com/api/v2/check?" + urlencode(
        {"ipAddress": str(address), "maxAgeInDays": age, "verbose": ""}
    )
    result, err = _call(
        "abuseipdb",
        url,
        hosts=("api.abuseipdb.com",),
        headers={"Key": key, "Accept": "application/json"},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "abuseipdb")
    if err is not None:
        return err
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        return _fail("abuseipdb", "a fonte devolveu uma resposta inesperada")
    info = data["data"]
    return _success(
        "abuseipdb",
        result,
        ip=str(address),
        abuse_confidence_score=info.get("abuseConfidenceScore"),
        total_reports=info.get("totalReports"),
        last_reported_at=info.get("lastReportedAt"),
        country_code=info.get("countryCode"),
        isp=info.get("isp"),
        domain=info.get("domain"),
        is_whitelisted=info.get("isWhitelisted"),
        is_tor=info.get("isTor"),
    )


def abuseipdb_blacklist(
    confidence_minimum: int = 90,
    limit: int = 100,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Blacklist do AbuseIPDB com score mínimo de confiança."""
    confidence = _validate_limit(confidence_minimum, "confidence_minimum", 100, 90)
    count = _validate_limit(limit, "limit", 1000, 100)
    key, err = _api_key("ABUSEIPDB_API_KEY", "abuseipdb")
    if err is not None:
        return err
    url = "https://api.abuseipdb.com/api/v2/blacklist?" + urlencode(
        {"confidenceMinimum": confidence, "limit": count}
    )
    result, err = _call(
        "abuseipdb",
        url,
        hosts=("api.abuseipdb.com",),
        headers={"Key": key, "Accept": "application/json"},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "abuseipdb")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("abuseipdb", "a fonte devolveu uma resposta inesperada")
    entries = data.get("data") or []
    return _success(
        "abuseipdb",
        result,
        confidence_minimum=confidence,
        entries=entries if isinstance(entries, list) else [],
        count=len(entries) if isinstance(entries, list) else 0,
    )


# ---------------------------------------------------------------------------
# Intelligence X — busca em vazamentos e dados públicos (INTELX_API_KEY)


def intelx_search(
    term: str,
    max_results: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Inicia uma busca no Intelligence X e devolve o id da busca.

    Só confirmação: os resultados (só metadados, sem conteúdo de
    vazamento) vêm em ``intelx_search_results`` com o id devolvido aqui.
    """
    query = _require_text(term, "termo de busca")
    count = _validate_limit(max_results, "max_results", 100, 10)
    key, err = _api_key("INTELX_API_KEY", "intelx")
    if err is not None:
        return err
    payload = {
        "term": query,
        "buckets": [],
        "lookuplevel": 0,
        "maxresults": count,
        "timeout": 5,
        "datefrom": "",
        "dateto": "",
        "sort": 4,
        "terminate": [],
        "media": 0,
    }
    result, err = _call(
        "intelx",
        "https://2.intelx.io/intelligent/search",
        hosts=("2.intelx.io",),
        method="POST",
        headers={"X-Key": key, "Content-Type": "application/json"},
        body=json.dumps(payload).encode("utf-8"),
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "intelx")
    if err is not None:
        return err
    if not isinstance(data, dict) or not data.get("id"):
        return _fail("intelx", "a fonte devolveu uma resposta inesperada")
    return _success(
        "intelx",
        result,
        term=query,
        search_id=str(data.get("id")),
        status=data.get("status"),
    )


def intelx_search_results(
    search_id: str,
    limit: int = 10,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Busca os resultados de uma busca IntelX (só metadados, sem conteúdo)."""
    identifier = _validate_search_id(search_id)
    count = _validate_limit(limit, "limit", 100, 10)
    key, err = _api_key("INTELX_API_KEY", "intelx")
    if err is not None:
        return err
    url = "https://2.intelx.io/intelligent/search/result?" + urlencode(
        {"id": identifier, "limit": count, "media": 0}
    )
    result, err = _call(
        "intelx",
        url,
        hosts=("2.intelx.io",),
        headers={"X-Key": key},
        fetcher=fetcher,
    )
    if err is not None:
        return err
    assert result is not None
    data, err = _json_body(result, "intelx")
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("intelx", "a fonte devolveu uma resposta inesperada")
    records: list[dict[str, Any]] = []
    for item in _as_list(data.get("records")):
        if not isinstance(item, dict):
            continue
        records.append(
            {
                "systemid": item.get("systemid"),
                "bucket": item.get("bucket"),
                "name": item.get("name"),
                "date": item.get("date"),
            }
        )
    return _success(
        "intelx",
        result,
        search_id=identifier,
        status=data.get("status"),
        records=records,
        count=len(records),
    )


# ---------------------------------------------------------------------------
# Catálogo de fontes

SOURCES: dict[str, dict] = {
    "urlhaus": {
        "name": "URLhaus",
        "url": "https://urlhaus.abuse.ch",
        "needs_key": True,
        "free_tier": "chave grátis (ABUSECH_API_KEY); feeds sem chave",
        "functions": [
            "urlhaus_lookup_url",
            "urlhaus_lookup_host",
            "urlhaus_lookup_payload",
            "urlhaus_recent_urls",
        ],
    },
    "threatfox": {
        "name": "ThreatFox",
        "url": "https://threatfox.abuse.ch",
        "needs_key": True,
        "free_tier": "chave grátis (ABUSECH_API_KEY)",
        "functions": [
            "threatfox_search_ioc",
            "threatfox_search_iocs_by_tag",
            "threatfox_ioc_by_id",
        ],
    },
    "malwarebazaar": {
        "name": "MalwareBazaar",
        "url": "https://bazaar.abuse.ch",
        "needs_key": True,
        "free_tier": "chave grátis (ABUSECH_API_KEY)",
        "functions": [
            "malwarebazaar_lookup_hash",
            "malwarebazaar_search_tag",
            "malwarebazaar_download_sample",
        ],
    },
    "feodotracker": {
        "name": "Feodo Tracker",
        "url": "https://feodotracker.abuse.ch",
        "needs_key": False,
        "free_tier": "feeds sem chave",
        "functions": ["feodo_ip_blocklist", "feodo_lookup_ip"],
    },
    "sslbl": {
        "name": "SSLBL",
        "url": "https://sslbl.abuse.ch",
        "needs_key": False,
        "free_tier": "feeds sem chave",
        "functions": ["sslbl_blocklist", "sslbl_lookup_sha1"],
    },
    "yaraify": {
        "name": "YARAify",
        "url": "https://yaraify.abuse.ch",
        "needs_key": True,
        "free_tier": "chave grátis (ABUSECH_API_KEY)",
        "functions": ["yaraify_lookup_hash", "yaraify_search_rule"],
    },
    "phishtank": {
        "name": "PhishTank",
        "url": "https://phishtank.org",
        "needs_key": False,
        "free_tier": "lookup e CSV bulk sem chave",
        "functions": [
            "phishtank_check_url",
            "phishtank_fetch_verified",
            "phishtank_check_url_local",
        ],
    },
    "openphish": {
        "name": "OpenPhish",
        "url": "https://openphish.com",
        "needs_key": False,
        "free_tier": "feed ao vivo sem chave",
        "functions": ["openphish_feed", "openphish_check_url"],
    },
    "fishfish": {
        "name": "FishFish",
        "url": "https://github.com/fishfish-org/fishfish",
        "needs_key": False,
        "free_tier": "lista JSON pública; consulta local",
        "functions": [
            "fishfish_load_list",
            "fishfish_fetch_list",
            "fishfish_check_domain",
        ],
    },
    "spamhaus": {
        "name": "Spamhaus DROP",
        "url": "https://www.spamhaus.org/drop/",
        "needs_key": False,
        "free_tier": "feeds TXT sem chave (uso pessoal)",
        "functions": ["spamhaus_drop_list", "spamhaus_drop_check"],
    },
    "dshield": {
        "name": "SANS ISC / DShield",
        "url": "https://isc.sans.edu",
        "needs_key": False,
        "free_tier": "API pública sem chave",
        "functions": ["dshield_ip_info", "dshield_top_ips", "dshield_top_ports"],
    },
    "otx": {
        "name": "AlienVault OTX",
        "url": "https://otx.alienvault.com",
        "needs_key": False,
        "free_tier": "consultas de indicador sem chave",
        "functions": ["otx_indicator", "otx_search_pulses"],
    },
    "hashlookup": {
        "name": "CIRCL hashlookup",
        "url": "https://hashlookup.circl.lu",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["hashlookup_lookup", "hashlookup_bulk_sha256"],
    },
    "malpedia": {
        "name": "Malpedia",
        "url": "https://malpedia.caad.fkie.fraunhofer.de",
        "needs_key": False,
        "free_tier": "endpoints públicos sem chave; conta só p/ dados completos",
        "functions": [
            "malpedia_list_families",
            "malpedia_find_family",
            "malpedia_family",
            "malpedia_family_yara",
        ],
    },
    "ransomwatch": {
        "name": "Ransomwatch",
        "url": "https://ransomwatch.net",
        "needs_key": False,
        "free_tier": "arquivo público congelado em jun/2025, sem chave",
        "functions": [
            "ransomwatch_groups",
            "ransomwatch_recent_posts",
            "ransomwatch_posts_by_group",
        ],
    },
    "hudsonrock": {
        "name": "HudsonRock",
        "url": "https://hudsonrock.com",
        "needs_key": False,
        "free_tier": "API Cavalier grátis, sem chave; só confirmação de exposição",
        "functions": [
            "hudsonrock_check_email",
            "hudsonrock_check_domain",
            "hudsonrock_check_username",
        ],
    },
    "opentip": {
        "name": "Kaspersky OpenTIP",
        "url": "https://opentip.kaspersky.com",
        "needs_key": True,
        "free_tier": "chave grátis (OPENTIP_API_KEY)",
        "functions": ["opentip_lookup"],
    },
    "safebrowsing": {
        "name": "Google Safe Browsing",
        "url": "https://safebrowsing.google.com",
        "needs_key": True,
        "free_tier": "10 mil req/dia (SAFEBROWSING_API_KEY)",
        "functions": ["safebrowsing_check_urls"],
    },
    "virustotal": {
        "name": "VirusTotal",
        "url": "https://www.virustotal.com",
        "needs_key": True,
        "free_tier": "500 req/dia (VIRUSTOTAL_API_KEY)",
        "functions": [
            "virustotal_file_report",
            "virustotal_url_report",
            "virustotal_domain_report",
            "virustotal_ip_report",
            "virustotal_scan_url",
        ],
    },
    "abuseipdb": {
        "name": "AbuseIPDB",
        "url": "https://www.abuseipdb.com",
        "needs_key": True,
        "free_tier": "1.000 req/dia (ABUSEIPDB_API_KEY)",
        "functions": ["abuseipdb_check_ip", "abuseipdb_blacklist"],
    },
    "intelx": {
        "name": "Intelligence X",
        "url": "https://intelx.io",
        "needs_key": True,
        "free_tier": "free tier (INTELX_API_KEY); só metadados, sem conteúdo",
        "functions": ["intelx_search", "intelx_search_results"],
    },
}

__all__ = [
    "FETCH",
    "SOURCES",
    "abuseipdb_blacklist",
    "abuseipdb_check_ip",
    "dshield_ip_info",
    "dshield_top_ips",
    "dshield_top_ports",
    "feodo_ip_blocklist",
    "feodo_lookup_ip",
    "fishfish_check_domain",
    "fishfish_fetch_list",
    "fishfish_load_list",
    "hashlookup_bulk_sha256",
    "hashlookup_lookup",
    "hudsonrock_check_domain",
    "hudsonrock_check_email",
    "hudsonrock_check_username",
    "intelx_search",
    "intelx_search_results",
    "malpedia_family",
    "malpedia_family_yara",
    "malpedia_find_family",
    "malpedia_list_families",
    "malwarebazaar_download_sample",
    "malwarebazaar_lookup_hash",
    "malwarebazaar_search_tag",
    "openphish_check_url",
    "openphish_feed",
    "opentip_lookup",
    "otx_indicator",
    "otx_search_pulses",
    "phishtank_check_url",
    "phishtank_check_url_local",
    "phishtank_fetch_verified",
    "ransomwatch_groups",
    "ransomwatch_posts_by_group",
    "ransomwatch_recent_posts",
    "safebrowsing_check_urls",
    "spamhaus_drop_check",
    "spamhaus_drop_list",
    "sslbl_blocklist",
    "sslbl_lookup_sha1",
    "threatfox_ioc_by_id",
    "threatfox_search_ioc",
    "threatfox_search_iocs_by_tag",
    "urlhaus_lookup_host",
    "urlhaus_lookup_payload",
    "urlhaus_lookup_url",
    "urlhaus_recent_urls",
    "virustotal_domain_report",
    "virustotal_file_report",
    "virustotal_ip_report",
    "virustotal_scan_url",
    "virustotal_url_report",
    "yaraify_lookup_hash",
    "yaraify_search_rule",
]
