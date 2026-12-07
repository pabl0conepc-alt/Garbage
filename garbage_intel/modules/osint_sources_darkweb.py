"""Dark web lícita: diretórios e métricas públicas da rede Tor (área 18).

Conectores somente-leitura sobre fontes públicas: o diretório de serviços
onion do dark.fail, as estatísticas públicas do Tor Metrics, a lista
oficial de serviços onion do Tor Project e os relatórios públicos do
OnionScan. Nenhuma fonte aqui exige chave de API.

Limitação LGPD: só diretórios e métricas públicas da rede Tor. Este módulo
NÃO acessa conteúdo de serviços onion, NÃO navega na dark web, NÃO compra,
NÃO vende e NÃO trata credencial vazada ou dado restrito. Os endereços
onion listados aqui já são publicados pelos próprios diretórios; eles são
tratados como identificadores públicos de serviços, nunca como dados de
pessoas, e nunca são enriquecidos com dados restritos.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

_TIMEOUT = 25.0
_MAX_BYTES = 4 * 1024 * 1024

_DARKFAIL_HOST = "dark.fail"
_DARKFAIL_URL = "https://dark.fail/"
_TOR_METRICS_HOST = "metrics.torproject.org"
_TOR_METRICS_URL = "https://metrics.torproject.org/"
_TORPROJECT_HOST = "torproject.org"
_TORPROJECT_URL = "https://www.torproject.org/"
_ONIONSCAN_HOST = "onionscan.org"
_ONIONSCAN_URL = "https://onionscan.org/"

# Endereço onion v2 (16 caracteres) ou v3 (56 caracteres), base32.
_ONION_RE = re.compile(r"\A[a-z2-7]{16}\.onion\Z|\A[a-z2-7]{56}\.onion\Z")
_ONION_FIND_RE = re.compile(r"\b[a-z2-7]{16}\.onion\b|\b[a-z2-7]{56}\.onion\b")
# Âncora HTML cujo href é um endereço onion, para capturar o nome exibido.
_ONION_LINK_RE = re.compile(
    r"<a[^>]+href=[\"']https?://([a-z2-7]{16}\.onion|[a-z2-7]{56}\.onion)"
    r"[^\"']*[\"'][^>]*>([^<]{1,120})</a>",
    re.IGNORECASE,
)
_MAX_CSV_ROWS = 500


# ---------------------------------------------------------------------------
# Auxiliares


def _validate_onion(address: object) -> str:
    """Normaliza e valida um endereço onion; levanta ValidationError."""
    if not isinstance(address, str):
        raise ValidationError("o endereço onion precisa ser uma string")
    clean = address.strip().lower()
    if not _ONION_RE.match(clean):
        raise ValidationError(
            f"endereço onion inválido: {address!r} (esperado '<56 ou 16 caracteres base32>.onion')"
        )
    return clean


def _header(result: FetchResult, name: str) -> str | None:
    """Lê um cabeçalho de resposta sem depender da caixa (case-insensitive)."""
    wanted = name.lower()
    for key, value in (result.headers or {}).items():
        if key.lower() == wanted:
            return value
    return None


def _retry_after_seconds(result: FetchResult) -> int | None:
    """Extrai Retry-After em segundos; None quando ausente ou não numérico."""
    raw = _header(result, "Retry-After")
    if raw is None:
        return None
    try:
        seconds = int(raw.strip())
    except ValueError:
        return None
    return seconds if seconds >= 0 else None


def _fail(
    source: str,
    error: str,
    *,
    rate_limited: bool = False,
    retry_after: int | None = None,
    status: int | None = None,
) -> dict[str, Any]:
    """Monta o retorno de erro remoto (nunca levanta exceção)."""
    result: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        result["status"] = status
    if rate_limited:
        result["rate_limited"] = True
    if retry_after is not None:
        result["retry_after"] = retry_after
    return result


def _ok(source: str, **fields: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso: sempre com ``source`` e ``ok: True``."""
    result: dict[str, Any] = {"source": source, "ok": True}
    result.update(fields)
    return result


def _fetch(
    source: str,
    url: str,
    host: str,
    *,
    accept: str = "text/html",
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Faz um GET via FETCH; devolve (resultado, None) ou (None, erro)."""
    try:
        result = FETCH(
            url,
            headers={"Accept": accept},
            allowed_hosts=(host,),
            max_bytes=_MAX_BYTES,
            timeout=_TIMEOUT,
        )
    except NetworkError as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    if result.status == 429:
        retry_after = _retry_after_seconds(result)
        hint = (
            f"; aguarde {retry_after}s antes de tentar de novo (Retry-After)"
            if retry_after is not None
            else "; tente de novo mais tarde"
        )
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429){hint}",
            rate_limited=True,
            retry_after=retry_after,
            status=429,
        )
    if result.status == 404:
        return None, _fail(source, f"registro não encontrado em {source} (HTTP 404)", status=404)
    if result.status >= 400:
        return None, _fail(source, f"{source} respondeu HTTP {result.status}", status=result.status)
    return result, None


def _fetch_json(
    source: str,
    url: str,
    host: str,
) -> tuple[Any | None, dict[str, Any] | None]:
    """Faz um GET JSON via FETCH; devolve (dados, None) ou (None, erro)."""
    result, error = _fetch(source, url, host, accept="application/json")
    if error is not None:
        return None, error
    assert result is not None
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, _fail(source, f"{source} devolveu JSON inválido: {exc}")


def _fetch_text(
    source: str,
    url: str,
    host: str,
) -> tuple[str | None, dict[str, Any] | None]:
    """Faz um GET de texto via FETCH; devolve (texto, None) ou (None, erro)."""
    result, error = _fetch(source, url, host)
    if error is not None:
        return None, error
    assert result is not None
    try:
        return result.body.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        return None, _fail(source, f"{source} devolveu texto inválido: {exc}")


def _onion_services_from_html(html: str) -> list[dict[str, str]]:
    """Extrai serviços onion de uma página HTML pública (diretório).

    Devolve ``{address, name}`` sem duplicatas e ordenados; ``name`` é o
    texto do link quando existe, senão o próprio endereço. A página é só
    lida: nenhum serviço onion é acessado.
    """
    named: dict[str, str] = {}
    for match in _ONION_LINK_RE.finditer(html):
        address = match.group(1).lower()
        name = re.sub(r"\s+", " ", match.group(2)).strip()
        if address not in named and name and name.lower() != address:
            named[address] = name
    services = [
        {"address": address, "name": named.get(address, address)}
        for address in sorted({m.group(0).lower() for m in _ONION_FIND_RE.finditer(html)})
    ]
    return services


def _parse_metrics_csv(text: str, *, limit: int = _MAX_CSV_ROWS) -> list[dict[str, str]]:
    """Faz o parse de um CSV do Tor Metrics e devolve as linhas como dicts."""
    rows: list[dict[str, str]] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        clean = {str(k).strip(): str(v).strip() for k, v in row.items() if k is not None}
        if clean:
            rows.append(clean)
        if len(rows) >= limit:
            break
    return rows


# ---------------------------------------------------------------------------
# dark.fail


def darkfail_directory() -> dict[str, Any]:
    """Lista os serviços onion do diretório público dark.fail.

    Lê só a página do diretório e extrai os endereços onion publicados
    nela; nenhum serviço onion é acessado.
    """
    html, error = _fetch_text("dark_fail", _DARKFAIL_URL, _DARKFAIL_HOST)
    if error is not None:
        return error
    assert html is not None
    services = _onion_services_from_html(html)
    return _ok("dark_fail", services=services, count=len(services))


def darkfail_lookup(onion_address: str) -> dict[str, Any]:
    """Verifica se um endereço onion aparece no diretório público dark.fail.

    Lê só a página do diretório; o serviço em si não é acessado.
    """
    address = _validate_onion(onion_address)
    html, error = _fetch_text("dark_fail", _DARKFAIL_URL, _DARKFAIL_HOST)
    if error is not None:
        return error
    assert html is not None
    found = address in {m.group(0).lower() for m in _ONION_FIND_RE.finditer(html)}
    return _ok("dark_fail", onion=address, listed=found)


# ---------------------------------------------------------------------------
# Tor Metrics


def tor_metrics_user_stats() -> dict[str, Any]:
    """Devolve as estatísticas públicas de usuários da rede Tor.

    Fonte: CSV ``userstats-relay-country.csv`` do Tor Metrics (usuários por
    país e por dia). Devolve só as linhas mais recentes do arquivo.
    """
    text, error = _fetch_text(
        "tor_metrics",
        f"{_TOR_METRICS_URL}userstats-relay-country.csv",
        _TOR_METRICS_HOST,
    )
    if error is not None:
        return error
    assert text is not None
    rows = _parse_metrics_csv(text)
    latest_date = max((row.get("date", "") for row in rows), default="")
    latest = [row for row in rows if row.get("date") == latest_date] if latest_date else rows
    return _ok("tor_metrics", date=latest_date, rows=latest, total_rows=len(rows))


def tor_metrics_bandwidth() -> dict[str, Any]:
    """Devolve as estatísticas públicas de largura de banda da rede Tor.

    Fonte: CSV ``bandwidth.csv`` do Tor Metrics (banda anunciada e consumida
    por relays). Devolve só as linhas mais recentes do arquivo.
    """
    text, error = _fetch_text(
        "tor_metrics",
        f"{_TOR_METRICS_URL}bandwidth.csv",
        _TOR_METRICS_HOST,
    )
    if error is not None:
        return error
    assert text is not None
    rows = _parse_metrics_csv(text)
    latest_date = max((row.get("date", "") for row in rows), default="")
    latest = [row for row in rows if row.get("date") == latest_date] if latest_date else rows
    return _ok("tor_metrics", date=latest_date, rows=latest, total_rows=len(rows))


# ---------------------------------------------------------------------------
# Tor Project (lista oficial de serviços onion)


def torproject_onion_services() -> dict[str, Any]:
    """Lista os serviços onion oficiais publicados pelo Tor Project.

    Lê só a página pública ``/onion-services/`` e extrai os endereços
    onion publicados nela; nenhum serviço onion é acessado.
    """
    html, error = _fetch_text(
        "tor_project",
        f"{_TORPROJECT_URL}onion-services/",
        _TORPROJECT_HOST,
    )
    if error is not None:
        return error
    assert html is not None
    services = _onion_services_from_html(html)
    return _ok("tor_project", services=services, count=len(services))


# ---------------------------------------------------------------------------
# OnionScan


def onionscan_report(onion_address: str) -> dict[str, Any]:
    """Devolve o relatório público do OnionScan para um serviço onion.

    O relatório cobre exposição e configuração do serviço segundo o
    OnionScan; o serviço em si não é acessado por aqui.
    """
    address = _validate_onion(onion_address)
    data, error = _fetch_json(
        "onionscan",
        f"{_ONIONSCAN_URL}reports/{quote(address, safe='')}.json",
        _ONIONSCAN_HOST,
    )
    if error is not None:
        return error
    report = data if isinstance(data, dict) else {"raw": data}
    return _ok("onionscan", onion=address, report=report)


# ---------------------------------------------------------------------------
# Catálogo de fontes

SOURCES: dict[str, dict] = {
    "dark_fail": {
        "name": "dark.fail",
        "url": _DARKFAIL_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["darkfail_directory", "darkfail_lookup"],
    },
    "tor_metrics": {
        "name": "Tor Metrics",
        "url": _TOR_METRICS_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["tor_metrics_user_stats", "tor_metrics_bandwidth"],
    },
    "tor_project": {
        "name": "Tor Project (onion list)",
        "url": _TORPROJECT_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["torproject_onion_services"],
    },
    "onionscan": {
        "name": "OnionScan",
        "url": _ONIONSCAN_URL,
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["onionscan_report"],
    },
}

__all__ = [
    "darkfail_directory",
    "darkfail_lookup",
    "tor_metrics_user_stats",
    "tor_metrics_bandwidth",
    "torproject_onion_services",
    "onionscan_report",
    "SOURCES",
]
