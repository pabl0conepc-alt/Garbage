"""Telefone -> busca por texto citado (menções públicas do número).

Liga um número de telefone às fontes de busca por texto que já existem
no projeto, sem criar nenhum conector novo e sem furar a trava de dados
pessoais de ``garbage_intel.intel`` (``PERSONAL_ARTIFACT_TYPES``): nenhum
conector aqui aceita ``phone``/``cpf`` como artefato. O número só viaja
como texto citado — ``"(21) 99999-0000"`` entre aspas — para buscas
públicas e passivas, e nenhum item devolve dono de linha, nome por
CPF/telefone, endereço, coordenadas, familiares ou vazamento.

Fontes, nesta ordem (13):

- 4 funções de rede que já rodam só com o número e devolvem dict sem
  levantar exceção em erro de rede: Qwant (``phone2_qwant_search``),
  grep.app (``phone2_grep_app_search``), Bluesky
  (``phone2_bluesky_search``) e temphonenumber
  (``phone2_temphone_carrier``, operadora com ``trust: "low"``).
- 9 conectores de tópico existentes, chamados com
  ``ConnectorContext(database, "topic", quoted, None)``: brave-search,
  crossref, exa, gdelt-news, google-cse, hackernews, openalex, tavily e
  wikipedia. Conector com chave e sem segredo vira ``key-missing`` sem
  chamar ``run``; com ``intel.allow_network`` desligado no banco vira
  ``network-disabled`` sem chamar ``run``. Uma fonte nunca quebra as
  outras: exceção em ``run`` vira ``error`` só naquela fonte.

Não executa ``phone2_full_hints`` nem nenhum buscador/dork dele: aqui
só vão os resultados ao vivo das 13 fontes acima.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any
from urllib.parse import quote_plus

from ..db import _connection, setting_bool
from ..errors import ValidationError
from ..intel import ConnectorContext, connectors
from ..intel_keys import get_secret
from .osint_phone import normalize_e164, phone_country_info, phone_format_national
from .osint_phone2_carrier import phone2_temphone_carrier
from .osint_phone2_search import phone2_grep_app_search, phone2_qwant_search
from .osint_phone2_social import phone2_bluesky_search

__all__ = ["phone_mentions", "TOPIC_CONNECTOR_IDS"]

# Ordem fixa das 13 fontes na resposta.
TOPIC_CONNECTOR_IDS = (
    "brave-search",
    "crossref",
    "exa",
    "gdelt-news",
    "google-cse",
    "hackernews",
    "openalex",
    "tavily",
    "wikipedia",
)

_NETWORK_IDS = ("qwant", "grep.app", "bluesky", "temphone")

_TEMPHONE_NOTE = "tipo: {line_type} · país: {country} · confiança: baixa — validar com a ABR"


def _text(value: Any) -> str:
    return str(value) if value not in (None, "") else ""


def _status(items: list[dict[str, str]], ok: bool, error: str = "") -> tuple[str, str]:
    """Status de uma fonte a partir do retorno normalizado."""
    if not ok:
        return "error", error
    if items:
        return "ok", ""
    return "empty", ""


def _source(
    source_id: str,
    name: str,
    kind: str,
    status: str,
    items: list[dict[str, str]],
    error: str = "",
) -> dict[str, Any]:
    return {
        "id": source_id,
        "name": name,
        "kind": kind,
        "status": status,
        "items": items,
        "error": error,
    }


def _network_allowed(database: str | None) -> bool:
    """True quando a rede está liberada (sem banco, não há o que checar)."""
    if database is None:
        return True
    try:
        with _connection(database) as connection:
            return setting_bool(connection, "intel.allow_network", False)
    except Exception:  # noqa: BLE001 - banco ilegível: falha fechada
        return False


def _secret(database: str | None, key_id: str) -> str:
    """Segredo do provedor, ou "" quando não há banco, chave ou segredo."""
    if database is None or not key_id:
        return ""
    try:
        return get_secret(database, key_id)
    except Exception:  # noqa: BLE001 - sem segredo: trata como ausente
        return ""


# ---------------------------------------------------------------------------
# 4 funções de rede (só com o número)
# ---------------------------------------------------------------------------

def _qwant_source(number: str) -> dict[str, Any]:
    try:
        result = phone2_qwant_search(number)
    except Exception as exc:  # noqa: BLE001 - fonte não quebra as outras
        return _source("qwant", "Qwant", "phone-network", "error", [], str(exc))
    if not result.get("ok"):
        return _source(
            "qwant", "Qwant", "phone-network", "error", [],
            _text(result.get("error")) or "a fonte não respondeu",
        )
    items = [
        {
            "title": _text(item.get("title")),
            "url": _text(item.get("url")),
            "snippet": _text(item.get("snippet")),
        }
        for item in result.get("items") or []
        if isinstance(item, dict)
    ]
    status, _ = _status(items, True)
    return _source("qwant", "Qwant", "phone-network", status, items)


def _grep_app_source(number: str, digits: str) -> dict[str, Any]:
    try:
        result = phone2_grep_app_search(number)
    except Exception as exc:  # noqa: BLE001 - fonte não quebra as outras
        return _source("grep.app", "grep.app", "phone-network", "error", [], str(exc))
    if not result.get("ok"):
        return _source(
            "grep.app", "grep.app", "phone-network", "error", [],
            _text(result.get("error")) or "a fonte não respondeu",
        )
    search_url = "https://grep.app/search?q=" + quote_plus(digits)
    items = []
    for hit in result.get("hits") or []:
        if not isinstance(hit, dict):
            continue
        repo = _text(hit.get("repo"))
        path = _text(hit.get("path"))
        title = f"{repo}/{path}" if path else repo
        items.append({"title": title, "url": search_url, "snippet": _text(hit.get("snippet"))})
    status, _ = _status(items, True)
    return _source("grep.app", "grep.app", "phone-network", status, items)


def _bluesky_source(number: str) -> dict[str, Any]:
    try:
        result = phone2_bluesky_search(number)
    except Exception as exc:  # noqa: BLE001 - fonte não quebra as outras
        return _source("bluesky", "Bluesky", "phone-network", "error", [], str(exc))
    if not result.get("ok"):
        return _source(
            "bluesky", "Bluesky", "phone-network", "error", [],
            _text(result.get("error")) or "a fonte não respondeu",
        )
    items = []
    for post in result.get("posts") or []:
        if not isinstance(post, dict):
            continue
        handle = _text(post.get("author_handle"))
        name = _text(post.get("author_name")) or handle
        url = f"https://bsky.app/profile/{handle}" if handle else ""
        items.append({"title": name, "url": url, "snippet": _text(post.get("text"))})
    status, _ = _status(items, True)
    return _source("bluesky", "Bluesky", "phone-network", status, items)


def _temphone_source(number: str) -> dict[str, Any]:
    try:
        result = phone2_temphone_carrier(number)
    except Exception as exc:  # noqa: BLE001 - fonte não quebra as outras
        return _source("temphone", "temphonenumber", "phone-network", "error", [], str(exc))
    if not result.get("ok"):
        return _source(
            "temphone", "temphonenumber", "phone-network", "error", [],
            _text(result.get("error")) or "a fonte não respondeu",
        )
    carrier = _text(result.get("carrier")) or "Operadora desconhecida"
    snippet = _TEMPHONE_NOTE.format(
        line_type=_text(result.get("line_type")) or "desconhecido",
        country=_text(result.get("country")) or "desconhecido",
    )
    return _source(
        "temphone", "temphonenumber", "phone-network", "ok",
        [{"title": carrier, "url": "", "snippet": snippet}],
    )


# ---------------------------------------------------------------------------
# 9 conectores de tópico
# ---------------------------------------------------------------------------

def _topic_source(
    connector: Any,
    quoted: str,
    database: str | None,
    network_allowed: bool,
) -> dict[str, Any]:
    source_id = connector.connector_id
    name = connector.name or source_id
    if connector.requires_key:
        secret = _secret(database, connector.key_id)
        if not secret:
            return _source(
                source_id, name, "topic", "key-missing", [],
                "chave da fonte não configurada",
            )
    if connector.network and not network_allowed:
        return _source(
            source_id, name, "topic", "network-disabled", [],
            "rede desativada (intel.allow_network)",
        )
    context = ConnectorContext(database or "", "topic", quoted, None)
    if connector.key_id:
        secret = _secret(database, connector.key_id)
        if secret:
            context = replace(context, api_key=secret)
    try:
        findings = connector.run(context)
    except Exception as exc:  # noqa: BLE001 - fonte não quebra as outras
        return _source(source_id, name, "topic", "error", [], str(exc))
    items = []
    for finding in findings or []:
        data = finding.data if isinstance(getattr(finding, "data", None), dict) else {}
        title = _text(getattr(finding, "value", "")) or _text(data.get("title"))
        snippet = (
            _text(data.get("snippet"))
            or _text(data.get("desc"))
            or _text(data.get("text"))
        )
        items.append(
            {
                "title": title,
                "url": _text(getattr(finding, "source_url", "")),
                "snippet": snippet,
            }
        )
    status, _ = _status(items, True)
    return _source(source_id, name, "topic", status, items)


# ---------------------------------------------------------------------------
# Função pública
# ---------------------------------------------------------------------------

def phone_mentions(number: str, *, database: str | None = None) -> dict[str, Any]:
    """Busca menções públicas de um telefone, como texto citado.

    Valida o número (``ValidationError`` se inválido) e consulta as 13
    fontes em ordem: Qwant, grep.app, Bluesky, temphonenumber e os 9
    conectores de tópico, todos com o número nacional formatado entre
    aspas. Retorna ``{"e164", "quoted", "sources"}``; cada fonte tem
    ``{id, name, kind, status, items, error}`` e cada item tem
    ``{title, url, snippet}``. Nenhum item contém dono de linha,
    endereço ou CPF: os resultados são só menções públicas do número
    como texto.
    """
    e164 = normalize_e164(number)
    national = phone_format_national(number)
    quoted = f'"{national}"'
    digits = phone_country_info(number)["national_number"]

    sources: list[dict[str, Any]] = [
        _qwant_source(number),
        _grep_app_source(number, digits),
        _bluesky_source(number),
        _temphone_source(number),
    ]

    network_allowed = _network_allowed(database)
    by_id = {item.connector_id: item for item in connectors()}
    for source_id in TOPIC_CONNECTOR_IDS:
        connector = by_id.get(source_id)
        if connector is None:
            sources.append(
                _source(source_id, source_id, "topic", "error", [], "conector não registrado")
            )
            continue
        sources.append(_topic_source(connector, quoted, database, network_allowed))

    return {"e164": e164, "quoted": quoted, "sources": sources}
