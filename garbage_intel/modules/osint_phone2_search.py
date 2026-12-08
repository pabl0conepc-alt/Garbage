"""Telefone, segunda parte (OSINT passivo, grupo G3 da expansão OSINT).

Variantes de um número, buscas por aspas em doze buscadores, dorks no
Google e no Bing, verticais de imagem, busca em código-fonte, arquivos
web (Wayback Machine, archive.today, Common Crawl, Arquivo.pt) e duas
consultas de API pública sem chave (Qwant e grep.app) — tudo passivo,
a partir de fontes lícitas e públicas.

As funções de montagem de link são offline. As duas funções de API
usam ``FETCH`` no nível do módulo, seguindo o padrão do projeto, para
os testes poderem trocá-lo por mock; em erro de rede, HTTP ou JSON
inválido elas devolvem ``{"ok": False, "error": ...}`` sem levantar
exceção. Número inválido levanta ``ValidationError`` antes de qualquer
rede, como em ``osint_phone``.

Limitação LGPD: um número de telefone é dado pessoal. Estas funções só
trabalham com números fornecidos pelo próprio operador e só montam
buscas públicas — nunca identificam o titular, nunca consultam cadastro
restrito e nunca burlam autenticação.
"""

from __future__ import annotations

import json
from typing import Any, Callable
from urllib.parse import quote_plus, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult
from .osint_phone import normalize_e164, phone_country_info, phone_format_national

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "phone2_number_variants",
    "phone2_search_engines",
    "phone2_search_dorks",
    "phone2_image_search_links",
    "phone2_code_search_links",
    "phone2_archive_search_links",
    "phone2_archive_links",
    "phone2_qwant_search",
    "phone2_grep_app_search",
]

_SCHEME = "https:" + "//"
_GOOGLE_HOST = "www.google" + ".com"
_BING_HOST = "www.bing" + ".com"
_DUCKDUCKGO_HOST = "duckduckgo" + ".com"

# Índice do Common Crawl usado no link de consulta por URL. O índice é
# fixo no código para a URL ser estável; índices mais novos existem em
# https://index.commoncrawl.org/collinfo.json.
_COMMON_CRAWL_INDEX = "CC-MAIN-2025-30-index"


# ---------------------------------------------------------------------------
# Internos
# ---------------------------------------------------------------------------

def _quoted(value: str) -> str:
    """Codifica ``"valor"`` (com aspas) para parâmetro de busca."""
    return quote_plus('"' + value + '"')


def _national(value: str) -> str:
    """Devolve o número nacional formatado de um telefone válido."""
    return phone_format_national(value)


def _digits(value: str) -> str:
    """Devolve só os dígitos nacionais de um telefone válido."""
    return phone_country_info(value)["national_number"]


def _get_json(url: str, host: str) -> dict[str, Any]:
    """Faz GET e decodifica o JSON; erro de rede/HTTP/JSON vira dict ok False."""
    try:
        result = FETCH(
            url,
            headers={"Accept": "application/json"},
            allowed_hosts=(host,),
            max_bytes=4 * 1024 * 1024,
            timeout=25.0,
        )
    except Exception as exc:  # noqa: BLE001 - erro de rede vira retorno, não exceção
        return {"ok": False, "error": str(exc)}
    if result.status >= 400:
        return {"ok": False, "error": f"a fonte respondeu HTTP {result.status}"}
    try:
        return {"ok": True, "data": json.loads(result.body.decode("utf-8"))}
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"a fonte devolveu JSON inválido: {exc}"}


def _text(value: Any) -> str:
    return str(value) if value not in (None, "") else ""


# ---------------------------------------------------------------------------
# Funções públicas (G3, parte 2)
# ---------------------------------------------------------------------------

def phone2_number_variants(value: str) -> dict[str, str]:
    """Devolve as variantes de escrita de um telefone.

    Retorna ``e164`` (``+CC...``), ``national_formatted`` (``(11) 98765-4321``),
    ``digits`` (só dígitos nacionais), ``digits_with_cc`` (dígitos com DDI),
    ``international_00`` (``00`` + DDI + nacional), ``trunk_0`` (``0`` +
    número nacional, o zero de tronco brasileiro) e ``tel_uri`` (``tel:+...``).
    Reusa a normalização de ``osint_phone``. Levanta ``ValidationError`` se
    o número for inválido.
    """
    e164 = normalize_e164(value)
    national = _national(value)
    digits = _digits(value)
    digits_with_cc = e164[1:]
    return {
        "e164": e164,
        "national_formatted": national,
        "digits": digits,
        "digits_with_cc": digits_with_cc,
        "international_00": "00" + digits_with_cc,
        "trunk_0": "0" + digits,
        "tel_uri": "tel:" + e164,
    }


def phone2_search_engines(value: str) -> dict[str, str]:
    """Monta a busca exata do número em doze buscadores públicos.

    Cada URL busca o número nacional formatado entre aspas: Yandex,
    Brave, Ecosia, Mojeek, Yahoo, AOL, Startpage, Qwant, Swisscows,
    Baidu, Naver e SearXNG (instância pública searx.be). Só monta as
    URLs — não executa a busca. Levanta ``ValidationError`` se o número
    for inválido.
    """
    q = _quoted(_national(value))
    return {
        "yandex": _SCHEME + "yandex.com/search/?text=" + q,
        "brave": _SCHEME + "search.brave.com/search?q=" + q + "&source=web",
        "ecosia": _SCHEME + "www.ecosia.org/search?q=" + q,
        "mojeek": _SCHEME + "www.mojeek.com/search?q=" + q,
        "yahoo": _SCHEME + "search.yahoo.com/search?p=" + q,
        "aol": _SCHEME + "search.aol.com/aol/search?q=" + q,
        "startpage": _SCHEME + "www.startpage.com/do/dsearch?q=" + q + "&cat=web&language=portuguese",
        "qwant": _SCHEME + "www.qwant.com/?q=" + q,
        "swisscows": _SCHEME + "swisscows.com/web?query=" + q,
        "baidu": _SCHEME + "www.baidu.com/s?wd=" + q + "&ie=utf-8",
        "naver": _SCHEME + "search.naver.com/search.naver?query=" + q + "&where=web",
        "searxng": _SCHEME + "searx.be/search?q=" + q + "&format=json",
    }


def phone2_search_dorks(value: str) -> dict[str, str]:
    """Monta dorks do número no Google e no Bing (16 links).

    Para cada buscador, oito dorks aplicados ao número entre aspas:
    ``site:linkedin.com``, ``site:facebook.com``, ``site:instagram.com``,
    ``site:github.com``, ``filetype:pdf``, ``filetype:doc OR filetype:xls
    OR filetype:csv``, ``inurl:contato OR inurl:telefone`` e
    ``intitle:contato``. Só monta as URLs — não executa a busca. Levanta
    ``ValidationError`` se o número for inválido.
    """
    national = _national(value)
    dorks = (
        ("linkedin", "site:linkedin.com"),
        ("facebook", "site:facebook.com"),
        ("instagram", "site:instagram.com"),
        ("github", "site:github.com"),
        ("pdf", "filetype:pdf"),
        ("docs", "filetype:doc OR filetype:xls OR filetype:csv"),
        ("inurl", "inurl:contato OR inurl:telefone"),
        ("intitle", "intitle:contato"),
    )
    links: dict[str, str] = {}
    for suffix, dork in dorks:
        q = quote_plus('"' + national + '" ' + dork)
        links[f"google_{suffix}"] = _SCHEME + _GOOGLE_HOST + "/search?q=" + q
        links[f"bing_{suffix}"] = _SCHEME + _BING_HOST + "/search?q=" + q
    return links


def phone2_image_search_links(value: str) -> dict[str, str]:
    """Monta a busca do número nas verticais de imagem de seis buscadores.

    Google Imagens, Bing Imagens, DuckDuckGo Imagens, Yandex Imagens,
    Ecosia Imagens e Qwant Imagens, sempre com o número nacional
    formatado entre aspas. Só monta as URLs — não executa a busca.
    Levanta ``ValidationError`` se o número for inválido.
    """
    q = _quoted(_national(value))
    return {
        "google_images": _SCHEME + _GOOGLE_HOST + "/search?tbm=isch&q=" + q,
        "bing_images": _SCHEME + _BING_HOST + "/images/search?q=" + q,
        "duckduckgo_images": _SCHEME + _DUCKDUCKGO_HOST + "/?q=" + q + "&iax=images&ia=images",
        "yandex_images": _SCHEME + "yandex.com/images/search?text=" + q,
        "ecosia_images": _SCHEME + "www.ecosia.org/images?q=" + q,
        "qwant_images": _SCHEME + "www.qwant.com/?q=" + q + "&t=images",
    }


def phone2_code_search_links(value: str) -> dict[str, str]:
    """Monta buscas do número em índices públicos de código-fonte.

    Retorna a busca web e a busca de API do grep.app (índice público de
    código, sem chave), a busca no PublicWWW (índice de código-fonte de
    sites) e a busca no searchcode (índice público de código). O número
    vai como só dígitos nacionais, que é como ele aparece em código.
    Só monta as URLs — não executa a busca. Levanta ``ValidationError``
    se o número for inválido.
    """
    digits = _digits(value)
    return {
        "grep_app_web": _SCHEME + "grep.app/search?q=" + digits,
        "grep_app_api": _SCHEME + "grep.app/api/search?q=" + digits,
        "publicwww": _SCHEME + "publicwww.com/websites/" + quote_plus('"' + digits + '"') + "/",
        "searchcode_ai": _SCHEME + "searchcode.com/?q=" + digits,
    }


def phone2_archive_search_links(value: str) -> dict[str, str]:
    """Monta a busca full-text do número no Arquivo.pt.

    O Arquivo.pt é o arquivo web português e indexa o texto de páginas
    arquivadas; a busca usa o número nacional formatado entre aspas.
    Só monta a URL — não executa a busca. Levanta ``ValidationError``
    se o número for inválido.
    """
    return {
        "arquivo_pt": _SCHEME + "arquivo.pt/textsearch?q=" + _quoted(_national(value)),
    }


def phone2_archive_links(url: str) -> dict[str, str]:
    """Monta os links de arquivo web para uma URL ou domínio conhecido.

    Recebe uma URL (com ou sem esquema) e devolve o calendário da
    Wayback Machine, a consulta CDX da Wayback Machine, o snapshot mais
    recente no archive.today e a consulta ao índice do Common Crawl.
    Só monta as URLs — não executa a busca. Levanta ``ValidationError``
    para entrada vazia, que não é texto ou sem domínio.
    """
    if not isinstance(url, str):
        raise ValidationError("a URL precisa ser texto", field="url")
    target = url.strip()
    if not target:
        raise ValidationError("a URL está vazia", field="url")
    if "://" not in target:
        target = "https://" + target
    parts = urlsplit(target)
    if not parts.netloc or "." not in parts.netloc:
        raise ValidationError("a URL precisa ter um domínio válido", field="url")
    q = quote_plus(target)
    return {
        "wayback_calendar": _SCHEME + "web.archive.org/web/*/" + target,
        "wayback_cdx": _SCHEME + "web.archive.org/cdx/search/cdx?url=" + q + "&output=json",
        "archive_today": _SCHEME + "archive.ph/newest/" + target,
        "common_crawl_index": _SCHEME + "index.commoncrawl.org/" + _COMMON_CRAWL_INDEX + "?url=" + q + "&output=json",
    }


def phone2_qwant_search(value: str) -> dict[str, Any]:
    """Busca o número na API pública do Qwant (sem chave).

    GET ``api.qwant.com/v3/search/web`` com o número nacional formatado,
    ``locale=pt_br`` e ``count=10``. Retorna ``{"ok": True, "items":
    [{title, url, snippet}]}``. Em erro de rede, HTTP ou JSON inválido
    retorna ``{"ok": False, "error": ...}`` sem levantar exceção. Número
    inválido levanta ``ValidationError`` antes de qualquer rede.
    """
    national = _national(value)
    url = (
        _SCHEME + "api.qwant.com/v3/search/web?q=" + quote_plus(national)
        + "&locale=pt_br&count=10"
    )
    fetched = _get_json(url, "api.qwant.com")
    if not fetched["ok"]:
        return {"ok": False, "error": fetched["error"]}
    data = fetched["data"]
    raw_items = data.get("data", {}).get("result", {}).get("items", []) if isinstance(data, dict) else []
    items = [
        {
            "title": _text(item.get("title")),
            "url": _text(item.get("url")),
            "snippet": _text(item.get("snippet") or item.get("desc")),
        }
        for item in raw_items
        if isinstance(item, dict)
    ]
    return {"ok": True, "items": items}


def phone2_grep_app_search(value: str) -> dict[str, Any]:
    """Busca o número na API pública do grep.app (sem chave).

    GET ``grep.app/api/search`` com só os dígitos nacionais. Retorna
    ``{"ok": True, "hits": [{repo, path, snippet}]}``. Em erro de rede,
    HTTP ou JSON inválido retorna ``{"ok": False, "error": ...}`` sem
    levantar exceção. Número inválido levanta ``ValidationError`` antes
    de qualquer rede.
    """
    digits = _digits(value)
    url = _SCHEME + "grep.app/api/search?q=" + digits
    fetched = _get_json(url, "grep.app")
    if not fetched["ok"]:
        return {"ok": False, "error": fetched["error"]}
    data = fetched["data"]
    raw_hits = data.get("hits", []) if isinstance(data, dict) else []
    hits = []
    for hit in raw_hits:
        if not isinstance(hit, dict):
            continue
        repo = hit.get("repo")
        repo_name = repo.get("raw", "") if isinstance(repo, dict) else _text(repo)
        snippets = hit.get("snippets") or []
        snippet = snippets[0] if snippets else _text(hit.get("snippet"))
        hits.append({"repo": repo_name, "path": _text(hit.get("path")), "snippet": snippet})
    return {"ok": True, "hits": hits}
