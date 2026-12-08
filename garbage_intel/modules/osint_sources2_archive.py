"""Conectores OSINT de arquivos, bibliotecas e livros (área 19.9 da expansão OSINT).

Cobre o Internet Archive (advancedsearch + metadados), Open Library
(busca de livros e autores, livro por ISBN), Gutendex (Project
Gutenberg), Europeana, Trove (National Library of Australia), DPLA,
Library of Congress (loc.gov), Chronicling America (via loc.gov), NARA
Catalog API, Gallica (BnF, via SRU), HathiTrust Bibliographic API e
Harvard LibraryCloud.

Limitação LGPD: estas fontes tratam de acervos públicos — livros,
jornais históricos, registros de governo e patrimônio cultural. Mesmo
assim, nomes de autores, criadores e pessoas citadas em registros são
dados pessoais: use apenas para investigação lícita, com finalidade
legítima, não cruze com dados restritos e não exponha dados de contato
que apareçam nas respostas. Nenhuma função aqui acessa contas,
assinaturas ou serviços autenticados; chaves de API, quando
necessárias, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON/XML inválido, timeout)
não levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (consulta vazia, ISBN malformado,
limite fora do intervalo, categoria desconhecida) levanta
``ValidationError``.

Avisos específicos:
- Trove: a chave gratuita expira em 12 meses e precisa ser renovada
  (o pedido de renovação é feito por e-mail, conforme o relatório de
  fontes); se a chave expirar, a API devolve 401/403 e a função
  devolve ``ok: False`` — basta renovar a chave e atualizar
  ``TROVE_API_KEY``.
- Library of Congress: um teste em dez/2026 relatou HTTP 403 por
  rede; 403 aqui é tratado como erro remoto normal, sem exceção.
- DPLA: o POST em ``api.dp.la`` serve só para pedir a chave
  (``POST /v2/api_key/<e-mail>``); a busca usa GET com ``api_key``.
- Chronicling America: o host antigo ``chroniclingamerica.loc.gov``
  foi aposentado em 2025; a coleção agora é acessada pela API
  unificada do loc.gov (``www.loc.gov/collections/chronicling-america/``).
- Harvard LibraryCloud: o ``net.fetch`` do projeto já envia um
  User-Agent padrão; sem ele a API devolve 403.

Endpoints: os caminhos usados são os das APIs públicas documentadas
de cada fonte (conforme a seção 19.9 do relatório de fontes OSINT).
A busca na web confirmou os endpoints de DPLA, NARA Catalog API,
Chronicling America (via loc.gov), Europeana e Harvard LibraryCloud;
para Internet Archive, Open Library, Gutendex, Trove, loc.gov,
Gallica (SRU) e HathiTrust a confirmação por busca não pôde ser
concluída no momento da escrita (timeout da ferramenta de busca),
por isso os caminhos seguem o relatório e a documentação pública
conhecida de cada API; se um endpoint mudar, a função devolve
``ok: False`` com o HTTP recebido em vez de levantar exceção.
"""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # Internet Archive
    "archive_search",
    "archive_metadata",
    # Open Library
    "openlibrary_search_books",
    "openlibrary_search_authors",
    "openlibrary_book_by_isbn",
    # Gutendex (Project Gutenberg)
    "gutendex_search",
    "gutendex_book",
    # Europeana
    "europeana_search",
    "europeana_record",
    # Trove
    "trove_search",
    # DPLA
    "dpla_search",
    "dpla_item",
    # Library of Congress
    "loc_search",
    "loc_item",
    # Chronicling America (via loc.gov)
    "chronicling_search",
    # NARA Catalog API
    "nara_search",
    "nara_record",
    # Gallica (BnF)
    "gallica_search",
    # HathiTrust Bibliographic API
    "hathitrust_volume",
    # Harvard LibraryCloud
    "harvard_search",
]

SOURCES: dict[str, dict[str, Any]] = {
    "archive": {
        "name": "Internet Archive",
        "url": "https://archive.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["archive_search", "archive_metadata"],
    },
    "openlibrary": {
        "name": "Open Library",
        "url": "https://openlibrary.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 1 req/s (3 com User-Agent)",
        "functions": [
            "openlibrary_search_books",
            "openlibrary_search_authors",
            "openlibrary_book_by_isbn",
        ],
    },
    "gutendex": {
        "name": "Gutendex (Project Gutenberg)",
        "url": "https://gutendex.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["gutendex_search", "gutendex_book"],
    },
    "europeana": {
        "name": "Europeana",
        "url": "https://www.europeana.eu",
        "needs_key": True,
        "free_tier": "chave grátis",
        "functions": ["europeana_search", "europeana_record"],
    },
    "trove": {
        "name": "Trove (National Library of Australia)",
        "url": "https://trove.nla.gov.au",
        "needs_key": True,
        "free_tier": "chave grátis (expira em 12 meses; renovar por e-mail)",
        "functions": ["trove_search"],
    },
    "dpla": {
        "name": "DPLA",
        "url": "https://dp.la",
        "needs_key": True,
        "free_tier": "chave grátis (pedido por POST p/ api.dp.la)",
        "functions": ["dpla_search", "dpla_item"],
    },
    "loc": {
        "name": "Library of Congress",
        "url": "https://www.loc.gov",
        "needs_key": False,
        "free_tier": "JSON público, sem chave",
        "functions": ["loc_search", "loc_item"],
    },
    "chronicling": {
        "name": "Chronicling America",
        "url": "https://www.loc.gov/collections/chronicling-america",
        "needs_key": False,
        "free_tier": "grátis, sem chave (via loc.gov)",
        "functions": ["chronicling_search"],
    },
    "nara": {
        "name": "NARA Catalog API",
        "url": "https://catalog.archives.gov",
        "needs_key": True,
        "free_tier": "chave grátis (pedido por e-mail); 10k consultas/mês",
        "functions": ["nara_search", "nara_record"],
    },
    "gallica": {
        "name": "Gallica (BnF)",
        "url": "https://gallica.bnf.fr",
        "needs_key": False,
        "free_tier": "grátis, sem chave (SRU)",
        "functions": ["gallica_search"],
    },
    "hathitrust": {
        "name": "HathiTrust Bibliographic API",
        "url": "https://www.hathitrust.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave; busca só por OCLC/LCCN/ISBN",
        "functions": ["hathitrust_volume"],
    },
    "harvard": {
        "name": "Harvard LibraryCloud",
        "url": "https://library.harvard.edu",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 1 req/s, 300 req/5 min",
        "functions": ["harvard_search"],
    },
}

NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_ARCHIVE_API = "https://archive.org"
_ARCHIVE_HOST = ("archive.org",)
_OPENLIBRARY_API = "https://openlibrary.org"
_OPENLIBRARY_HOST = ("openlibrary.org",)
_GUTENDEX_API = "https://gutendex.com"
_GUTENDEX_HOST = ("gutendex.com",)
_EUROPEANA_API = "https://api.europeana.eu/record/v2"
_EUROPEANA_HOST = ("api.europeana.eu",)
_TROVE_API = "https://api.trove.nla.gov.au/v3"
_TROVE_HOST = ("api.trove.nla.gov.au",)
_DPLA_API = "https://api.dp.la/v2"
_DPLA_HOST = ("api.dp.la",)
_LOC_API = "https://www.loc.gov"
_LOC_HOST = ("www.loc.gov",)
_NARA_API = "https://catalog.archives.gov/api/v2"
_NARA_HOST = ("catalog.archives.gov",)
_GALLICA_API = "https://gallica.bnf.fr/SRU"
_GALLICA_HOST = ("gallica.bnf.fr",)
_HATHITRUST_API = "https://catalog.hathitrust.org/api/volumes"
_HATHITRUST_HOST = ("catalog.hathitrust.org",)
_HARVARD_API = "https://api.lib.harvard.edu/v2"
_HARVARD_HOST = ("api.lib.harvard.edu",)

_ARCHIVE_MEDIATYPES = {
    "texts", "movies", "audio", "software", "image", "data",
    "collection", "web",
}
_TROVE_CATEGORIES = {
    "all", "newspaper", "book", "picture", "article", "music",
    "map", "collection", "list", "people",
}
_GALLICA_FIELDS = {"title", "creator", "all"}
_HATHITRUST_ID_TYPES = {"isbn", "oclc", "lccn"}

_ISBN_RE = re.compile(r"\A(?:\d{9}[\dXx]|\d{13})\Z")
_NA_ID_RE = re.compile(r"\A\d+\Z")
_EUROPEANA_ID_RE = re.compile(r"\A\d+/.+\Z")

# ---------------------------------------------------------------------------
# Auxiliares de entrada e de HTTP
# ---------------------------------------------------------------------------

def _require_text(value: Any, name: str) -> str:
    """Exige texto não vazio; levanta ``ValidationError`` caso contrário."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser um texto não vazio")
    return value.strip()


def _require_limit(limit: Any, name: str = "limit", low: int = 1, high: int = 100) -> int:
    """Exige inteiro dentro do intervalo; levanta ``ValidationError``."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not low <= limit <= high:
        raise ValidationError(f"{name} deve ser um inteiro entre {low} e {high}")
    return limit


def _require_isbn(value: Any) -> str:
    """Exige ISBN-10 ou ISBN-13 (com ou sem hífens); levanta ``ValidationError``."""
    text = _require_text(value, "isbn")
    cleaned = text.replace("-", "").replace(" ", "").upper()
    if not _ISBN_RE.match(cleaned):
        raise ValidationError(f"ISBN inválido: {text} (esperado ISBN-10 ou ISBN-13)")
    return cleaned


def _require_choice(value: Any, options: set[str], name: str) -> str:
    """Normaliza opção de um conjunto; levanta ``ValidationError`` se inválida."""
    text = _require_text(value, name).lower()
    if text not in options:
        raise ValidationError(
            f"{name} inválido: {text} (opções: {', '.join(sorted(options))})"
        )
    return text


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
    }


def _ok(source: str, rate: dict[str, Any] | None = None, **data: Any) -> dict[str, Any]:
    """Monta retorno de sucesso: ``source`` + ``ok`` + dados + rate limit."""
    out: dict[str, Any] = {"source": source, "ok": True}
    out.update(data)
    out["rate_limit"] = rate or {"remaining": None, "reset": None, "retry_after": None}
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
    out["rate_limit"] = rate or {"remaining": None, "reset": None, "retry_after": retry_after}
    return out


def _fetch_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET JSON via FETCH; erro remoto vira dict, nunca exceção.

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
            method="GET",
            headers=request_headers,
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


def _fetch_xml(
    source: str,
    url: str,
    hosts: tuple[str, ...],
) -> tuple[ET.Element | None, dict[str, Any] | None]:
    """GET de XML via FETCH; erro remoto ou XML inválido vira dict.

    Retorna ``(raiz, None)`` ou ``(None, erro)``; HTTP 404 devolve o
    marcador ``_not_found`` como :func:`_fetch_json`.
    """
    try:
        result = FETCH(
            url,
            method="GET",
            headers={"Accept": "application/xml"},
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
    if result.status >= 400:
        return None, _fail(
            source, f"{source} respondeu HTTP {result.status}",
            rate=rate, status=result.status,
        )
    try:
        return ET.fromstring(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, ET.ParseError):
        return None, _fail(source, f"{source} retornou XML inválido", rate=rate)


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


def _clean_text(value: Any) -> str | None:
    """Normaliza texto: tira espaços em branco das pontas e achata quebras."""
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split())
    return cleaned or None


def _first_text(value: Any) -> str | None:
    """Extrai o primeiro texto de str, lista ou dict com chaves comuns."""
    if isinstance(value, str):
        return _clean_text(value)
    if isinstance(value, dict):
        for key in ("value", "$", "text", "#text"):
            if key in value:
                found = _first_text(value[key])
                if found is not None:
                    return found
        return None
    if isinstance(value, list):
        for item in value:
            found = _first_text(item)
            if found is not None:
                return found
    return None


def _text_list(value: Any) -> list[str]:
    """Normaliza str/lista de str para lista de textos limpos."""
    if isinstance(value, str):
        cleaned = _clean_text(value)
        return [cleaned] if cleaned else []
    if isinstance(value, list):
        out = []
        for item in value:
            text = _first_text(item)
            if text is not None:
                out.append(text)
        return out
    return []


def _local_name(tag: str) -> str:
    """Devolve o nome local de uma tag XML, sem o namespace."""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _xml_find_all(element: ET.Element, name: str) -> list[ET.Element]:
    """Encontra descendentes cuja tag local é ``name`` (ignora namespace)."""
    return [child for child in element.iter() if _local_name(child.tag) == name]


def _xml_text(element: ET.Element, name: str) -> str | None:
    """Texto do primeiro descendente com nome local ``name``."""
    for child in element.iter():
        if _local_name(child.tag) == name and child.text:
            return _clean_text(child.text)
    return None

# ---------------------------------------------------------------------------
# Internet Archive (advancedsearch + metadados)
# ---------------------------------------------------------------------------

def archive_search(query: str, limit: int = 10,
                   mediatype: str | None = None) -> dict[str, Any]:
    """Busca itens no Internet Archive (advancedsearch, sem chave).

    ``mediatype`` opcional filtra por tipo (``texts``, ``movies``,
    ``audio``, ``software``, ``image``, ``data``, ``collection``,
    ``web``). Retorna total e até ``limit`` itens (1..100) com
    identificador, título, criador, tipo de mídia, ano e URL.
    Levanta ``ValidationError`` para consulta vazia, limite fora de
    1..100 ou tipo de mídia desconhecido.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    media = None
    if mediatype is not None:
        media = _require_choice(mediatype, _ARCHIVE_MEDIATYPES, "mediatype")
    search = f"({text})" if media is None else f"mediatype:{media} AND ({text})"
    fields = ("identifier", "title", "creator", "mediatype", "year",
              "description", "downloads", "publicdate")
    fl = "".join(f"&fl%5B%5D={quote(field)}" for field in fields)
    url = (f"{_ARCHIVE_API}/advancedsearch.php?q={quote(search)}"
           f"{fl}&rows={limit}&page=1&output=json")
    data, err = _fetch_json("archive", url, _ARCHIVE_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict) or not isinstance(data.get("response"), dict):
        return _fail("archive", "resposta inesperada do Internet Archive")
    response = data["response"]
    items = []
    for doc in response.get("docs") or []:
        if not isinstance(doc, dict):
            continue
        identifier = doc.get("identifier")
        items.append({
            "identifier": identifier,
            "title": _first_text(doc.get("title")),
            "creator": _first_text(doc.get("creator")),
            "mediatype": _first_text(doc.get("mediatype")),
            "year": _first_text(doc.get("year")),
            "description": _first_text(doc.get("description")),
            "downloads": _as_int(doc.get("downloads")),
            "publicdate": _first_text(doc.get("publicdate")),
            "url": f"https://archive.org/details/{identifier}" if identifier else None,
        })
    return _ok("archive", query=text, mediatype=media,
               total=_as_int(response.get("numFound")), items=items)


def archive_metadata(identifier: str) -> dict[str, Any]:
    """Metadados e arquivos de um item do Internet Archive (sem chave).

    ``identifier`` é o identificador do item (ex.: ``adventures_sherlock_...``).
    Retorna título, criador, tipo de mídia, ano, descrição, licença e a
    contagem de arquivos. Item inexistente retorna ``found: False``.
    Levanta ``ValidationError`` para identificador vazio.
    """
    value = _require_text(identifier, "identifier")
    data, err = _fetch_json(
        "archive", f"{_ARCHIVE_API}/metadata/{quote(value)}", _ARCHIVE_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("archive", identifier=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("archive", "resposta inesperada do Internet Archive")
    metadata = data.get("metadata") or {}
    if not isinstance(metadata, dict) or not metadata:
        return _ok("archive", identifier=value, found=False)
    files = data.get("files") or []
    return _ok(
        "archive", identifier=value, found=True,
        title=_first_text(metadata.get("title")),
        creator=_first_text(metadata.get("creator")),
        mediatype=_first_text(metadata.get("mediatype")),
        year=_first_text(metadata.get("year")),
        description=_first_text(metadata.get("description")),
        license=_first_text(metadata.get("licenseurl")),
        uploader=_first_text(metadata.get("uploader")),
        file_count=len(files) if isinstance(files, list) else None,
        url=f"https://archive.org/details/{value}",
    )


# ---------------------------------------------------------------------------
# Open Library
# ---------------------------------------------------------------------------

def openlibrary_search_books(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca livros na Open Library (sem chave).

    Retorna total e até ``limit`` livros (1..100) com chave, título,
    autores, primeiro ano de publicação, ISBNs, editora e capa.
    Levanta ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "openlibrary",
        f"{_OPENLIBRARY_API}/search.json?q={quote(text)}&limit={limit}",
        _OPENLIBRARY_HOST,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("openlibrary", "resposta inesperada da Open Library")
    books = []
    for doc in data.get("docs") or []:
        if not isinstance(doc, dict):
            continue
        books.append({
            "key": doc.get("key"),
            "title": _first_text(doc.get("title")),
            "authors": _text_list(doc.get("author_name")),
            "first_publish_year": _as_int(doc.get("first_publish_year")),
            "isbns": _text_list(doc.get("isbn")),
            "publisher": _first_text(doc.get("publisher")),
            "language": _text_list(doc.get("language")),
            "edition_count": _as_int(doc.get("edition_count")),
            "cover_id": _as_int(doc.get("cover_i")),
        })
    return _ok("openlibrary", query=text,
               total=_as_int(data.get("numFound")), books=books)


def openlibrary_search_authors(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca autores na Open Library (sem chave).

    Retorna total e até ``limit`` autores (1..100) com chave, nome,
    obra mais conhecida, contagem de obras e datas de nascimento e morte.
    Levanta ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "openlibrary",
        f"{_OPENLIBRARY_API}/search/authors.json?q={quote(text)}&limit={limit}",
        _OPENLIBRARY_HOST,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("openlibrary", "resposta inesperada da Open Library")
    authors = []
    for doc in data.get("docs") or []:
        if not isinstance(doc, dict):
            continue
        authors.append({
            "key": doc.get("key"),
            "name": _first_text(doc.get("name")),
            "top_work": _first_text(doc.get("top_work")),
            "work_count": _as_int(doc.get("work_count")),
            "birth_date": _first_text(doc.get("birth_date")),
            "death_date": _first_text(doc.get("death_date")),
        })
    return _ok("openlibrary", query=text,
               total=_as_int(data.get("numFound")), authors=authors)


def openlibrary_book_by_isbn(isbn: str) -> dict[str, Any]:
    """Livro por ISBN na Open Library (sem chave).

    Retorna título, autores, data e editora de publicação, número de
    páginas e capa. ISBN sem registro retorna ``found: False``.
    Levanta ``ValidationError`` para ISBN inválido.
    """
    value = _require_isbn(isbn)
    data, err = _fetch_json(
        "openlibrary",
        f"{_OPENLIBRARY_API}/api/books?bibkeys=ISBN:{value}&format=json&jscmd=data",
        _OPENLIBRARY_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("openlibrary", isbn=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("openlibrary", "resposta inesperada da Open Library")
    book = data.get(f"ISBN:{value}")
    if not isinstance(book, dict):
        return _ok("openlibrary", isbn=value, found=False)
    authors = [
        _first_text(author.get("name"))
        for author in book.get("authors") or []
        if isinstance(author, dict) and _first_text(author.get("name"))
    ]
    publishers = [
        _first_text(pub.get("name"))
        for pub in book.get("publishers") or []
        if isinstance(pub, dict) and _first_text(pub.get("name"))
    ]
    cover = book.get("cover") or {}
    return _ok(
        "openlibrary", isbn=value, found=True,
        title=_first_text(book.get("title")),
        authors=authors,
        publish_date=_first_text(book.get("publish_date")),
        publishers=publishers,
        number_of_pages=_as_int(book.get("number_of_pages")),
        cover_url=_first_text(cover.get("large") or cover.get("medium") or cover.get("small"))
        if isinstance(cover, dict) else None,
        url=_first_text(book.get("url")),
    )


# ---------------------------------------------------------------------------
# Gutendex (Project Gutenberg)
# ---------------------------------------------------------------------------

def _gutendex_parse_book(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um livro da resposta do Gutendex."""
    authors = []
    for author in item.get("authors") or []:
        if not isinstance(author, dict):
            continue
        authors.append({
            "name": _first_text(author.get("name")),
            "birth_year": _as_int(author.get("birth_year")),
            "death_year": _as_int(author.get("death_year")),
        })
    formats = item.get("formats") or {}
    downloads = {}
    if isinstance(formats, dict):
        for mime in ("text/plain", "text/html", "application/epub+zip",
                     "application/x-mobipocket-ebook"):
            if formats.get(mime):
                downloads[mime] = formats[mime]
    return {
        "id": _as_int(item.get("id")),
        "title": _first_text(item.get("title")),
        "authors": authors,
        "languages": _text_list(item.get("languages")),
        "subjects": _text_list(item.get("subjects")),
        "bookshelves": _text_list(item.get("bookshelves")),
        "download_count": _as_int(item.get("download_count")),
        "downloads": downloads,
        "url": f"https://www.gutenberg.org/ebooks/{item.get('id')}"
        if _as_int(item.get("id")) is not None else None,
    }


def gutendex_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca livros de domínio público no Gutendex (sem chave).

    Retorna total e até ``limit`` livros (1..32, uma página da API)
    com título, autores, idiomas, assuntos, contagem de downloads e
    links de download em texto/HTML/ePub. Levanta ``ValidationError``
    para consulta vazia ou limite fora de 1..32.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit, high=32)
    data, err = _fetch_json(
        "gutendex", f"{_GUTENDEX_API}/books/?search={quote(text)}", _GUTENDEX_HOST
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("gutendex", "resposta inesperada do Gutendex")
    books = []
    for item in (data.get("results") or [])[:limit]:
        if isinstance(item, dict):
            books.append(_gutendex_parse_book(item))
    return _ok("gutendex", query=text,
               total=_as_int(data.get("count")), books=books)


def gutendex_book(book_id: int) -> dict[str, Any]:
    """Livro do Project Gutenberg por ID do Gutendex (sem chave).

    Retorna os mesmos campos de :func:`gutendex_search` para um único
    livro. ID inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para ID fora de 1..1.000.000.
    """
    if isinstance(book_id, bool) or not isinstance(book_id, int) or not 1 <= book_id <= 1_000_000:
        raise ValidationError("book_id deve ser um inteiro entre 1 e 1000000")
    data, err = _fetch_json(
        "gutendex", f"{_GUTENDEX_API}/books/{book_id}/", _GUTENDEX_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("gutendex", book_id=book_id, found=False)
        return err
    if not isinstance(data, dict) or "id" not in data:
        return _fail("gutendex", "resposta inesperada do Gutendex")
    out = _gutendex_parse_book(data)
    out["found"] = True
    return _ok("gutendex", **out)

# ---------------------------------------------------------------------------
# Europeana
# ---------------------------------------------------------------------------

def europeana_search(query: str, limit: int = 10,
                     media_type: str | None = None) -> dict[str, Any]:
    """Busca itens de patrimônio cultural na Europeana (chave grátis).

    Chave em ``EUROPEANA_API_KEY``. ``media_type`` opcional filtra por
    ``IMAGE``, ``TEXT``, ``VIDEO``, ``SOUND`` ou ``3D``. Retorna total
    e até ``limit`` itens (1..100) com título, criadores, provedor,
    tipo, ano, miniatura e link. Levanta ``ValidationError`` para
    consulta vazia, limite fora de 1..100 ou tipo de mídia inválido.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    media = None
    if media_type is not None:
        media = _require_choice(
            media_type, {"image", "text", "video", "sound", "3d"}, "media_type"
        ).upper()
    key = _api_key("EUROPEANA_API_KEY")
    if key is None:
        return _missing_key("europeana", "EUROPEANA_API_KEY")
    url = (f"{_EUROPEANA_API}/search.json?wskey={quote(key)}"
           f"&query={quote(text)}&rows={limit}&profile=rich")
    if media is not None:
        url += f"&qf=TYPE:{media}"
    data, err = _fetch_json("europeana", url, _EUROPEANA_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("europeana", "resposta inesperada da Europeana")
    if data.get("success") is False:
        return _fail("europeana",
                     f"Europeana respondeu: {_first_text(data.get('error')) or 'erro desconhecido'}")
    items = []
    for item in data.get("items") or []:
        if not isinstance(item, dict):
            continue
        items.append({
            "id": _first_text(item.get("id")),
            "title": _first_text(item.get("title")),
            "creators": _text_list(item.get("dcCreator")),
            "data_provider": _first_text(item.get("dataProvider")),
            "provider": _first_text(item.get("provider")),
            "type": _first_text(item.get("type")),
            "year": _first_text(item.get("year")),
            "rights": _first_text(item.get("rights")),
            "preview": _first_text(item.get("edmPreview")),
            "link": _first_text(item.get("guid")),
        })
    return _ok("europeana", query=text, media_type=media,
               total=_as_int(data.get("totalResults")), items=items)


def europeana_record(record_id: str) -> dict[str, Any]:
    """Registro único da Europeana por ID (chave grátis).

    ``record_id`` no formato ``dataset/registro`` (ex.:
    ``9200338/SK_A_3262``), como aparece no campo ``id`` da busca.
    Retorna título, tipo, provedor, ano e link. Registro inexistente
    retorna ``found: False``. Levanta ``ValidationError`` para ID fora
    do formato.
    """
    value = _require_text(record_id, "record_id").lstrip("/")
    if not _EUROPEANA_ID_RE.match(value):
        raise ValidationError(
            f"record_id inválido: {record_id} (esperado dataset/registro, ex.: 9200338/SK_A_3262)"
        )
    key = _api_key("EUROPEANA_API_KEY")
    if key is None:
        return _missing_key("europeana", "EUROPEANA_API_KEY")
    data, err = _fetch_json(
        "europeana",
        f"{_EUROPEANA_API}/{quote(value, safe='/')}.json?wskey={quote(key)}",
        _EUROPEANA_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("europeana", record_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("europeana", "resposta inesperada da Europeana")
    record = data.get("object") if isinstance(data.get("object"), dict) else data
    if not record:
        return _ok("europeana", record_id=value, found=False)
    return _ok(
        "europeana", record_id=value, found=True,
        title=_first_text(record.get("title")),
        type=_first_text(record.get("type")),
        data_provider=_first_text(record.get("dataProvider")),
        provider=_first_text(record.get("provider")),
        year=_first_text(record.get("year")),
        rights=_first_text(record.get("rights")),
        preview=_first_text(record.get("edmPreview")),
        link=_first_text(record.get("guid")),
    )


# ---------------------------------------------------------------------------
# Trove (National Library of Australia)
# ---------------------------------------------------------------------------

def trove_search(query: str, category: str = "all",
                 limit: int = 10) -> dict[str, Any]:
    """Busca no Trove, da National Library of Australia (chave grátis).

    Chave em ``TROVE_API_KEY``. A chave gratuita expira em 12 meses:
    renove por e-mail e atualize a variável de ambiente. ``category``
    pode ser ``all``, ``newspaper``, ``book``, ``picture``,
    ``article``, ``music``, ``map``, ``collection``, ``list`` ou
    ``people``. Retorna total e até ``limit`` obras (1..100) com título,
    contribuidor, ano, tipo e URL. Levanta ``ValidationError`` para
    consulta vazia, limite fora de 1..100 ou categoria desconhecida.
    """
    text = _require_text(query, "query")
    chosen = _require_choice(category, _TROVE_CATEGORIES, "category")
    limit = _require_limit(limit)
    key = _api_key("TROVE_API_KEY")
    if key is None:
        return _missing_key("trove", "TROVE_API_KEY")
    if chosen == "all":
        categories = "all"
    else:
        categories = chosen
    url = (f"{_TROVE_API}/result?key={quote(key)}&q={quote(text)}"
           f"&category={categories}&encoding=json&n={limit}")
    data, err = _fetch_json("trove", url, _TROVE_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("trove", "resposta inesperada do Trove")
    works = []
    total = None
    categories_data = data.get("category")
    if isinstance(categories_data, dict):
        categories_data = [categories_data]
    if isinstance(categories_data, list):
        for group in categories_data:
            if not isinstance(group, dict):
                continue
            records = group.get("records") or {}
            if isinstance(records, dict):
                count = _as_int(records.get("total"))
                if count is not None:
                    total = count if total is None else total + count
                for work in records.get("work") or []:
                    if not isinstance(work, dict):
                        continue
                    works.append({
                        "id": _first_text(work.get("id")),
                        "title": _first_text(work.get("title")),
                        "contributor": _text_list(work.get("contributor")),
                        "issued": _first_text(work.get("issued")),
                        "type": _first_text(work.get("type")),
                        "url": _first_text(work.get("troveUrl") or work.get("url")),
                        "category": _first_text(group.get("name")),
                    })
    return _ok("trove", query=text, category=chosen,
               total=total, works=works[:limit])


# ---------------------------------------------------------------------------
# DPLA
# ---------------------------------------------------------------------------

def _dpla_parse_item(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um item da resposta da DPLA."""
    source = item.get("sourceResource") or {}
    if not isinstance(source, dict):
        source = {}
    provider = item.get("provider") or {}
    return {
        "id": _first_text(item.get("id")),
        "title": _first_text(source.get("title")),
        "creator": _text_list(source.get("creator")),
        "description": _first_text(source.get("description")),
        "date": _first_text(source.get("date")),
        "type": _text_list(source.get("type")),
        "publisher": _first_text(source.get("publisher")),
        "subject": _text_list(source.get("subject")),
        "rights": _first_text(source.get("rights")),
        "provider": _first_text(provider.get("name")) if isinstance(provider, dict) else None,
        "data_provider": _first_text(item.get("dataProvider")),
        "is_shown_at": _first_text(item.get("isShownAt")),
        "object_url": _first_text(item.get("object")),
    }


def dpla_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca itens na DPLA (chave grátis, pedido por POST p/ api.dp.la).

    Chave em ``DPLA_API_KEY`` — peça com
    ``POST https://api.dp.la/v2/api_key/<seu-e-mail>``; a DPLA envia
    a chave de 32 caracteres por e-mail. Retorna total e até ``limit``
    itens (1..100) com título, criador, descrição, data, provedor e
    link para o item no acervo de origem. Levanta ``ValidationError``
    para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    key = _api_key("DPLA_API_KEY")
    if key is None:
        return _missing_key("dpla", "DPLA_API_KEY")
    url = (f"{_DPLA_API}/items?q={quote(text)}"
           f"&api_key={quote(key)}&page_size={limit}")
    data, err = _fetch_json("dpla", url, _DPLA_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("dpla", "resposta inesperada da DPLA")
    items = [
        _dpla_parse_item(item)
        for item in data.get("docs") or []
        if isinstance(item, dict)
    ]
    return _ok("dpla", query=text,
               total=_as_int(data.get("count")), items=items)


def dpla_item(item_id: str) -> dict[str, Any]:
    """Item único da DPLA por ID (chave grátis).

    Retorna os mesmos campos de :func:`dpla_search` para um único
    item. ID inexistente retorna ``found: False``. Levanta
    ``ValidationError`` para ID vazio.
    """
    value = _require_text(item_id, "item_id")
    key = _api_key("DPLA_API_KEY")
    if key is None:
        return _missing_key("dpla", "DPLA_API_KEY")
    data, err = _fetch_json(
        "dpla", f"{_DPLA_API}/items/{quote(value)}?api_key={quote(key)}", _DPLA_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("dpla", item_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("dpla", "resposta inesperada da DPLA")
    docs = data.get("docs")
    item = docs[0] if isinstance(docs, list) and docs and isinstance(docs[0], dict) else data
    out = _dpla_parse_item(item)
    out["found"] = True
    return _ok("dpla", **out)

# ---------------------------------------------------------------------------
# Library of Congress (loc.gov)
# ---------------------------------------------------------------------------

def _loc_parse_result(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um resultado da API JSON do loc.gov."""
    item_data = item.get("item") or {}
    if not isinstance(item_data, dict):
        item_data = {}
    return {
        "id": _first_text(item.get("id")),
        "title": _first_text(item.get("title")),
        "date": _first_text(item.get("date")),
        "url": _first_text(item.get("url")),
        "item_url": _first_text(item_data.get("url")),
        "access_restricted": item.get("access_restricted"),
        "subjects": _text_list(item.get("subjects")),
        "language": _text_list(item.get("language")),
        "original_format": _text_list(item.get("original_format")),
    }


def loc_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca no acervo da Library of Congress (JSON público, sem chave).

    Retorna total e até ``limit`` resultados (1..100) com título, data,
    URL e formato original. Um teste em dez/2026 relatou HTTP 403 por
    rede em algumas redes; 403 é tratado como erro remoto normal
    (``ok: False``). Levanta ``ValidationError`` para consulta vazia
    ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "loc",
        f"{_LOC_API}/search/?q={quote(text)}&fo=json&c={limit}&at=results,pagination",
        _LOC_HOST,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("loc", "resposta inesperada da Library of Congress")
    pagination = data.get("pagination") or {}
    results = [
        _loc_parse_result(item)
        for item in data.get("results") or []
        if isinstance(item, dict)
    ]
    total = _as_int(pagination.get("total")) if isinstance(pagination, dict) else None
    return _ok("loc", query=text, total=total, results=results)


def loc_item(item_id: str) -> dict[str, Any]:
    """Item único da Library of Congress por ID (sem chave).

    ``item_id`` é o identificador que aparece no campo ``id`` da busca
    (ex.: ``sn83045462``). Retorna título, data, URL, descrição,
    assuntos e idioma. ID inexistente retorna ``found: False``.
    Levanta ``ValidationError`` para ID vazio.
    """
    value = _require_text(item_id, "item_id").lstrip("/")
    if value.startswith("item/"):
        value = value[5:]
    data, err = _fetch_json(
        "loc", f"{_LOC_API}/item/{quote(value)}/?fo=json", _LOC_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("loc", item_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("loc", "resposta inesperada da Library of Congress")
    item = data.get("item") or {}
    if not isinstance(item, dict) or not item:
        return _ok("loc", item_id=value, found=False)
    return _ok(
        "loc", item_id=value, found=True,
        title=_first_text(item.get("title")),
        date=_first_text(item.get("date")),
        url=_first_text(item.get("url")),
        description=_first_text(item.get("description")),
        subjects=_text_list(item.get("subjects")),
        language=_text_list(item.get("language")),
        original_format=_text_list(item.get("original_format")),
        created_published=_first_text(item.get("created_published")),
    )


# ---------------------------------------------------------------------------
# Chronicling America (via loc.gov)
# ---------------------------------------------------------------------------

def chronicling_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca páginas de jornais históricos dos EUA, 1770–1963 (sem chave).

    Usa a API unificada do loc.gov — o host antigo
    ``chroniclingamerica.loc.gov`` foi aposentado em 2025. Busca em
    texto integral (OCR) de milhões de páginas digitalizadas. Retorna
    total e até ``limit`` resultados (1..100) com título, data, URL e
    link para a página. Levanta ``ValidationError`` para consulta vazia
    ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "chronicling",
        f"{_LOC_API}/collections/chronicling-america/?q={quote(text)}"
        f"&fo=json&c={limit}&at=results,pagination",
        _LOC_HOST,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("chronicling", "resposta inesperada da Library of Congress")
    pagination = data.get("pagination") or {}
    results = [
        _loc_parse_result(item)
        for item in data.get("results") or []
        if isinstance(item, dict)
    ]
    total = _as_int(pagination.get("total")) if isinstance(pagination, dict) else None
    return _ok("chronicling", query=text, total=total, results=results)


# ---------------------------------------------------------------------------
# NARA Catalog API
# ---------------------------------------------------------------------------

def _nara_parse_source(source: dict[str, Any]) -> dict[str, Any]:
    """Normaliza o ``_source`` de um registro do catálogo NARA."""
    return {
        "na_id": _first_text(source.get("naId")),
        "title": _first_text(source.get("title")),
        "description": _first_text(source.get("description")),
        "level": _first_text(source.get("level")),
        "type_of_materials": _text_list(source.get("typeOfMaterials")),
        "record_group": _first_text(source.get("recordGroupNumber")),
        "start_date": _first_text(source.get("startDate")),
        "end_date": _first_text(source.get("endDate")),
        "available_online": source.get("availableOnline"),
        "creators": _text_list(source.get("creators")),
    }


def nara_search(query: str, limit: int = 10,
                available_online: bool | None = None) -> dict[str, Any]:
    """Busca descrições de registros do governo dos EUA no NARA (chave grátis).

    Chave em ``NARA_API_KEY`` (pedido por e-mail a Catalog_API@nara.gov;
    10k consultas/mês). ``available_online`` filtra só registros com
    objetos digitais. Retorna total e até ``limit`` registros (1..100)
    com NAID, título, nível, tipo de material e datas. Levanta
    ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    key = _api_key("NARA_API_KEY")
    if key is None:
        return _missing_key("nara", "NARA_API_KEY")
    url = (f"{_NARA_API}/records/search?q={quote(text)}&pageSize={limit}")
    if available_online is not None:
        url += f"&availableOnline={'true' if available_online else 'false'}"
    data, err = _fetch_json(
        "nara", url, _NARA_HOST, headers={"x-api-key": key}
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("nara", "resposta inesperada do NARA")
    body = data.get("body") or {}
    hits = body.get("hits") or {} if isinstance(body, dict) else {}
    total = None
    if isinstance(hits, dict):
        total_info = hits.get("total") or {}
        total = _as_int(total_info.get("value")) if isinstance(total_info, dict) else None
    records = []
    if isinstance(hits, dict):
        for hit in hits.get("hits") or []:
            if not isinstance(hit, dict):
                continue
            source = hit.get("_source") or {}
            if isinstance(source, dict):
                records.append(_nara_parse_source(source))
    return _ok("nara", query=text, available_online=available_online,
               total=total, records=records)


def nara_record(na_id: str) -> dict[str, Any]:
    """Registro único do catálogo NARA por NAID (chave grátis).

    Retorna os mesmos campos de :func:`nara_search` para um único
    registro, mais o URL do catálogo. NAID inexistente retorna
    ``found: False``. Levanta ``ValidationError`` para NAID não numérico.
    """
    value = _require_text(na_id, "na_id")
    if not _NA_ID_RE.match(value):
        raise ValidationError(f"na_id inválido: {na_id} (esperado número, ex.: 596191)")
    key = _api_key("NARA_API_KEY")
    if key is None:
        return _missing_key("nara", "NARA_API_KEY")
    data, err = _fetch_json(
        "nara", f"{_NARA_API}/records/{quote(value)}", _NARA_HOST,
        headers={"x-api-key": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("nara", na_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("nara", "resposta inesperada do NARA")
    source = None
    body = data.get("body")
    if isinstance(body, dict):
        hits = body.get("hits") or {}
        if isinstance(hits, dict):
            hit_list = hits.get("hits") or []
            if hit_list and isinstance(hit_list[0], dict):
                source = hit_list[0].get("_source")
        if source is None and isinstance(body.get("_source"), dict):
            source = body["_source"]
    if source is None and isinstance(data.get("_source"), dict):
        source = data["_source"]
    if not isinstance(source, dict) or not source:
        return _ok("nara", na_id=value, found=False)
    out = _nara_parse_source(source)
    out["found"] = True
    out["url"] = f"https://catalog.archives.gov/id/{value}"
    return _ok("nara", **out)


# ---------------------------------------------------------------------------
# Gallica (BnF) — SRU
# ---------------------------------------------------------------------------

def gallica_search(query: str, limit: int = 10,
                   field: str = "all") -> dict[str, Any]:
    """Busca documentos digitalizados na Gallica, da BnF (sem chave, via SRU).

    ``field`` escolhe o índice CQL: ``all`` (todo o registro), ``title``
    (``dc.title``) ou ``creator`` (``dc.creator``). Retorna total e até
    ``limit`` documentos (1..100) com título, criador, data, tipo e
    identificador ARK. Levanta ``ValidationError`` para consulta vazia,
    limite fora de 1..100 ou campo desconhecido.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    chosen = _require_choice(field, _GALLICA_FIELDS, "field")
    escaped = text.replace('"', "")
    if chosen == "title":
        cql = f'dc.title all "{escaped}"'
    elif chosen == "creator":
        cql = f'dc.creator all "{escaped}"'
    else:
        cql = f'gallica all "{escaped}"'
    url = (f"{_GALLICA_API}?operation=searchRetrieve&version=1.2"
           f"&query={quote(cql)}&maximumRecords={limit}&recordSchema=dublincore")
    root, err = _fetch_xml("gallica", url, _GALLICA_HOST)
    if err is not None:
        return err
    if root is None:
        return _fail("gallica", "resposta inesperada da Gallica")
    total = None
    for element in root.iter():
        if _local_name(element.tag) == "numberOfRecords" and element.text:
            total = _as_int(element.text.strip())
            break
    documents = []
    for record in _xml_find_all(root, "record"):
        record_data = None
        for child in record.iter():
            if _local_name(child.tag) == "recordData":
                record_data = child
                break
        if record_data is None:
            continue
        identifiers = [
            _clean_text(elem.text)
            for elem in _xml_find_all(record_data, "identifier")
            if elem.text and _clean_text(elem.text)
        ]
        ark = next((i for i in identifiers if i.startswith("ark:/")), identifiers[0] if identifiers else None)
        documents.append({
            "title": _xml_text(record_data, "title"),
            "creator": _xml_text(record_data, "creator"),
            "date": _xml_text(record_data, "date"),
            "type": _xml_text(record_data, "type"),
            "language": _xml_text(record_data, "language"),
            "identifier": ark,
            "url": f"https://gallica.bnf.fr/{ark}" if ark else None,
        })
    return _ok("gallica", query=text, field=chosen, total=total, documents=documents)


# ---------------------------------------------------------------------------
# HathiTrust Bibliographic API
# ---------------------------------------------------------------------------

def hathitrust_volume(identifier: str, id_type: str = "isbn") -> dict[str, Any]:
    """Volume digitalizado no HathiTrust por identificador (sem chave).

    A API bibliográfica só busca por identificador: ``id_type`` pode
    ser ``isbn``, ``oclc`` ou ``lccn``. Retorna título, ISBNs, OCLCs,
    datas de publicação, URL do registro e os itens (``htid``,
    origem e código de direitos). Identificador sem volume retorna
    ``found: False``. Levanta ``ValidationError`` para identificador
    vazio ou tipo desconhecido.
    """
    value = _require_text(identifier, "identifier")
    chosen = _require_choice(id_type, _HATHITRUST_ID_TYPES, "id_type")
    if chosen == "isbn":
        value = _require_isbn(value)
    data, err = _fetch_json(
        "hathitrust",
        f"{_HATHITRUST_API}/brief/{chosen}/{quote(value, safe='')}.json",
        _HATHITRUST_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("hathitrust", identifier=value, id_type=chosen, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("hathitrust", "resposta inesperada do HathiTrust")
    records = data.get("records") or {}
    items = data.get("items") or []
    if not isinstance(records, dict) or not records:
        return _ok("hathitrust", identifier=value, id_type=chosen, found=False)
    first = next(iter(records.values()))
    if not isinstance(first, dict):
        return _ok("hathitrust", identifier=value, id_type=chosen, found=False)
    parsed_items = []
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            parsed_items.append({
                "htid": _first_text(item.get("htid")),
                "origin": _first_text(item.get("orig")),
                "rights_code": _first_text(item.get("rightsCode")),
                "last_update": _first_text(item.get("lastUpdate")),
            })
    return _ok(
        "hathitrust", identifier=value, id_type=chosen, found=True,
        title=_first_text(first.get("titles")),
        isbns=_text_list(first.get("isbns")),
        oclcs=_text_list(first.get("oclcs")),
        publish_dates=_text_list(first.get("publishDates")),
        record_url=_first_text(first.get("recordURL")),
        items=parsed_items,
    )


# ---------------------------------------------------------------------------
# Harvard LibraryCloud
# ---------------------------------------------------------------------------

def harvard_search(query: str | None = None, limit: int = 10,
                   title: str | None = None,
                   author: str | None = None) -> dict[str, Any]:
    """Busca registros das bibliotecas de Harvard no LibraryCloud (sem chave).

    Aceita busca por palavra-chave (``query``) e/ou por campo
    (``title`` e ``author``); ao menos um dos três é obrigatório.
    O JSON usado é o esquema Dublin Core (``items.dc.json``). Retorna
    total e até ``limit`` registros (1..100) com título, criadores,
    data, editora, tipo e identificadores. A API exige User-Agent
    (o ``net.fetch`` do projeto já envia um padrão) e limita a 1 req/s
    e 300 req/5 min. Levanta ``ValidationError`` sem nenhum critério
    ou com limite fora de 1..100.
    """
    limit = _require_limit(limit)
    params: list[str] = []
    if query is not None:
        text = _require_text(query, "query")
        params.append(f"q={quote(text)}")
    if title is not None:
        title_text = _require_text(title, "title")
        params.append(f"title={quote(title_text)}")
    if author is not None:
        author_text = _require_text(author, "author")
        params.append(f"name={quote(author_text)}")
    if not params:
        raise ValidationError("informe ao menos um de query, title ou author")
    url = f"{_HARVARD_API}/items.dc.json?{'&'.join(params)}&limit={limit}"
    data, err = _fetch_json("harvard", url, _HARVARD_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("harvard", "resposta inesperada do LibraryCloud")
    pagination = data.get("pagination") or {}
    items_block = data.get("items") or {}
    total = _as_int(pagination.get("numFound")) if isinstance(pagination, dict) else None
    records = []
    dc_list = items_block.get("dc") if isinstance(items_block, dict) else None
    if isinstance(dc_list, list):
        for item in dc_list:
            if not isinstance(item, dict):
                continue
            records.append({
                "title": _first_text(item.get("title")),
                "creators": _text_list(item.get("creator")),
                "date": _first_text(item.get("date")),
                "publisher": _first_text(item.get("publisher")),
                "type": _text_list(item.get("type")),
                "language": _text_list(item.get("language")),
                "identifiers": _text_list(item.get("identifier")),
                "subjects": _text_list(item.get("subject")),
            })
    return _ok("harvard", query=query, title=title, author=author,
               total=total, records=records)
