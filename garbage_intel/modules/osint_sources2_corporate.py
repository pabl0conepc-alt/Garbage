"""Conectores OSINT de empresas e registros (área 19.15 da expansão OSINT).

Cobre o grafo de beneficiário final (OpenOwnership Register), o índice
investigativo (OCCRP Aleph) e o registro de empresas da Dinamarca (CVR,
via a distribuição oficial system-to-system da Erhvervsstyrelsen).

Limitação LGPD: registros de empresas são, em regra, dados públicos —
nomes de empresas, números de registro e participações societárias são
publicados pelos próprios registros. Mesmo assim, beneficiários finais e
participantes são pessoas identificadas: use apenas para investigação
lícita, com finalidade legítima, não cruze com dados restritos e não
republique dados de contato pessoais que apareçam nas respostas. O Aleph
contém vazamentos e documentos sensíveis: alguns datasets são restritos
e o acesso é concedido apenas para pesquisa de interesse público — nunca
use os resultados como única base para decisões (não é solução de KYC) e
verifique cada achado na fonte original. Nenhuma função aqui acessa
contas ou serviços autenticados além das credenciais opcionais abaixo;
chaves e credenciais vêm de variáveis de ambiente, nunca fixas no código.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (texto vazio, número CVR fora do formato,
limite fora do intervalo) levanta ``ValidationError``.

Incertezas apuradas (anotadas aqui porque a confirmação ao vivo não foi
possível no momento da escrita):
- OpenOwnership: os caminhos seguem o relatório
  (``register.openownership.org/api/v0``: ``/search?q=`` e
  ``/entities/{id}``). A tentativa de abrir o endpoint devolveu HTTP 403
  da proteção anti-robô do site (não do API em si), e a busca na web não
  trouxe a documentação dos campos de resposta — por isso a leitura da
  resposta é defensiva (aceita as variações de formato conhecidas do
  BODS 0.2) e, se o formato mudar, a função devolve ``ok: False`` com o
  HTTP recebido em vez de levantar exceção.
- CVR: o relatório diz "grátis, sem chave", mas a API oficial
  (distribuição system-to-system, Elasticsearch 6.8) exige cadastro
  gratuito prévio na Erhvervsstyrelsen, que envia usuário e senha
  (aprovação em até ~3 semanas). As credenciais vão em
  ``CVR_USERNAME``/``CVR_PASSWORD``. O endpoint oficial é HTTP (não
  HTTPS): as credenciais trafegam em texto claro — trate-as como
  descartáveis e prefira usá-las só em rede confiável.
- Aleph: a busca pública funciona sem chave; a chave grátis
  (``ALEPH_API_KEY``, obtida no perfil do usuário em aleph.occrp.org)
  amplia o acesso a datasets restritos. O cabeçalho usado é
  ``Authorization: ApiKey <chave>``, conforme o alephclient oficial.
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
    # OpenOwnership Register
    "openownership_search",
    "openownership_entity",
    # OCCRP Aleph
    "aleph_search",
    "aleph_entity",
    "aleph_collections",
    # CVR (Dinamarca)
    "cvr_search",
    "cvr_company",
]

SOURCES: dict[str, dict[str, Any]] = {
    "openownership": {
        "name": "OpenOwnership Register",
        "url": "https://register.openownership.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["openownership_search", "openownership_entity"],
    },
    "aleph": {
        "name": "OCCRP Aleph",
        "url": "https://aleph.occrp.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave (público); chave grátis amplia para datasets restritos",
        "functions": ["aleph_search", "aleph_entity", "aleph_collections"],
    },
    "cvr": {
        "name": "CVR (Dinamarca) — Erhvervsstyrelsen",
        "url": "https://cvr.dk",
        "needs_key": True,
        "free_tier": "grátis, com cadastro gratuito (usuário/senha enviados após aprovação)",
        "functions": ["cvr_search", "cvr_company"],
    },
}

NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_OPENOWNERSHIP_API = "https://register.openownership.org/api/v0"
_OPENOWNERSHIP_HOST = ("register.openownership.org",)
_ALEPH_API = "https://aleph.occrp.org/api/2"
_ALEPH_HOST = ("aleph.occrp.org",)
_CVR_API = "http://distribution.virk.dk/cvr-permanent"
_CVR_HOST = ("distribution.virk.dk",)

_CVR_NUMBER_RE = re.compile(r"\A\d{8}\Z")
_OO_ENTITY_ID_RE = re.compile(r"\A[0-9A-Za-z_\-]+\Z")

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


def _require_cvr_number(value: Any) -> str:
    """Exige número CVR de 8 dígitos; levanta ``ValidationError``."""
    number = _require_text(value, "cvr_number")
    if not _CVR_NUMBER_RE.match(number):
        raise ValidationError("cvr_number deve ter 8 dígitos (ex.: 24256790)")
    return number


def _require_entity_id(value: Any, name: str = "entity_id") -> str:
    """Exige identificador de entidade não vazio; levanta ``ValidationError``."""
    entity_id = _require_text(value, name)
    if not _OO_ENTITY_ID_RE.match(entity_id):
        raise ValidationError(f"{name} inválido: {entity_id}")
    return entity_id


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
    method: str = "GET",
    body: bytes | None = None,
    allow_http: bool = False,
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
            allow_http=allow_http,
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
            source, f"{source} recusou a requisição (HTTP {result.status}); verifique as credenciais",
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


def _clean_text(value: Any) -> str | None:
    """Normaliza texto (tira espaços); ``None`` para vazio ou não-texto."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _first_text(data: Any, *keys: str) -> str | None:
    """Primeiro valor textual não vazio entre as chaves de um dict."""
    if not isinstance(data, dict):
        return None
    for key in keys:
        value = _clean_text(data.get(key))
        if value is not None:
            return value
    return None


# ---------------------------------------------------------------------------
# OpenOwnership Register (beneficiário final / UBO)
# ---------------------------------------------------------------------------

def _oo_summary(item: Any) -> dict[str, Any] | None:
    """Resumo de uma entidade do OpenOwnership (formato tolerante)."""
    if not isinstance(item, dict):
        return None
    entity_id = item.get("id")
    if entity_id is not None:
        entity_id = str(entity_id)
    return {
        "id": entity_id,
        "name": _first_text(item, "name", "title"),
        "type": _first_text(item, "type", "entity_type", "kind"),
        "jurisdiction": _first_text(item, "jurisdiction", "country", "country_code"),
        "source": _first_text(item, "source", "data_source"),
        "url": _first_text(item, "url"),
    }


def _oo_share(interest: Any) -> dict[str, Any]:
    """Participação de um interesse BODS (shareholding/voting_rights)."""
    if not isinstance(interest, dict):
        return {"type": None, "share": None}
    share = interest.get("share")
    share_value: Any = None
    if isinstance(share, dict):
        share_value = share.get("exact")
        if share_value is None:
            minimum = share.get("minimum")
            maximum = share.get("maximum")
            if minimum is not None or maximum is not None:
                share_value = {"minimum": minimum, "maximum": maximum}
    elif isinstance(share, (int, float, str)):
        share_value = share
    return {
        "type": _first_text(interest, "type"),
        "share": share_value,
    }


def _oo_interested_party(party: Any) -> dict[str, Any]:
    """Nome e tipo de uma parte interessada BODS (pessoa ou entidade)."""
    if not isinstance(party, dict):
        return {"name": None, "type": None}
    # BODS 0.2 aninha a descrição em "person" ou "entity"; versões antigas
    # usam "name" direto.
    for key in ("person", "entity", "interested_party"):
        nested = party.get(key)
        if isinstance(nested, dict):
            return {
                "name": _first_text(nested, "name", "full_name"),
                "type": nested.get("type") or key,
            }
    described = party.get("described_by_entity_statement") or party.get("described_by_person_statement")
    if isinstance(described, dict):
        return {
            "name": _first_text(described, "name", "full_name"),
            "type": described.get("type"),
        }
    return {
        "name": _first_text(party, "name", "full_name"),
        "type": _first_text(party, "type"),
    }


def _oo_owners(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai beneficiários de uma resposta de entidade (formato tolerante).

    Aceita declarações de propriedade/controle no formato BODS 0.2
    (``ownership_or_control_statements``) e variações com ``statements``
    ou ``interested_parties``.
    """
    statements: list[Any] = []
    for key in ("ownership_or_control_statements", "statements",
                "ownership_statements", "control_statements"):
        value = data.get(key)
        if isinstance(value, list):
            statements.extend(value)
    owners: list[dict[str, Any]] = []
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        party = _oo_interested_party(statement.get("interested_party"))
        interests = statement.get("interests")
        parsed_interests = [_oo_share(item) for item in interests] if isinstance(interests, list) else []
        owners.append({
            "name": party["name"],
            "type": party["type"],
            "interests": parsed_interests,
            "statement_id": _first_text(statement, "statement_id", "id"),
        })
    if not owners:
        # Variação simples: lista direta de partes interessadas.
        parties = data.get("interested_parties")
        if isinstance(parties, list):
            for party in parties:
                parsed = _oo_interested_party(party)
                owners.append({
                    "name": parsed["name"],
                    "type": parsed["type"],
                    "interests": [],
                    "statement_id": None,
                })
    return owners


def openownership_search(query: str, limit: int = 10) -> dict[str, Any]:
    """Busca empresas e pessoas no OpenOwnership Register (grátis, sem chave).

    Retorna até ``limit`` entidades (1..100) com id, nome, tipo e
    jurisdição. O limite é aplicado localmente sobre o resultado. Levanta
    ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    url = f"{_OPENOWNERSHIP_API}/search?q={quote(text)}"
    data, err = _fetch_json("openownership", url, _OPENOWNERSHIP_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("openownership", query=text, results=[])
        return err
    results: list[Any] = []
    total: int | None = None
    if isinstance(data, dict):
        raw = data.get("results") or data.get("entities") or []
        if isinstance(raw, list):
            results = raw
        total = _as_int(data.get("total"))
    elif isinstance(data, list):
        results = data
    entities = []
    for item in results[:limit]:
        summary = _oo_summary(item)
        if summary is not None:
            entities.append(summary)
    return _ok("openownership", query=text, total=total, results=entities)


def openownership_entity(entity_id: str) -> dict[str, Any]:
    """Detalhe de uma entidade no OpenOwnership Register (grátis, sem chave).

    Retorna nome, tipo, jurisdição, identificadores e a lista de
    beneficiários finais (``owners``) com participação, quando o registro
    publica declarações de propriedade/controle. Levanta
    ``ValidationError`` para id vazio ou fora do formato.
    """
    value = _require_entity_id(entity_id)
    url = f"{_OPENOWNERSHIP_API}/entities/{quote(value)}"
    data, err = _fetch_json("openownership", url, _OPENOWNERSHIP_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("openownership", entity_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("openownership", "resposta inesperada do OpenOwnership")
    entity = data.get("entity_statement") or data.get("entity") or data
    if not isinstance(entity, dict):
        return _fail("openownership", "resposta inesperada do OpenOwnership")
    identifiers: list[dict[str, Any]] = []
    raw_identifiers = entity.get("identifiers")
    if isinstance(raw_identifiers, list):
        for item in raw_identifiers:
            if not isinstance(item, dict):
                continue
            identifiers.append({
                "scheme": _first_text(item, "scheme", "scheme_name"),
                "id": _first_text(item, "id"),
            })
    return _ok(
        "openownership",
        entity_id=value,
        found=True,
        name=_first_text(entity, "name", "full_name"),
        type=_first_text(entity, "type", "entity_type"),
        jurisdiction=_first_text(entity, "jurisdiction", "country", "country_code"),
        identifiers=identifiers,
        owners=_oo_owners(data),
    )


# ---------------------------------------------------------------------------
# OCCRP Aleph (índice investigativo)
# ---------------------------------------------------------------------------

def _aleph_headers() -> dict[str, str]:
    """Cabeçalho de autenticação do Aleph; vazio quando sem chave.

    A busca pública funciona sem chave; com ``ALEPH_API_KEY`` o Aleph
    inclui também os datasets restritos aos quais a conta tem acesso.
    """
    key = _api_key("ALEPH_API_KEY")
    if key is None:
        return {}
    return {"Authorization": f"ApiKey {key}"}


def _aleph_summary(item: Any) -> dict[str, Any] | None:
    """Resumo de um resultado do Aleph (entidade followthemoney)."""
    if not isinstance(item, dict):
        return None
    properties = item.get("properties") or {}
    if not isinstance(properties, dict):
        properties = {}
    collection = item.get("collection")
    collection_label = None
    if isinstance(collection, dict):
        collection_label = _first_text(collection, "label", "title")
    caption = None
    for key in ("caption", "name"):
        value = properties.get(key)
        if isinstance(value, list) and value:
            caption = _clean_text(value[0])
        elif isinstance(value, str):
            caption = _clean_text(value)
        if caption:
            break
    return {
        "id": _first_text(item, "id"),
        "schema": _first_text(item, "schema"),
        "caption": caption,
        "collection": collection_label,
        "score": item.get("score"),
        "properties": {
            key: properties[key]
            for key in ("name", "countries", "jurisdiction", "incorporation_date",
                        "nationality", "topics", "address")
            if key in properties
        },
    }


def aleph_search(query: str, limit: int = 10, schema: str | None = None) -> dict[str, Any]:
    """Busca no OCCRP Aleph: vazamentos, registros, processos e mídia adversa.

    ``schema`` restringe o tipo followthemoney (ex.: ``Company``,
    ``Person``, ``LegalEntity``, ``Document``). Sem chave, a busca cobre
    só os datasets públicos; com ``ALEPH_API_KEY`` inclui os datasets
    restritos da conta. Retorna até ``limit`` resultados (1..100).
    Levanta ``ValidationError`` para consulta vazia ou limite fora de 1..100.
    """
    text = _require_text(query, "query")
    limit = _require_limit(limit)
    schema_value = _clean_text(schema) if schema is not None else None
    params = f"q={quote(text)}&limit={limit}"
    if schema_value:
        params += f"&filter:schema={quote(schema_value)}"
    url = f"{_ALEPH_API}/search?{params}"
    data, err = _fetch_json("aleph", url, _ALEPH_HOST, headers=_aleph_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("aleph", query=text, total=0, results=[])
        return err
    if not isinstance(data, dict):
        return _fail("aleph", "resposta inesperada do Aleph")
    results = []
    raw = data.get("results")
    if isinstance(raw, list):
        for item in raw:
            summary = _aleph_summary(item)
            if summary is not None:
                results.append(summary)
    return _ok("aleph", query=text, total=_as_int(data.get("total")),
               schema=schema_value, results=results)


def aleph_entity(entity_id: str) -> dict[str, Any]:
    """Detalhe de uma entidade do OCCRP Aleph por id.

    Retorna esquema followthemoney, propriedades e a coleção (dataset) de
    origem. Entidade inexistente devolve ``found: False``. Levanta
    ``ValidationError`` para id vazio.
    """
    value = _require_text(entity_id, "entity_id")
    url = f"{_ALEPH_API}/entities/{quote(value)}"
    data, err = _fetch_json("aleph", url, _ALEPH_HOST, headers=_aleph_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("aleph", entity_id=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("aleph", "resposta inesperada do Aleph")
    summary = _aleph_summary(data)
    if summary is None:
        return _fail("aleph", "resposta inesperada do Aleph")
    return _ok("aleph", entity_id=value, found=True, **summary)


def aleph_collections(limit: int = 10) -> dict[str, Any]:
    """Lista as coleções (datasets) acessíveis no OCCRP Aleph.

    Retorna até ``limit`` coleções (1..100) com id, rótulo, categoria e
    contagem de entidades. Sem chave, lista só as coleções públicas.
    Levanta ``ValidationError`` para limite fora de 1..100.
    """
    limit = _require_limit(limit)
    url = f"{_ALEPH_API}/collections?limit={limit}"
    data, err = _fetch_json("aleph", url, _ALEPH_HOST, headers=_aleph_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("aleph", total=0, collections=[])
        return err
    if not isinstance(data, dict):
        return _fail("aleph", "resposta inesperada do Aleph")
    collections = []
    raw = data.get("results")
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            collections.append({
                "id": _first_text(item, "id", "foreign_id"),
                "label": _first_text(item, "label", "title"),
                "category": _first_text(item, "category"),
                "count": _as_int(item.get("count")),
                "summary": _first_text(item, "summary"),
            })
    return _ok("aleph", total=_as_int(data.get("total")), collections=collections)


# ---------------------------------------------------------------------------
# CVR (Dinamarca) — distribuição system-to-system da Erhvervsstyrelsen
# ---------------------------------------------------------------------------

def _cvr_credentials() -> tuple[str, str] | None:
    """Usuário/senha do CVR vindos do ambiente; ``None`` quando incompletos."""
    user = _api_key("CVR_USERNAME")
    password = _api_key("CVR_PASSWORD")
    if user is None or password is None:
        return None
    return user, password


def _cvr_auth_headers() -> dict[str, str] | None:
    """Cabeçalho Basic auth do CVR; ``None`` quando sem credenciais."""
    credentials = _cvr_credentials()
    if credentials is None:
        return None
    user, password = credentials
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def _cvr_query(body: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """POST de consulta Elasticsearch no CVR; retorna (dados, erro)."""
    headers = _cvr_auth_headers()
    if headers is None:
        return None, _fail(
            "cvr",
            "credenciais do CVR não configuradas: o acesso system-to-system é "
            "gratuito, mas exige cadastro na Erhvervsstyrelsen; defina as "
            "variáveis de ambiente CVR_USERNAME e CVR_PASSWORD",
        )
    headers["Content-Type"] = "application/json"
    return _fetch_json(
        "cvr",
        f"{_CVR_API}/virksomhed/_search",
        _CVR_HOST,
        headers=headers,
        method="POST",
        body=json.dumps(body).encode("utf-8"),
        allow_http=True,
    )


def _cvr_current(entries: Any, *keys: str) -> str | None:
    """Valor vigente de uma lista CVR (entradas com período de validade).

    Cada campo do CVR é uma lista de valores com ``gyldigFra``/``gyldigTil``;
    o vigente é o que tem ``gyldigTil`` nulo; sem ele, usa-se o último.
    """
    if not isinstance(entries, list) or not entries:
        return None
    current = None
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("gyldigTil") is None:
            current = entry
            break
        current = entry
    if not isinstance(current, dict):
        return None
    return _first_text(current, *keys)


def _cvr_company_summary(record: Any) -> dict[str, Any] | None:
    """Resumo de uma empresa do CVR a partir do documento ``Vrvirksomhed``."""
    if not isinstance(record, dict):
        return None
    address = record.get("beliggenhedsadresse") or []
    address_parts: list[str] = []
    if isinstance(address, list) and address:
        current = None
        for entry in address:
            if isinstance(entry, dict):
                if entry.get("gyldigTil") is None:
                    current = entry
                    break
                current = entry
        if isinstance(current, dict):
            street = _first_text(current, "vejnavn")
            number = _first_text(current, "husnummerFra")
            postal = _first_text(current, "postnummer")
            city = _first_text(current, "postdistrikt")
            if street:
                address_parts.append(street + (f" {number}" if number else ""))
            if postal and city:
                address_parts.append(f"{postal} {city}")
            elif postal or city:
                address_parts.append(postal or city or "")
    return {
        "cvr_number": _first_text(record, "cvrNummer"),
        "name": _cvr_current(record.get("navne"), "navn"),
        "legal_form": _cvr_current(
            record.get("virksomhedsform"), "langBeskrivelse", "kortBeskrivelse"
        ),
        "legal_form_code": _cvr_current(
            record.get("virksomhedsform"), "virksomhedsformkode"
        ),
        "industry_code": _cvr_current(record.get("hovedbranche"), "branchekode"),
        "industry": _cvr_current(record.get("hovedbranche"), "branchetekst"),
        "address": ", ".join(part for part in address_parts if part) or None,
        "start_date": _first_text(record, "stiftelsesDato", "startdato"),
        "status": _first_text(record, "virksomhedsstatus", "status"),
    }


def _cvr_hits(data: Any) -> list[dict[str, Any]]:
    """Extrai os documentos ``Vrvirksomhed`` dos hits de uma resposta ES."""
    if not isinstance(data, dict):
        return []
    hits = data.get("hits") or {}
    if not isinstance(hits, dict):
        return []
    raw = hits.get("hits") or []
    records: list[dict[str, Any]] = []
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            source = item.get("_source") or {}
            record = source.get("Vrvirksomhed") if isinstance(source, dict) else None
            summary = _cvr_company_summary(record)
            if summary is not None:
                records.append(summary)
    return records


def cvr_search(name: str, limit: int = 10) -> dict[str, Any]:
    """Busca empresas dinamarquesas por nome no CVR (cadastro gratuito).

    Retorna até ``limit`` empresas (1..100) com número CVR, nome, forma
    jurídica, ramo de atividade e endereço. Exige ``CVR_USERNAME`` e
    ``CVR_PASSWORD`` no ambiente (cadastro gratuito na Erhvervsstyrelsen).
    Levanta ``ValidationError`` para nome vazio ou limite fora de 1..100.
    """
    text = _require_text(name, "name")
    limit = _require_limit(limit)
    body = {
        "query": {"match": {"Vrvirksomhed.navne.navn": text}},
        "size": limit,
    }
    data, err = _cvr_query(body)
    if err is not None:
        return err
    return _ok("cvr", query=text, companies=_cvr_hits(data))


def cvr_company(cvr_number: str) -> dict[str, Any]:
    """Ficha de uma empresa dinamarquesa pelo número CVR (8 dígitos).

    Retorna nome, forma jurídica, ramo, endereço, data de início e status.
    Empresa inexistente devolve ``found: False``. Exige ``CVR_USERNAME``
    e ``CVR_PASSWORD`` no ambiente. Levanta ``ValidationError`` para
    número fora do formato de 8 dígitos.
    """
    number = _require_cvr_number(cvr_number)
    body = {
        "query": {"term": {"Vrvirksomhed.cvrNummer": number}},
        "size": 1,
    }
    data, err = _cvr_query(body)
    if err is not None:
        return err
    companies = _cvr_hits(data)
    if not companies:
        return _ok("cvr", cvr_number=number, found=False)
    summary = dict(companies[0])
    summary.pop("cvr_number", None)
    return _ok("cvr", cvr_number=number, found=True, **summary)
