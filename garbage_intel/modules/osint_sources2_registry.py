"""Registro central das fontes OSINT da segunda onda do Garbeige.

Agrega o ``SOURCES`` dos 17 módulos ``osint_sources2_<área>`` num único
dicionário ``SOURCES`` (chave única por fonte), sem fazer rede e sem
duplicar os metadados: cada entrada do registro é uma cópia normalizada
da entrada do módulo de origem.

Esquema canônico de cada fonte no registro::

    {
        "name": "Nome de exibição da fonte",
        "url": "https://exemplo.com",
        "needs_key": False,
        "free_tier": "Descrição do nível gratuito.",
        "functions": ["funcao_publica_1", "funcao_publica_2"],
    }

Normalização: o módulo ``osint_sources2_brasil`` usa a chave ``nome``
em vez de ``name``; o registro converte ``nome`` para ``name`` para
que todas as entradas sigam o mesmo esquema.

Colisão de chaves: a chave ``lens`` existe em ``patents`` (Lens.org,
patentes + artigos) e em ``decentralized`` (Lens Protocol, rede
social). A primeira ocorrência (``patents``) mantém a chave original
e a segunda foi renomeada para ``decentralized_lens``; ver
``COLLISIONS``.

Contagem: o registro tem 125 entradas para 124 fontes ligadas da
seção 19 do relatório — o Senado Federal aparece duas vezes, uma para
a API legislativa (``senado``) e outra para a API administrativa
(``senado-adm``, CEAP e auxílio-moradia). A única fonte da seção 19
sem conector é "Relays públicos Nostr" (exige WebSocket, sem cliente
na stdlib); ela está em ``NOT_LINKED`` do módulo
``osint_sources2_decentralized`` e fora deste registro.

Limitação LGPD: o registro só agrega metadados de fontes públicas
(nome, URL, necessidade de chave, nível gratuito e funções); não faz
rede, não consulta nenhuma fonte e não guarda dado pessoal. O operador
é responsável por usar cada fonte dentro da lei (Lei 13.709/2018):
nada aqui serve para doxxing nem para acessar dado restrito.
"""

from __future__ import annotations

from typing import Any

from . import osint_sources2_academic
from . import osint_sources2_archive
from . import osint_sources2_brasil
from . import osint_sources2_corporate
from . import osint_sources2_crypto
from . import osint_sources2_decentralized
from . import osint_sources2_email_phone
from . import osint_sources2_games
from . import osint_sources2_media
from . import osint_sources2_music
from . import osint_sources2_network
from . import osint_sources2_news
from . import osint_sources2_patents
from . import osint_sources2_sports
from . import osint_sources2_threat
from . import osint_sources2_transport
from . import osint_sources2_weather_space

__all__ = [
    "MODULES",
    "SOURCES",
    "COLLISIONS",
    "list_sources",
    "get_source",
    "list_sources_by_module",
]

#: Área -> módulo ``osint_sources2_<área>`` (ordem de agregação).
MODULES: dict[str, Any] = {
    "crypto": osint_sources2_crypto,
    "music": osint_sources2_music,
    "games": osint_sources2_games,
    "sports": osint_sources2_sports,
    "weather_space": osint_sources2_weather_space,
    "academic": osint_sources2_academic,
    "news": osint_sources2_news,
    "patents": osint_sources2_patents,
    "archive": osint_sources2_archive,
    "transport": osint_sources2_transport,
    "decentralized": osint_sources2_decentralized,
    "threat": osint_sources2_threat,
    "network": osint_sources2_network,
    "email_phone": osint_sources2_email_phone,
    "corporate": osint_sources2_corporate,
    "media": osint_sources2_media,
    "brasil": osint_sources2_brasil,
}

#: Chave final renomeada -> chave original (colisões resolvidas com
#: prefixo da área). Ex.: ``{"decentralized_lens": "lens"}``.
COLLISIONS: dict[str, str] = {}


def _normalize(area: str, key: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma entrada de ``SOURCES`` para o esquema canônico."""
    name = entry.get("name") or entry.get("nome") or key
    return {
        "name": str(name),
        "url": str(entry.get("url") or ""),
        "needs_key": bool(entry.get("needs_key", False)),
        "free_tier": str(entry.get("free_tier") or ""),
        "functions": list(entry.get("functions") or []),
    }


def _build() -> dict[str, dict[str, Any]]:
    """Agrega o ``SOURCES`` dos 17 módulos, resolvendo colisões."""
    aggregated: dict[str, dict[str, Any]] = {}
    for area, module in MODULES.items():
        for key, entry in module.SOURCES.items():
            final_key = key
            if key in aggregated:
                final_key = f"{area}_{key}"
                COLLISIONS[final_key] = key
            normalized = _normalize(area, key, entry)
            if not normalized["name"] or not normalized["url"]:
                raise ValueError(
                    f"fonte sem name/url em {area}: {key!r}"
                )
            if not normalized["functions"]:
                raise ValueError(
                    f"fonte sem functions em {area}: {key!r}"
                )
            aggregated[final_key] = normalized
    return aggregated


#: Chave única da fonte -> metadados normalizados (125 entradas).
SOURCES: dict[str, dict[str, Any]] = _build()


def list_sources() -> list[dict[str, Any]]:
    """Lista todas as fontes como dicts com ``source_key`` e ``module``.

    Cada item tem ``source_key``, ``name``, ``module``, ``url``,
    ``needs_key``, ``free_tier`` e ``functions``.
    """
    out: list[dict[str, Any]] = []
    for area, module in MODULES.items():
        for key in module.SOURCES:
            # Chave renomeada por colisão (ver COLLISIONS) ou original.
            final_key = f"{area}_{key}" if f"{area}_{key}" in SOURCES else key
            entry = SOURCES[final_key]
            out.append({
                "source_key": final_key,
                "name": entry["name"],
                "module": area,
                "url": entry["url"],
                "needs_key": entry["needs_key"],
                "free_tier": entry["free_tier"],
                "functions": list(entry["functions"]),
            })
    return out


def get_source(nome: str) -> dict[str, Any] | None:
    """Devolve a fonte pela chave ou pelo nome (sem diferenciar maiúsculas/minúsculas).

    A busca por chave aceita a chave original (ex.: ``"lens"``)
    e a chave renomeada (ex.: ``"decentralized_lens"``). Devolve o dict
    da fonte no mesmo formato de :func:`list_sources`, ou ``None`` se
    não existir.
    """
    if not isinstance(nome, str):
        return None
    wanted = nome.strip().casefold()
    if not wanted:
        return None
    if wanted in SOURCES:
        entry = SOURCES[wanted]
        area = _area_of(wanted)
        return {
            "source_key": wanted,
            "name": entry["name"],
            "module": area,
            "url": entry["url"],
            "needs_key": entry["needs_key"],
            "free_tier": entry["free_tier"],
            "functions": list(entry["functions"]),
        }
    for item in list_sources():
        if item["name"].casefold() == wanted:
            return item
    return None


def list_sources_by_module() -> dict[str, list[str]]:
    """Devolve ``{área: [chaves das fontes]}`` para os 17 módulos."""
    out: dict[str, list[str]] = {}
    for area, module in MODULES.items():
        keys: list[str] = []
        for key in module.SOURCES:
            final_key = f"{area}_{key}" if f"{area}_{key}" in SOURCES else key
            keys.append(final_key)
        out[area] = keys
    return out


def _area_of(source_key: str) -> str | None:
    """Devolve a área de uma chave do registro, ou ``None``."""
    for area, keys in list_sources_by_module().items():
        if source_key in keys:
            return area
    return None
