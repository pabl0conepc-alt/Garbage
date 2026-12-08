"""Conectores OSINT de cripto e blockchain — mercado, DEX e exploradores
(área 19.1 da segunda onda da expansão OSINT).

Cobre preço e mercado (CoinGecko, CoinMarketCap, CoinPaprika), pares e
pools de DEX (DexScreener, GeckoTerminal, DexPaprika) e exploradores de
cadeias menores (Dogechain, Stellar Horizon, SoChain). Amplia a área 13
(``osint_sources_crypto.py``), que já cobre saldo e transações por cadeia.

Limitação LGPD: preços, pools e dados de blockchain são públicos por
desenho — qualquer pessoa pode consultar o livro-razão público e as
cotações de mercado. Mesmo assim, um endereço pode estar associado a uma
pessoa: nunca vincule um endereço a uma pessoa identificada sem fonte
pública que faça essa ligação, não cruze com dados restritos e use apenas
para investigação lícita, com finalidade legítima. Nenhuma função aqui
acessa carteiras, chaves privadas ou serviços autenticados; chaves de API,
quando necessárias, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (endereço malformado, símbolo fora do
formato, limite fora do intervalo) levanta ``ValidationError``.

Verificação dos endpoints: os caminhos usados são os das APIs públicas
documentadas de cada fonte (conforme a seção 19.1 do relatório de fontes
OSINT). A busca na web para confirmar cada host/caminho só pôde ser
concluída para o DexPaprika (docs.dexpaprika.com, consultada na escrita
deste módulo); as demais buscas expiraram por timeout da ferramenta.
CoinGecko, CoinMarketCap, CoinPaprika, DexScreener, GeckoTerminal e
Stellar Horizon seguem os caminhos estáveis e amplamente documentados
dessas APIs. Dogechain (API v3) e SoChain (API v2) usam os caminhos do
relatório — não confirmados ao vivo — e as docstrings dessas funções
anotam a incerteza; se um endpoint mudar, a função devolve ``ok: False``
com o HTTP recebido em vez de levantar exceção.
"""

from __future__ import annotations

import hashlib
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
    # CoinGecko
    "coingecko_price",
    "coingecko_coin",
    "coingecko_market_chart",
    "coingecko_search",
    # CoinMarketCap
    "coinmarketcap_price",
    "coinmarketcap_listings",
    # CoinPaprika
    "coinpaprika_ticker",
    "coinpaprika_ohlcv",
    "coinpaprika_global",
    # DexScreener
    "dexscreener_token_pairs",
    "dexscreener_pair",
    "dexscreener_search",
    # GeckoTerminal
    "geckoterminal_pool",
    "geckoterminal_token",
    "geckoterminal_pool_ohlcv",
    # DexPaprika
    "dexpaprika_pool",
    "dexpaprika_token",
    "dexpaprika_token_pools",
    "dexpaprika_networks",
    "dexpaprika_pool_ohlcv",
    # Dogechain
    "dogechain_balance",
    "dogechain_transactions",
    "dogechain_transaction",
    "dogechain_block",
    # Stellar Horizon
    "stellar_account",
    "stellar_transactions",
    "stellar_assets",
    "stellar_order_book",
    # SoChain
    "sochain_address",
    "sochain_transaction",
    "sochain_info",
]

SOURCES: dict[str, dict[str, Any]] = {
    "coingecko": {
        "name": "CoinGecko",
        "url": "https://www.coingecko.com",
        "needs_key": False,
        "free_tier": "Demo 10k créditos/mês (chave grátis opcional); keyless ~5/min",
        "functions": [
            "coingecko_price",
            "coingecko_coin",
            "coingecko_market_chart",
            "coingecko_search",
        ],
    },
    "coinmarketcap": {
        "name": "CoinMarketCap",
        "url": "https://coinmarketcap.com",
        "needs_key": True,
        "free_tier": "Basic 15k créditos/mês",
        "functions": ["coinmarketcap_price", "coinmarketcap_listings"],
    },
    "coinpaprika": {
        "name": "CoinPaprika",
        "url": "https://coinpaprika.com",
        "needs_key": False,
        "free_tier": "20k req/mês, sem chave",
        "functions": ["coinpaprika_ticker", "coinpaprika_ohlcv", "coinpaprika_global"],
    },
    "dexscreener": {
        "name": "DexScreener",
        "url": "https://dexscreener.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 300 req/min",
        "functions": [
            "dexscreener_token_pairs",
            "dexscreener_pair",
            "dexscreener_search",
        ],
    },
    "geckoterminal": {
        "name": "GeckoTerminal",
        "url": "https://www.geckoterminal.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 30 req/min",
        "functions": [
            "geckoterminal_pool",
            "geckoterminal_token",
            "geckoterminal_pool_ohlcv",
        ],
    },
    "dexpaprika": {
        "name": "DexPaprika",
        "url": "https://dexpaprika.com",
        "needs_key": False,
        "free_tier": "chave grátis opcional (30/min, 100k créditos/mês); free com atraso até 60s",
        "functions": [
            "dexpaprika_pool",
            "dexpaprika_token",
            "dexpaprika_token_pools",
            "dexpaprika_networks",
            "dexpaprika_pool_ohlcv",
        ],
    },
    "dogechain": {
        "name": "Dogechain",
        "url": "https://dogechain.info",
        "needs_key": False,
        "free_tier": "grátis, sem chave; 120 req/min",
        "functions": [
            "dogechain_balance",
            "dogechain_transactions",
            "dogechain_transaction",
            "dogechain_block",
        ],
    },
    "stellar": {
        "name": "Stellar Horizon",
        "url": "https://horizon.stellar.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave (API pública da rede)",
        "functions": [
            "stellar_account",
            "stellar_transactions",
            "stellar_assets",
            "stellar_order_book",
        ],
    },
    "sochain": {
        "name": "SoChain",
        "url": "https://chain.so",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["sochain_address", "sochain_transaction", "sochain_info"],
    },
}

# Todas as 9 fontes da seção 19.1 foram ligadas; nenhuma ficou de fora.
NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_COINGECKO_API = "https://api.coingecko.com/api/v3"
_COINGECKO_HOST = ("api.coingecko.com",)
_COINMARKETCAP_API = "https://pro-api.coinmarketcap.com/v1"
_COINMARKETCAP_HOST = ("pro-api.coinmarketcap.com",)
_COINPAPRIKA_API = "https://api.coinpaprika.com/v1"
_COINPAPRIKA_HOST = ("api.coinpaprika.com",)
_DEXSCREENER_API = "https://api.dexscreener.com"
_DEXSCREENER_HOST = ("api.dexscreener.com",)
_GECKOTERMINAL_API = "https://api.geckoterminal.com/api/v2"
_GECKOTERMINAL_HOST = ("api.geckoterminal.com",)
_DEXPAPRIKA_API = "https://api.dexpaprika.com"
_DEXPAPRIKA_HOST = ("api.dexpaprika.com",)
_DOGECHAIN_API = "https://dogechain.info/api/v3"
_DOGECHAIN_HOST = ("dogechain.info",)
_STELLAR_API = "https://horizon.stellar.org"
_STELLAR_HOST = ("horizon.stellar.org",)
_SOCHAIN_API = "https://chain.so/api/v2"
_SOCHAIN_HOST = ("chain.so",)

# SoChain: moedas suportadas pela API v2.
_SOCHAIN_COINS = {"BTC", "LTC", "DOGE", "ZEC"}
# GeckoTerminal: granularidades de OHLCV aceitas.
_GECKOTERMINAL_TIMEFRAMES = {"minute", "hour", "day"}
# DexPaprika: intervalos de OHLCV aceitos.
_DEXPAPRIKA_INTERVALS = {"5m", "15m", "30m", "1h", "6h", "12h", "24h"}

_TXID_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_EVM_ADDRESS_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
_SLUG_RE = re.compile(r"\A[a-z0-9][a-z0-9\-]*\Z")
_SYMBOL_RE = re.compile(r"\A[A-Z0-9]{1,12}\Z")
_VS_CURRENCY_RE = re.compile(r"\A[a-z]{2,10}\Z")
_STELLAR_ACCOUNT_RE = re.compile(r"\AG[A-Z2-7]{55}\Z")
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {char: index for index, char in enumerate(_B58_ALPHABET)}
_B58_RE = re.compile(r"\A[1-9A-HJ-NP-Za-km-z]{32,44}\Z")

# ---------------------------------------------------------------------------
# Decodificador Base58Check (Dogecoin)
# ---------------------------------------------------------------------------

def _base58_decode(value: str) -> bytes | None:
    """Decodifica Base58; ``None`` para caractere fora do alfabeto."""
    number = 0
    for char in value:
        if char not in _B58_MAP:
            return None
        number = number * 58 + _B58_MAP[char]
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading_ones = len(value) - len(value.lstrip("1"))
    return b"\x00" * leading_ones + raw


def _base58check_decode(value: str) -> bytes | None:
    """Decodifica Base58Check; ``None`` para formato ou checksum inválido."""
    decoded = _base58_decode(value)
    if decoded is None or len(decoded) < 5:
        return None
    payload, checksum = decoded[:-4], decoded[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        return None
    return payload


# ---------------------------------------------------------------------------
# Validadores de entrada (entrada local inválida levanta ValidationError)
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


def _require_txid(txid: Any) -> str:
    """Exige txid de 64 hex; levanta ``ValidationError`` caso contrário."""
    value = _require_text(txid, "txid")
    if not _TXID_RE.match(value):
        raise ValidationError("txid deve ter 64 caracteres hexadecimais")
    return value.lower()


def _require_coin_id(value: Any, name: str = "coin_id") -> str:
    """Exige id de moeda em slug (``bitcoin``, ``btc-bitcoin``)."""
    text = _require_text(value, name).lower()
    if not _SLUG_RE.match(text):
        raise ValidationError(
            f"{name} deve ser um slug minúsculo (letras, dígitos e hífen): {text}"
        )
    return text


def _require_symbol(value: Any, name: str = "symbol") -> str:
    """Exige símbolo de moeda (``BTC``, até 12 letras/dígitos)."""
    text = _require_text(value, name).upper()
    if not _SYMBOL_RE.match(text):
        raise ValidationError(f"{name} deve ter 1 a 12 letras/dígitos: {text}")
    return text


def _require_vs_currency(value: Any) -> str:
    """Exige moeda de cotação em minúsculas (``usd``, ``brl``, ``btc``)."""
    text = _require_text(value, "vs_currency").lower()
    if not _VS_CURRENCY_RE.match(text):
        raise ValidationError(f"vs_currency inválida: {text}")
    return text


def _require_days(value: Any) -> int:
    """Exige número de dias de histórico (1..365)."""
    return _require_limit(value, name="days", low=1, high=365)


def _require_network_slug(value: Any, name: str = "network") -> str:
    """Exige slug de rede (``ethereum``, ``polygon-pos``, ``solana``)."""
    text = _require_text(value, name).lower()
    if not _SLUG_RE.match(text):
        raise ValidationError(f"{name} deve ser um slug minúsculo: {text}")
    return text


def _require_evm_address(value: Any) -> str:
    """Exige endereço EVM (``0x`` + 40 hex)."""
    address = _require_text(value, "address")
    if not _EVM_ADDRESS_RE.match(address):
        raise ValidationError(f"endereço EVM inválido: {address}")
    return address


def _require_token_address(value: Any) -> str:
    """Exige endereço de token: EVM (``0x`` + 40 hex) ou Solana (Base58).

    DexScreener e GeckoTerminal aceitam tokens de várias cadeias; aceita
    os dois formatos e rejeita o resto.
    """
    address = _require_text(value, "token_address")
    if _EVM_ADDRESS_RE.match(address):
        return address
    if _B58_RE.match(address) and _base58_decode(address) is not None:
        return address
    raise ValidationError(
        f"endereço de token inválido (esperado 0x + 40 hex ou Base58 Solana): {address}"
    )


def _require_stellar_account(value: Any) -> str:
    """Exige conta Stellar (``G`` + 55 caracteres Base32)."""
    account = _require_text(value, "account_id")
    if not _STELLAR_ACCOUNT_RE.match(account):
        raise ValidationError(f"conta Stellar inválida: {account}")
    return account


def _require_doge_address(value: Any) -> str:
    """Valida endereço Dogecoin (Base58Check, versões 0x1E e 0x16)."""
    address = _require_text(value, "address")
    payload = _base58check_decode(address)
    if payload is None or len(payload) != 21 or payload[0] not in (0x1E, 0x16):
        raise ValidationError(f"endereço Dogecoin inválido: {address}")
    return address


def _require_sochain_coin(value: Any) -> str:
    """Normaliza moeda SoChain; levanta ``ValidationError`` se sem suporte."""
    coin = _require_text(value, "coin").upper()
    if coin not in _SOCHAIN_COINS:
        raise ValidationError(
            f"moeda SoChain sem suporte: {coin} "
            f"(opções: {', '.join(sorted(_SOCHAIN_COINS))})"
        )
    return coin


def _require_timeframe(value: Any) -> str:
    """Exige granularidade de OHLCV do GeckoTerminal."""
    frame = _require_text(value, "timeframe").lower()
    if frame not in _GECKOTERMINAL_TIMEFRAMES:
        raise ValidationError(
            f"timeframe inválido: {frame} "
            f"(opções: {', '.join(sorted(_GECKOTERMINAL_TIMEFRAMES))})"
        )
    return frame


def _require_interval(value: Any) -> str:
    """Exige intervalo de OHLCV do DexPaprika."""
    interval = _require_text(value, "interval")
    if interval not in _DEXPAPRIKA_INTERVALS:
        raise ValidationError(
            f"interval inválido: {interval} "
            f"(opções: {', '.join(sorted(_DEXPAPRIKA_INTERVALS))})"
        )
    return interval


def _require_epoch(value: Any, name: str = "start") -> int:
    """Exige timestamp Unix em segundos (inteiro positivo)."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError(f"{name} deve ser um timestamp Unix positivo")
    return value


# ---------------------------------------------------------------------------
# Auxiliares de HTTP
# ---------------------------------------------------------------------------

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
            return int(value, 0) if value.startswith(("0x", "0X")) else int(value)
        except ValueError:
            return None
    if isinstance(value, float) and value.is_integer():
        return int(value)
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


def _status_error(data: Any) -> str | None:
    """Extrai mensagem de erro de respostas ``{"status": {...}}`` (CMC/SoChain)."""
    if not isinstance(data, dict):
        return None
    status = data.get("status")
    if isinstance(status, dict):
        code = status.get("error_code")
        if code not in (None, 0, "0"):
            return str(status.get("error_message") or status.get("message") or f"erro {code}")
        if isinstance(status, dict) and str(status.get("status", "")).lower() == "fail":
            return str(status.get("message") or "a API recusou a requisição")
    if isinstance(data.get("status"), str) and data["status"].lower() == "fail":
        return str(data.get("message") or data.get("data") or "a API recusou a requisição")
    return None

# ---------------------------------------------------------------------------
# CoinGecko (preço, mercado, histórico e on-chain; Demo 10k/mês)
# ---------------------------------------------------------------------------

def _coingecko_headers() -> dict[str, str]:
    """Cabeçalho da chave Demo quando configurada; vazio no modo keyless."""
    key = _api_key("COINGECKO_API_KEY")
    return {"x-cg-demo-api-key": key} if key is not None else {}


def coingecko_price(coin_id: str, vs_currency: str = "usd") -> dict[str, Any]:
    """Preço atual de uma moeda (CoinGecko, keyless ~5/min ou Demo 10k/mês).

    ``coin_id`` é o id da CoinGecko (``bitcoin``, ``ethereum``, ``tether``).
    Retorna preço, capitalização de mercado, volume 24h e variação 24h.
    Levanta ``ValidationError`` para id ou moeda de cotação inválidos.
    """
    coin = _require_coin_id(coin_id)
    currency = _require_vs_currency(vs_currency)
    url = (f"{_COINGECKO_API}/simple/price?ids={quote(coin)}"
           f"&vs_currencies={quote(currency)}&include_market_cap=true"
           f"&include_24hr_vol=true&include_24hr_change=true")
    data, err = _fetch_json("coingecko", url, _COINGECKO_HOST,
                            headers=_coingecko_headers())
    if err is not None:
        return err
    if not isinstance(data, dict) or coin not in data:
        return _fail("coingecko", f"moeda não encontrada na CoinGecko: {coin}")
    entry = data[coin] if isinstance(data[coin], dict) else {}
    return _ok(
        "coingecko", coin_id=coin, vs_currency=currency,
        price=_as_float(entry.get(currency)),
        market_cap=_as_float(entry.get(f"{currency}_market_cap")),
        volume_24h=_as_float(entry.get(f"{currency}_24h_vol")),
        change_24h=_as_float(entry.get(f"{currency}_24h_change")),
    )


def coingecko_coin(coin_id: str) -> dict[str, Any]:
    """Ficha de uma moeda: mercado, oferta, links e descrição (CoinGecko).

    Retorna preço em USD, capitalização, volume 24h, variação 24h, ranking,
    oferta circulante/total/máxima, site e repositório. Levanta
    ``ValidationError`` para id inválido; moeda inexistente vira 404.
    """
    coin = _require_coin_id(coin_id)
    url = (f"{_COINGECKO_API}/coins/{quote(coin)}?localization=false"
           f"&tickers=false&market_data=true&community_data=false"
           f"&developer_data=false&sparkline=false")
    data, err = _fetch_json("coingecko", url, _COINGECKO_HOST,
                            headers=_coingecko_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("coingecko", coin_id=coin, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("coingecko", "resposta inesperada da CoinGecko")
    market = data.get("market_data") or {}
    prices = market.get("current_price") or {}
    caps = market.get("market_cap") or {}
    volumes = market.get("total_volume") or {}
    links = data.get("links") or {}
    homepage = links.get("homepage") or []
    repos = links.get("repos_url") or {}
    return _ok(
        "coingecko", coin_id=coin, found=True,
        name=data.get("name"), symbol=data.get("symbol"),
        market_cap_rank=_as_int(market.get("market_cap_rank")),
        price_usd=_as_float(prices.get("usd")),
        market_cap_usd=_as_float(caps.get("usd")),
        volume_24h_usd=_as_float(volumes.get("usd")),
        change_24h=_as_float(market.get("price_change_percentage_24h")),
        change_7d=_as_float(market.get("price_change_percentage_7d")),
        circulating_supply=_as_float(market.get("circulating_supply")),
        total_supply=_as_float(market.get("total_supply")),
        max_supply=_as_float(market.get("max_supply")),
        ath_usd=_as_float((market.get("ath") or {}).get("usd")),
        atl_usd=_as_float((market.get("atl") or {}).get("usd")),
        homepage=homepage[0] if homepage else None,
        github_repo=(repos.get("github") or [None])[0],
        description=(data.get("description") or {}).get("en"),
    )


def coingecko_market_chart(coin_id: str, vs_currency: str = "usd",
                           days: int = 30) -> dict[str, Any]:
    """Histórico de preço, capitalização e volume (CoinGecko, até 1 ano).

    ``days`` aceita 1..365. Retorna pontos ``[timestamp_ms, valor]`` de
    preço, capitalização e volume. Levanta ``ValidationError`` para id,
    moeda ou dias inválidos.
    """
    coin = _require_coin_id(coin_id)
    currency = _require_vs_currency(vs_currency)
    days = _require_days(days)
    url = (f"{_COINGECKO_API}/coins/{quote(coin)}/market_chart"
           f"?vs_currency={quote(currency)}&days={days}")
    data, err = _fetch_json("coingecko", url, _COINGECKO_HOST,
                            headers=_coingecko_headers())
    if err is not None:
        if err.get("_not_found"):
            return _ok("coingecko", coin_id=coin, vs_currency=currency,
                       days=days, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("coingecko", "resposta inesperada da CoinGecko")
    return _ok(
        "coingecko", coin_id=coin, vs_currency=currency, days=days, found=True,
        prices=data.get("prices") or [],
        market_caps=data.get("market_caps") or [],
        total_volumes=data.get("total_volumes") or [],
    )


def coingecko_search(query: str) -> dict[str, Any]:
    """Busca moedas, exchanges e categorias por nome ou símbolo (CoinGecko).

    Retorna as moedas encontradas com id, nome, símbolo e ranking. Levanta
    ``ValidationError`` para busca vazia.
    """
    text = _require_text(query, "query")
    url = f"{_COINGECKO_API}/search?query={quote(text)}"
    data, err = _fetch_json("coingecko", url, _COINGECKO_HOST,
                            headers=_coingecko_headers())
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("coingecko", "resposta inesperada da CoinGecko")
    coins = []
    for item in data.get("coins") or []:
        if not isinstance(item, dict):
            continue
        coins.append({
            "id": item.get("id"),
            "name": item.get("name"),
            "symbol": item.get("symbol"),
            "market_cap_rank": item.get("market_cap_rank"),
        })
    return _ok("coingecko", query=text, coins=coins,
               exchanges=data.get("exchanges") or [],
               categories=data.get("categories") or [])


# ---------------------------------------------------------------------------
# CoinMarketCap (preço e mercado; Basic 15k/mês, chave grátis)
# ---------------------------------------------------------------------------

def _coinmarketcap_get(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """GET na API v1 do CoinMarketCap com a chave do ambiente."""
    key = _api_key("COINMARKETCAP_API_KEY")
    if key is None:
        return None, _missing_key("coinmarketcap", "COINMARKETCAP_API_KEY")
    data, err = _fetch_json(
        "coinmarketcap", f"{_COINMARKETCAP_API}{path}", _COINMARKETCAP_HOST,
        headers={"X-CMC_PRO_API_KEY": key},
    )
    if err is not None:
        return None, err
    problem = _status_error(data)
    if problem is not None:
        return None, _fail("coinmarketcap", f"CoinMarketCap respondeu: {problem}")
    return data, None


def _cmc_quote(entry: dict[str, Any], convert: str) -> dict[str, Any]:
    """Extrai preço/mercado da cotação de uma moeda do CoinMarketCap."""
    quote = (entry.get("quote") or {}).get(convert) or {}
    return {
        "id": entry.get("id"),
        "name": entry.get("name"),
        "symbol": entry.get("symbol"),
        "slug": entry.get("slug"),
        "rank": entry.get("cmc_rank"),
        "price": _as_float(quote.get("price")),
        "market_cap": _as_float(quote.get("market_cap")),
        "volume_24h": _as_float(quote.get("volume_24h")),
        "change_1h": _as_float(quote.get("percent_change_1h")),
        "change_24h": _as_float(quote.get("percent_change_24h")),
        "change_7d": _as_float(quote.get("percent_change_7d")),
        "circulating_supply": _as_float(entry.get("circulating_supply")),
        "total_supply": _as_float(entry.get("total_supply")),
        "max_supply": _as_float(entry.get("max_supply")),
        "last_updated": quote.get("last_updated"),
    }


def coinmarketcap_price(symbol: str, convert: str = "USD") -> dict[str, Any]:
    """Preço e mercado de uma moeda por símbolo (CoinMarketCap, chave grátis).

    ``symbol`` é o símbolo (``BTC``); ``convert`` é a moeda de cotação
    (``USD``, ``BRL``). Levanta ``ValidationError`` para símbolo ou moeda
    inválidos; símbolo inexistente vira ``found: False``.
    """
    symbol = _require_symbol(symbol)
    currency = _require_text(convert, "convert").upper()
    if not re.fullmatch(r"[A-Z]{3}", currency):
        raise ValidationError(f"convert deve ter 3 letras: {currency}")
    data, err = _coinmarketcap_get(
        f"/cryptocurrency/quotes/latest?symbol={quote(symbol)}&convert={quote(currency)}"
    )
    if err is not None:
        return err
    entries = (data or {}).get("data") or {}
    entry = entries.get(symbol) if isinstance(entries, dict) else None
    if not isinstance(entry, dict):
        return _ok("coinmarketcap", symbol=symbol, convert=currency, found=False)
    return _ok("coinmarketcap", convert=currency, found=True,
               **_cmc_quote(entry, currency))


def coinmarketcap_listings(limit: int = 10, convert: str = "USD") -> dict[str, Any]:
    """Top moedas por capitalização de mercado (CoinMarketCap, chave grátis).

    Retorna até ``limit`` moedas (1..100) com preço, mercado e variação.
    Levanta ``ValidationError`` para limite ou moeda inválidos.
    """
    limit = _require_limit(limit)
    currency = _require_text(convert, "convert").upper()
    if not re.fullmatch(r"[A-Z]{3}", currency):
        raise ValidationError(f"convert deve ter 3 letras: {currency}")
    data, err = _coinmarketcap_get(
        f"/cryptocurrency/listings/latest?limit={limit}&convert={quote(currency)}"
    )
    if err is not None:
        return err
    listings = []
    if isinstance(data, dict):
        for item in data.get("data") or []:
            if isinstance(item, dict):
                listings.append(_cmc_quote(item, currency))
    return _ok("coinmarketcap", convert=currency, listings=listings)


# ---------------------------------------------------------------------------
# CoinPaprika (preço, mercado e OHLCV; 20k req/mês, sem chave)
# ---------------------------------------------------------------------------

def coinpaprika_ticker(coin_id: str) -> dict[str, Any]:
    """Cotação de uma moeda (CoinPaprika, sem chave).

    ``coin_id`` é o id da CoinPaprika (``btc-bitcoin``, ``eth-ethereum``).
    Retorna preço em USD, mercado, volume 24h, variação 24h e ofertas.
    Levanta ``ValidationError`` para id inválido; id inexistente vira 404.
    """
    coin = _require_coin_id(coin_id)
    data, err = _fetch_json("coinpaprika", f"{_COINPAPRIKA_API}/tickers/{quote(coin)}",
                            _COINPAPRIKA_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("coinpaprika", coin_id=coin, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("coinpaprika", "resposta inesperada da CoinPaprika")
    quotes = (data.get("quotes") or {}).get("USD") or {}
    return _ok(
        "coinpaprika", coin_id=coin, found=True,
        name=data.get("name"), symbol=data.get("symbol"), rank=data.get("rank"),
        price_usd=_as_float(quotes.get("price")),
        market_cap_usd=_as_float(quotes.get("market_cap")),
        volume_24h_usd=_as_float(quotes.get("volume_24h")),
        change_24h=_as_float(quotes.get("percent_change_24h")),
        change_7d=_as_float(quotes.get("percent_change_7d")),
        ath_price=_as_float(quotes.get("ath_price")),
        circulating_supply=_as_float(data.get("circulating_supply")),
        total_supply=_as_float(data.get("total_supply")),
        max_supply=_as_float(data.get("max_supply")),
        beta_value=_as_float(data.get("beta_value")),
        last_updated=data.get("last_updated"),
    )


def coinpaprika_ohlcv(coin_id: str) -> dict[str, Any]:
    """Último candle diário (OHLCV) de uma moeda (CoinPaprika, sem chave).

    Retorna abertura, máxima, mínima, fechamento, volume e capitalização
    do dia. Levanta ``ValidationError`` para id inválido.
    """
    coin = _require_coin_id(coin_id)
    data, err = _fetch_json(
        "coinpaprika", f"{_COINPAPRIKA_API}/coins/{quote(coin)}/ohlcv/latest",
        _COINPAPRIKA_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("coinpaprika", coin_id=coin, found=False)
        return err
    candle = data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else {}
    if not candle:
        return _ok("coinpaprika", coin_id=coin, found=False)
    return _ok(
        "coinpaprika", coin_id=coin, found=True,
        time_open=candle.get("time_open"), time_close=candle.get("time_close"),
        open=_as_float(candle.get("open")), high=_as_float(candle.get("high")),
        low=_as_float(candle.get("low")), close=_as_float(candle.get("close")),
        volume=_as_float(candle.get("volume")),
        market_cap=_as_float(candle.get("market_cap")),
    )


def coinpaprika_global() -> dict[str, Any]:
    """Panorama global do mercado (CoinPaprika, sem chave).

    Retorna capitalização total, volume 24h, dominância do Bitcoin e
    número de criptomoedas. Sem parâmetros.
    """
    data, err = _fetch_json("coinpaprika", f"{_COINPAPRIKA_API}/global",
                            _COINPAPRIKA_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("coinpaprika", "resposta inesperada da CoinPaprika")
    return _ok(
        "coinpaprika",
        market_cap_usd=_as_float(data.get("market_cap_usd")),
        volume_24h_usd=_as_float(data.get("volume_24h_usd")),
        bitcoin_dominance=_as_float(data.get("bitcoin_dominance_percentage")),
        cryptocurrencies_number=_as_int(data.get("cryptocurrencies_number")),
        market_cap_ath_value=_as_float(data.get("market_cap_ath_value")),
        market_cap_change_24h=_as_float(data.get("market_cap_change_24h")),
        last_updated=data.get("last_updated"),
    )

# ---------------------------------------------------------------------------
# DexScreener (pares DEX, preço, liquidez e volume; 300 req/min, sem chave)
# ---------------------------------------------------------------------------

def _dexscreener_pair(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um par DEX da resposta do DexScreener."""
    base = item.get("baseToken") or {}
    quote_token = item.get("quoteToken") or {}
    liquidity = item.get("liquidity") or {}
    volume = item.get("volume") or {}
    change = item.get("priceChange") or {}
    txns = item.get("txns") or {}
    txns_24h = txns.get("h24") or {}
    return {
        "chain_id": item.get("chainId"),
        "dex_id": item.get("dexId"),
        "pair_address": item.get("pairAddress"),
        "pair_url": item.get("url"),
        "base_token": {"address": base.get("address"), "name": base.get("name"),
                       "symbol": base.get("symbol")},
        "quote_token": {"address": quote_token.get("address"),
                        "name": quote_token.get("name"),
                        "symbol": quote_token.get("symbol")},
        "price_usd": _as_float(item.get("priceUsd")),
        "price_native": _as_float(item.get("priceNative")),
        "liquidity_usd": _as_float(liquidity.get("usd")),
        "volume_24h": _as_float(volume.get("h24")),
        "volume_6h": _as_float(volume.get("h6")),
        "volume_1h": _as_float(volume.get("h1")),
        "change_24h": _as_float(change.get("h24")),
        "change_6h": _as_float(change.get("h6")),
        "change_1h": _as_float(change.get("h1")),
        "txns_24h": (
            {"buys": _as_int(txns_24h.get("buys")),
             "sells": _as_int(txns_24h.get("sells"))}
            if txns_24h.get("buys") is not None or txns_24h.get("sells") is not None
            else None
        ),
        "fdv": _as_float(item.get("fdv")),
        "market_cap": _as_float(item.get("marketCap")),
        "pair_created_at": item.get("pairCreatedAt"),
    }


def _dexscreener_pairs(data: Any) -> list[dict[str, Any]]:
    """Extrai a lista de pares da resposta do DexScreener."""
    pairs = []
    if isinstance(data, dict):
        for item in data.get("pairs") or []:
            if isinstance(item, dict):
                pairs.append(_dexscreener_pair(item))
    return pairs


def dexscreener_token_pairs(token_address: str) -> dict[str, Any]:
    """Pares DEX de um token em todas as cadeias (DexScreener, sem chave).

    Retorna preço, liquidez, volume e variação de cada par onde o token
    negocia. Levanta ``ValidationError`` para endereço inválido.
    """
    address = _require_token_address(token_address)
    data, err = _fetch_json(
        "dexscreener", f"{_DEXSCREENER_API}/latest/dex/tokens/{quote(address)}",
        _DEXSCREENER_HOST,
    )
    if err is not None:
        return err
    return _ok("dexscreener", token_address=address,
               pairs=_dexscreener_pairs(data))


def dexscreener_pair(chain_id: str, pair_address: str) -> dict[str, Any]:
    """Um par DEX por cadeia e endereço do par (DexScreener, sem chave).

    ``chain_id`` é o slug da cadeia (``ethereum``, ``solana``, ``bsc``).
    Par inexistente retorna ``pairs`` vazio. Levanta ``ValidationError``
    para cadeia ou endereço inválidos.
    """
    chain = _require_network_slug(chain_id, "chain_id")
    address = _require_token_address(pair_address)
    data, err = _fetch_json(
        "dexscreener",
        f"{_DEXSCREENER_API}/latest/dex/pairs/{quote(chain)}/{quote(address)}",
        _DEXSCREENER_HOST,
    )
    if err is not None:
        return err
    return _ok("dexscreener", chain_id=chain, pair_address=address,
               pairs=_dexscreener_pairs(data))


def dexscreener_search(query: str) -> dict[str, Any]:
    """Busca pares DEX por nome, símbolo ou endereço (DexScreener, sem chave).

    Retorna os pares encontrados com preço, liquidez e volume. Levanta
    ``ValidationError`` para busca vazia.
    """
    text = _require_text(query, "query")
    data, err = _fetch_json(
        "dexscreener", f"{_DEXSCREENER_API}/latest/dex/search?q={quote(text)}",
        _DEXSCREENER_HOST,
    )
    if err is not None:
        return err
    return _ok("dexscreener", query=text, pairs=_dexscreener_pairs(data))


# ---------------------------------------------------------------------------
# GeckoTerminal (pools DEX, preço e OHLCV; 30 req/min, sem chave)
# ---------------------------------------------------------------------------

def _geckoterminal_pool(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um pool da resposta do GeckoTerminal (formato JSON:API)."""
    attrs = item.get("attributes") or {}
    relationships = item.get("relationships") or {}
    base = (relationships.get("base_token") or {}).get("data") or {}
    quote_token = (relationships.get("quote_token") or {}).get("data") or {}
    price_change = attrs.get("price_change_percentage") or {}
    volume = attrs.get("volume_usd") or {}
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "address": attrs.get("address"),
        "base_token_id": base.get("id"),
        "quote_token_id": quote_token.get("id"),
        "base_token_price_usd": _as_float(attrs.get("base_token_price_usd")),
        "quote_token_price_usd": _as_float(attrs.get("quote_token_price_usd")),
        "fdv_usd": _as_float(attrs.get("fdv_usd")),
        "market_cap_usd": _as_float(attrs.get("market_cap_usd")),
        "reserve_usd": _as_float(attrs.get("reserve_in_usd")),
        "change_24h": _as_float(price_change.get("h24")),
        "change_1h": _as_float(price_change.get("h1")),
        "volume_24h": _as_float(volume.get("h24")),
        "volume_1h": _as_float(volume.get("h1")),
        "pool_created_at": attrs.get("pool_created_at"),
    }


def geckoterminal_pool(network: str, pool_address: str) -> dict[str, Any]:
    """Um pool DEX por rede e endereço (GeckoTerminal, sem chave).

    ``network`` é o slug da rede (``eth``, ``polygon-pos``, ``bsc``,
    ``solana``). Pool inexistente vira 404. Levanta ``ValidationError``
    para rede ou endereço inválidos.
    """
    network = _require_network_slug(network)
    address = _require_token_address(pool_address)
    data, err = _fetch_json(
        "geckoterminal",
        f"{_GECKOTERMINAL_API}/networks/{quote(network)}/pools/{quote(address)}",
        _GECKOTERMINAL_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("geckoterminal", network=network, pool_address=address,
                       found=False)
        return err
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        return _fail("geckoterminal", "resposta inesperada do GeckoTerminal")
    return _ok("geckoterminal", network=network, pool_address=address,
               found=True, pool=_geckoterminal_pool(data["data"]))


def geckoterminal_token(network: str, token_address: str) -> dict[str, Any]:
    """Um token por rede e endereço, com preço e mercado (GeckoTerminal).

    Retorna nome, símbolo, preço em USD, FDV, capitalização e volume 24h.
    Token inexistente vira 404. Levanta ``ValidationError`` para rede ou
    endereço inválidos.
    """
    network = _require_network_slug(network)
    address = _require_token_address(token_address)
    data, err = _fetch_json(
        "geckoterminal",
        f"{_GECKOTERMINAL_API}/networks/{quote(network)}/tokens/{quote(address)}",
        _GECKOTERMINAL_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("geckoterminal", network=network, token_address=address,
                       found=False)
        return err
    if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
        return _fail("geckoterminal", "resposta inesperada do GeckoTerminal")
    attrs = data["data"].get("attributes") or {}
    price_change = attrs.get("price_change_percentage") or {}
    volume = attrs.get("volume_usd") or {}
    return _ok(
        "geckoterminal", network=network, token_address=address, found=True,
        name=attrs.get("name"), symbol=attrs.get("symbol"),
        address=attrs.get("address"), decimals=_as_int(attrs.get("decimals")),
        total_supply=attrs.get("total_supply"),
        price_usd=_as_float(attrs.get("price_usd")),
        fdv_usd=_as_float(attrs.get("fdv_usd")),
        market_cap_usd=_as_float(attrs.get("market_cap_usd")),
        volume_24h=_as_float(volume.get("h24")),
        change_24h=_as_float(price_change.get("h24")),
        gt_score=_as_float(attrs.get("gt_score")),
    )


def geckoterminal_pool_ohlcv(network: str, pool_address: str,
                             timeframe: str = "day", limit: int = 30) -> dict[str, Any]:
    """Candles OHLCV de um pool DEX (GeckoTerminal, sem chave).

    ``timeframe`` aceita ``minute``, ``hour`` ou ``day``; ``limit`` aceita
    1..100 candles (mais recentes primeiro na resposta). Retorna candles
    ``[timestamp, abertura, máxima, mínima, fechamento, volume]``. Levanta
    ``ValidationError`` para rede, endereço, timeframe ou limite inválidos.
    """
    network = _require_network_slug(network)
    address = _require_token_address(pool_address)
    frame = _require_timeframe(timeframe)
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "geckoterminal",
        f"{_GECKOTERMINAL_API}/networks/{quote(network)}/pools/{quote(address)}"
        f"/ohlcv/{frame}?aggregate=1&limit={limit}",
        _GECKOTERMINAL_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("geckoterminal", network=network, pool_address=address,
                       timeframe=frame, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("geckoterminal", "resposta inesperada do GeckoTerminal")
    ohlcv = ((data.get("data") or {}).get("attributes") or {}).get("ohlcv_list")
    return _ok("geckoterminal", network=network, pool_address=address,
               timeframe=frame, found=True, candles=ohlcv or [])


# ---------------------------------------------------------------------------
# DexPaprika (pares DEX; chave grátis opcional, free com atraso até 60s)
# ---------------------------------------------------------------------------

def _dexpaprika_headers() -> dict[str, str]:
    """Cabeçalho ``Authorization`` quando há chave; vazio no modo keyless."""
    key = _api_key("DEXPAPRIKA_API_KEY")
    return {"Authorization": key} if key is not None else {}


def _dexpaprika_summary(item: dict[str, Any]) -> dict[str, Any]:
    """Extrai o resumo (preço, liquidez, volume) de um item DexPaprika."""
    summary = item.get("summary") or {}
    return {
        "price_usd": _as_float(summary.get("price_usd") if summary.get("price_usd") is not None else item.get("price_usd")),
        "liquidity_usd": _as_float(summary.get("liquidity_usd") if summary.get("liquidity_usd") is not None else item.get("liquidity_usd")),
        "volume_usd_24h": _as_float(summary.get("volume_usd_24h") if summary.get("volume_usd_24h") is not None else item.get("volume_usd_24h")),
        "price_change_24h": _as_float(summary.get("price_change_percentage_24h") if summary.get("price_change_percentage_24h") is not None else item.get("price_change_percentage_24h")),
        "transactions_24h": _as_int(summary.get("transactions_24h")),
        "fdv_usd": _as_float(summary.get("fdv_usd") if summary.get("fdv_usd") is not None else item.get("fdv_usd")),
        "market_cap_usd": _as_float(summary.get("market_cap_usd") if summary.get("market_cap_usd") is not None else item.get("market_cap_usd")),
    }


def _dexpaprika_pool(item: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um pool da resposta do DexPaprika."""
    out: dict[str, Any] = {
        "id": item.get("id"),
        "dex_id": item.get("dex_id"),
        "dex_name": item.get("dex_name"),
        "chain_id": item.get("chain_id"),
        "address": item.get("address"),
        "created_at": item.get("created_at"),
        "tokens": [
            {"address": token.get("address"), "name": token.get("name"),
             "symbol": token.get("symbol"), "decimals": token.get("decimals")}
            for token in (item.get("tokens") or [])
            if isinstance(token, dict)
        ],
    }
    out.update(_dexpaprika_summary(item))
    return out


def dexpaprika_pool(network: str, pool_address: str) -> dict[str, Any]:
    """Um pool DEX por rede e endereço (DexPaprika, sem chave ou com chave).

    Endereço confirmado na documentação oficial (docs.dexpaprika.com):
    ``GET /networks/{network}/pools/{pool_address}``. Retorna tokens do
    par, preço, liquidez, volume e atividade por janela (5m a 24h). Pool
    inexistente vira 404. Levanta ``ValidationError`` para rede ou
    endereço inválidos.
    """
    network = _require_network_slug(network)
    address = _require_token_address(pool_address)
    data, err = _fetch_json(
        "dexpaprika",
        f"{_DEXPAPRIKA_API}/networks/{quote(network)}/pools/{quote(address)}",
        _DEXPAPRIKA_HOST, headers=_dexpaprika_headers(),
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("dexpaprika", network=network, pool_address=address,
                       found=False)
        return err
    if not isinstance(data, dict):
        return _fail("dexpaprika", "resposta inesperada do DexPaprika")
    pool = _dexpaprika_pool(data)
    for window in ("5m", "15m", "30m", "1h", "6h", "24h"):
        entry = data.get(window)
        if isinstance(entry, dict):
            pool[f"activity_{window}"] = {
                "volume_usd": _as_float(entry.get("volume_usd")),
                "buys": _as_int(entry.get("buys")),
                "sells": _as_int(entry.get("sells")),
                "txns": _as_int(entry.get("txns")),
            }
    return _ok("dexpaprika", network=network, pool_address=address,
               found=True, pool=pool)


def dexpaprika_token(network: str, token_address: str) -> dict[str, Any]:
    """Um token por rede e endereço, com preço e resumo (DexPaprika).

    Endereço confirmado na documentação oficial:
    ``GET /networks/{network}/tokens/{address}``. Token inexistente vira
    404. Levanta ``ValidationError`` para rede ou endereço inválidos.
    """
    network = _require_network_slug(network)
    address = _require_token_address(token_address)
    data, err = _fetch_json(
        "dexpaprika",
        f"{_DEXPAPRIKA_API}/networks/{quote(network)}/tokens/{quote(address)}",
        _DEXPAPRIKA_HOST, headers=_dexpaprika_headers(),
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("dexpaprika", network=network, token_address=address,
                       found=False)
        return err
    if not isinstance(data, dict):
        return _fail("dexpaprika", "resposta inesperada do DexPaprika")
    out: dict[str, Any] = {
        "id": data.get("id"),
        "address": data.get("address"),
        "name": data.get("name"),
        "symbol": data.get("symbol"),
        "decimals": data.get("decimals"),
        "chain_id": data.get("chain_id"),
    }
    out.update(_dexpaprika_summary(data))
    return _ok("dexpaprika", network=network, token_address=address,
               found=True, token=out)


def dexpaprika_token_pools(network: str, token_address: str,
                           limit: int = 10) -> dict[str, Any]:
    """Pools de um token numa rede, por volume (DexPaprika).

    Endereço confirmado na documentação oficial:
    ``GET /networks/{network}/tokens/{address}/pools`` (a resposta envolve
    as linhas num array ``results``). Retorna até ``limit`` pools (1..100).
    Levanta ``ValidationError`` para rede, endereço ou limite inválidos.
    """
    network = _require_network_slug(network)
    address = _require_token_address(token_address)
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "dexpaprika",
        f"{_DEXPAPRIKA_API}/networks/{quote(network)}/tokens/{quote(address)}"
        f"/pools?limit={limit}",
        _DEXPAPRIKA_HOST, headers=_dexpaprika_headers(),
    )
    if err is not None:
        return err
    rows: list[Any] = []
    if isinstance(data, dict):
        rows = data.get("results") or []
    elif isinstance(data, list):
        rows = data
    pools = [_dexpaprika_pool(item) for item in rows if isinstance(item, dict)]
    return _ok("dexpaprika", network=network, token_address=address, pools=pools)


def dexpaprika_networks() -> dict[str, Any]:
    """Redes suportadas pelo DexPaprika, com volume 24h e nº de pools.

    Endereço confirmado na documentação oficial: ``GET /networks``.
    Sem parâmetros.
    """
    data, err = _fetch_json("dexpaprika", f"{_DEXPAPRIKA_API}/networks",
                            _DEXPAPRIKA_HOST, headers=_dexpaprika_headers())
    if err is not None:
        return err
    networks = []
    rows = data if isinstance(data, list) else []
    for item in rows:
        if not isinstance(item, dict):
            continue
        networks.append({
            "id": item.get("id"),
            "name": item.get("name"),
            "chain_id": item.get("chain_id"),
            "short_name": item.get("short_name"),
            "volume_usd_24h": _as_float(item.get("volume_usd_24h")),
            "pools_count": _as_int(item.get("pools_count")),
        })
    return _ok("dexpaprika", networks=networks)


def dexpaprika_pool_ohlcv(network: str, pool_address: str,
                          interval: str = "24h", start: int | None = None,
                          limit: int = 30) -> dict[str, Any]:
    """Candles OHLCV de um pool DEX (DexPaprika).

    Endereço confirmado na documentação oficial:
    ``GET /networks/{network}/pools/{pool}/ohlcv?start=X&interval=24h``.
    ``interval`` aceita ``5m``, ``15m``, ``30m``, ``1h``, ``6h``, ``12h``
    ou ``24h``; ``start`` é o timestamp Unix de início (opcional);
    ``limit`` aceita 1..100 candles. Levanta ``ValidationError`` para
    rede, endereço, intervalo, início ou limite inválidos.
    """
    network = _require_network_slug(network)
    address = _require_token_address(pool_address)
    interval = _require_interval(interval)
    limit = _require_limit(limit)
    query = f"?interval={quote(interval)}&limit={limit}"
    if start is not None:
        query += f"&start={_require_epoch(start)}"
    data, err = _fetch_json(
        "dexpaprika",
        f"{_DEXPAPRIKA_API}/networks/{quote(network)}/pools/{quote(address)}"
        f"/ohlcv{query}",
        _DEXPAPRIKA_HOST, headers=_dexpaprika_headers(),
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("dexpaprika", network=network, pool_address=address,
                       interval=interval, found=False)
        return err
    candles: list[Any] = []
    if isinstance(data, dict):
        raw = data.get("ohlcv") or data.get("candles") or data.get("data") or []
        candles = raw if isinstance(raw, list) else []
    elif isinstance(data, list):
        candles = data
    return _ok("dexpaprika", network=network, pool_address=address,
               interval=interval, found=True, candles=candles)

# ---------------------------------------------------------------------------
# Dogechain (Dogecoin: saldo, txs e blocos — API v3; 120 req/min, sem chave)
# ---------------------------------------------------------------------------

def _dogechain_data(data: Any) -> tuple[Any | None, str | None]:
    """Desembrulha a resposta da Dogechain v3 (``{"data": ...}`` ou direta).

    Retorna ``(dados, None)`` ou ``(None, mensagem_de_erro)`` quando a API
    sinaliza falha no corpo. Os caminhos da API v3 seguem o relatório
    (não confirmados ao vivo); o parse é defensivo e aceita as variações
    de formato documentadas pela API.
    """
    if isinstance(data, dict) and "data" in data:
        inner = data["data"]
        if isinstance(data.get("success"), bool) and not data["success"]:
            return None, str(data.get("error") or data.get("message") or "Dogechain recusou a requisição")
        return inner, None
    if isinstance(data, dict) and isinstance(data.get("success"), bool) and not data["success"]:
        return None, str(data.get("error") or data.get("message") or "Dogechain recusou a requisição")
    return data, None


def dogechain_balance(address: str) -> dict[str, Any]:
    """Saldo de um endereço Dogecoin (Dogechain v3, sem chave).

    Retorna saldo confirmado e total em DOGE. Os caminhos da API v3
    (``/api/v3/address/balance/{address}``) seguem o relatório e não
    foram confirmados ao vivo. Levanta ``ValidationError`` para endereço
    Dogecoin inválido.
    """
    value = _require_doge_address(address)
    data, err = _fetch_json(
        "dogechain", f"{_DOGECHAIN_API}/address/balance/{quote(value)}",
        _DOGECHAIN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("dogechain", address=value, found=False)
        return err
    payload, problem = _dogechain_data(data)
    if problem is not None:
        return _fail("dogechain", problem)
    if isinstance(payload, (int, float)):
        return _ok("dogechain", address=value, found=True, balance_doge=float(payload))
    if not isinstance(payload, dict):
        return _fail("dogechain", "resposta inesperada da Dogechain")
    balance = _as_float(payload.get("balance"))
    if balance is None:
        balance = _as_float(payload.get("confirmed"))
    return _ok(
        "dogechain", address=value, found=True,
        balance_doge=balance,
        confirmed_doge=_as_float(payload.get("confirmed")),
        unconfirmed_doge=_as_float(payload.get("unconfirmed")),
    )


def dogechain_transactions(address: str, limit: int = 10) -> dict[str, Any]:
    """Transações de um endereço Dogecoin (Dogechain v3, sem chave).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro. Os
    caminhos da API v3 (``/api/v3/address/transactions/{address}``)
    seguem o relatório e não foram confirmados ao vivo. Levanta
    ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value = _require_doge_address(address)
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "dogechain",
        f"{_DOGECHAIN_API}/address/transactions/{quote(value)}?limit={limit}",
        _DOGECHAIN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("dogechain", address=value, transactions=[])
        return err
    payload, problem = _dogechain_data(data)
    if problem is not None:
        return _fail("dogechain", problem)
    rows: list[Any] = []
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, dict):
        rows = payload.get("transactions") or payload.get("txs") or []
    transactions = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        transactions.append({
            "txid": item.get("txid") or item.get("hash"),
            "block_height": _as_int(item.get("block_height") or item.get("blockheight")),
            "time": _as_int(item.get("time") or item.get("timestamp")),
            "value_doge": _as_float(item.get("value")),
            "confirmations": _as_int(item.get("confirmations")),
        })
    return _ok("dogechain", address=value, transactions=transactions)


def dogechain_transaction(txid: str) -> dict[str, Any]:
    """Uma transação Dogecoin por txid (Dogechain v3, sem chave).

    Retorna bloco, confirmações, taxa e entradas/saídas. Os caminhos da
    API v3 (``/api/v3/transaction/{txid}``) seguem o relatório e não foram
    confirmados ao vivo. Levanta ``ValidationError`` para txid inválido.
    """
    value = _require_txid(txid)
    data, err = _fetch_json(
        "dogechain", f"{_DOGECHAIN_API}/transaction/{value}", _DOGECHAIN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("dogechain", txid=value, found=False)
        return err
    payload, problem = _dogechain_data(data)
    if problem is not None:
        return _fail("dogechain", problem)
    if not isinstance(payload, dict):
        return _fail("dogechain", "resposta inesperada da Dogechain")
    return _ok(
        "dogechain", txid=value, found=True,
        block_hash=payload.get("block_hash") or payload.get("blockhash"),
        block_height=_as_int(payload.get("block_height") or payload.get("blockheight")),
        time=_as_int(payload.get("time") or payload.get("timestamp")),
        confirmations=_as_int(payload.get("confirmations")),
        fee_doge=_as_float(payload.get("fee")),
        inputs=payload.get("inputs") or [],
        outputs=payload.get("outputs") or [],
    )


def dogechain_block(block: str) -> dict[str, Any]:
    """Um bloco Dogecoin por hash ou altura (Dogechain v3, sem chave).

    Aceita hash de bloco (64 hex) ou altura numérica. Retorna altura,
    tempo, nº de transações e tamanho. Os caminhos da API v3
    (``/api/v3/block/{hash_ou_altura}``) seguem o relatório e não foram
    confirmados ao vivo. Levanta ``ValidationError`` para entrada inválida.
    """
    value = _require_text(block, "block")
    if _TXID_RE.match(value):
        identifier = value.lower()
    elif value.isdigit():
        identifier = value
    else:
        raise ValidationError("block deve ser um hash de 64 hex ou uma altura numérica")
    data, err = _fetch_json(
        "dogechain", f"{_DOGECHAIN_API}/block/{identifier}", _DOGECHAIN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("dogechain", block=value, found=False)
        return err
    payload, problem = _dogechain_data(data)
    if problem is not None:
        return _fail("dogechain", problem)
    if not isinstance(payload, dict):
        return _fail("dogechain", "resposta inesperada da Dogechain")
    return _ok(
        "dogechain", block=value, found=True,
        hash=payload.get("hash"),
        height=_as_int(payload.get("height") or payload.get("block_height")),
        time=_as_int(payload.get("time") or payload.get("timestamp")),
        tx_count=_as_int(payload.get("tx_count") or payload.get("n_tx")),
        size=_as_int(payload.get("size")),
        confirmations=_as_int(payload.get("confirmations")),
    )


# ---------------------------------------------------------------------------
# Stellar Horizon (XLM: contas, saldos, txs, ativos e DEX; sem chave)
# ---------------------------------------------------------------------------

def stellar_account(account_id: str) -> dict[str, Any]:
    """Conta Stellar: saldos, signatários e limites (Horizon, sem chave).

    Retorna saldos em XLM e em ativos emitidos, sequência e limiares.
    Conta inexistente vira 404. Levanta ``ValidationError`` para conta
    fora do formato ``G...``.
    """
    account = _require_stellar_account(account_id)
    data, err = _fetch_json(
        "stellar", f"{_STELLAR_API}/accounts/{account}", _STELLAR_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("stellar", account_id=account, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("stellar", "resposta inesperada do Horizon")
    balances = []
    for item in data.get("balances") or []:
        if not isinstance(item, dict):
            continue
        balances.append({
            "asset_type": item.get("asset_type"),
            "asset_code": item.get("asset_code"),
            "asset_issuer": item.get("asset_issuer"),
            "balance": item.get("balance"),
            "limit": item.get("limit"),
            "buying_liabilities": item.get("buying_liabilities"),
            "selling_liabilities": item.get("selling_liabilities"),
        })
    return _ok(
        "stellar", account_id=account, found=True,
        sequence=_as_int(data.get("sequence")),
        subentry_count=_as_int(data.get("subentry_count")),
        num_sponsoring=_as_int(data.get("num_sponsoring")),
        num_sponsored=_as_int(data.get("num_sponsored")),
        thresholds=data.get("thresholds"),
        flags=data.get("flags"),
        signers=data.get("signers") or [],
        balances=balances,
    )


def stellar_transactions(account_id: str, limit: int = 10) -> dict[str, Any]:
    """Transações de uma conta Stellar (Horizon, sem chave).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para conta inválida ou limite fora de 1..100.
    """
    account = _require_stellar_account(account_id)
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "stellar",
        f"{_STELLAR_API}/accounts/{account}/transactions?limit={limit}&order=desc",
        _STELLAR_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("stellar", account_id=account, transactions=[])
        return err
    if not isinstance(data, dict):
        return _fail("stellar", "resposta inesperada do Horizon")
    records = ((data.get("_embedded") or {}).get("records")) or []
    transactions = []
    for item in records:
        if not isinstance(item, dict):
            continue
        transactions.append({
            "id": item.get("id"),
            "hash": item.get("hash"),
            "ledger": _as_int(item.get("ledger")),
            "created_at": item.get("created_at"),
            "source_account": item.get("source_account"),
            "fee_charged": item.get("fee_charged"),
            "successful": item.get("successful"),
            "memo": item.get("memo"),
            "memo_type": item.get("memo_type"),
        })
    return _ok("stellar", account_id=account, transactions=transactions)


def stellar_assets(asset_code: str, limit: int = 10) -> dict[str, Any]:
    """Ativos Stellar por código (Horizon, sem chave).

    Busca ativos emitidos com o código dado (``USDC``, ``XLM`` etc.) e
    retorna emissor, nº de contas e limites de autorização. Retorna até
    ``limit`` ativos (1..100). Levanta ``ValidationError`` para código ou
    limite inválidos.
    """
    code = _require_text(asset_code, "asset_code").upper()
    if not re.fullmatch(r"[A-Z0-9]{1,12}", code):
        raise ValidationError(f"asset_code deve ter 1 a 12 letras/dígitos: {code}")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "stellar",
        f"{_STELLAR_API}/assets?asset_code={quote(code)}&limit={limit}&order=desc",
        _STELLAR_HOST,
    )
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("stellar", "resposta inesperada do Horizon")
    records = ((data.get("_embedded") or {}).get("records")) or []
    assets = []
    for item in records:
        if not isinstance(item, dict):
            continue
        flags = item.get("flags") or {}
        assets.append({
            "asset_type": item.get("asset_type"),
            "asset_code": item.get("asset_code"),
            "asset_issuer": item.get("asset_issuer"),
            "amount": item.get("amount"),
            "num_accounts": _as_int(item.get("num_accounts")),
            "num_claimable_balances": _as_int(item.get("num_claimable_balances")),
            "num_liquidity_pools": _as_int(item.get("num_liquidity_pools")),
            "authorized": flags.get("auth_required") is False,
            "auth_required": flags.get("auth_required"),
            "auth_revocable": flags.get("auth_revocable"),
            "auth_immutable": flags.get("auth_immutable"),
        })
    return _ok("stellar", asset_code=code, assets=assets)


def stellar_order_book(buying_asset_code: str, buying_asset_issuer: str) -> dict[str, Any]:
    """Livro de ofertas XLM → ativo (DEX da Stellar, Horizon, sem chave).

    Retorna as melhores ofertas de compra (bids) e venda (asks) do par
    XLM nativo contra o ativo comprado. Levanta ``ValidationError`` para
    código ou emissor inválidos.
    """
    code = _require_text(buying_asset_code, "buying_asset_code").upper()
    if not re.fullmatch(r"[A-Z0-9]{1,12}", code):
        raise ValidationError(f"buying_asset_code deve ter 1 a 12 letras/dígitos: {code}")
    issuer = _require_stellar_account(buying_asset_issuer)
    asset_type = "credit_alphanum4" if len(code) <= 4 else "credit_alphanum12"
    url = (
        f"{_STELLAR_API}/order_book?selling_asset_type=native"
        f"&buying_asset_type={asset_type}&buying_asset_code={quote(code)}"
        f"&buying_asset_issuer={quote(issuer)}"
    )
    data, err = _fetch_json("stellar", url, _STELLAR_HOST)
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("stellar", "resposta inesperada do Horizon")
    return _ok(
        "stellar", buying_asset_code=code, buying_asset_issuer=issuer,
        bids=data.get("bids") or [], asks=data.get("asks") or [],
    )


# ---------------------------------------------------------------------------
# SoChain (BTC, LTC, DOGE e ZEC: saldo e txs; sem chave)
# ---------------------------------------------------------------------------

def _sochain_data(data: Any) -> tuple[Any | None, str | None]:
    """Desembrulha a resposta da SoChain v2 (``{"status", "data"}``).

    Retorna ``(dados, None)`` ou ``(None, mensagem)`` quando ``status``
    é ``fail``. Os caminhos da API v2 seguem o relatório (não
    confirmados ao vivo); o parse é defensivo.
    """
    if not isinstance(data, dict):
        return None, "resposta inesperada da SoChain"
    problem = _status_error(data)
    if problem is not None:
        return None, problem
    return data.get("data"), None


def sochain_address(coin: str, address: str) -> dict[str, Any]:
    """Saldo e transações de um endereço (SoChain v2, sem chave).

    ``coin`` aceita ``BTC``, ``LTC``, ``DOGE`` ou ``ZEC``. Retorna saldo
    confirmado e não confirmado e as transações do endereço. Os caminhos
    da API v2 (``/api/v2/address/{coin}/{address}``) seguem o relatório
    e não foram confirmados ao vivo. Levanta ``ValidationError`` para
    moeda sem suporte ou endereço vazio.
    """
    coin = _require_sochain_coin(coin)
    value = _require_text(address, "address")
    data, err = _fetch_json(
        "sochain", f"{_SOCHAIN_API}/address/{coin}/{quote(value)}", _SOCHAIN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("sochain", coin=coin, address=value, found=False)
        return err
    payload, problem = _sochain_data(data)
    if problem is not None:
        return _fail("sochain", f"SoChain respondeu: {problem}")
    if not isinstance(payload, dict):
        return _fail("sochain", "resposta inesperada da SoChain")
    transactions = []
    for item in payload.get("txs") or []:
        if not isinstance(item, dict):
            continue
        transactions.append({
            "txid": item.get("txid"),
            "confirmations": _as_int(item.get("confirmations")),
            "time": _as_int(item.get("time")),
            "value": _as_float(item.get("value")),
        })
    return _ok(
        "sochain", coin=coin, address=value, found=True,
        network=payload.get("network"),
        confirmed_balance=_as_float(payload.get("confirmed_balance")),
        unconfirmed_balance=_as_float(payload.get("unconfirmed_balance")),
        transactions=transactions,
    )


def sochain_transaction(coin: str, txid: str) -> dict[str, Any]:
    """Uma transação por txid (SoChain v2, sem chave).

    Retorna bloco, confirmações, tempo e entradas/saídas. Os caminhos da
    API v2 (``/api/v2/get_tx/{coin}/{txid}``) seguem o relatório e não
    foram confirmados ao vivo. Levanta ``ValidationError`` para moeda sem
    suporte ou txid inválido.
    """
    coin = _require_sochain_coin(coin)
    value = _require_txid(txid)
    data, err = _fetch_json(
        "sochain", f"{_SOCHAIN_API}/get_tx/{coin}/{value}", _SOCHAIN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("sochain", coin=coin, txid=value, found=False)
        return err
    payload, problem = _sochain_data(data)
    if problem is not None:
        return _fail("sochain", f"SoChain respondeu: {problem}")
    if not isinstance(payload, dict):
        return _fail("sochain", "resposta inesperada da SoChain")
    return _ok(
        "sochain", coin=coin, txid=value, found=True,
        blockhash=payload.get("blockhash"),
        blockheight=_as_int(payload.get("blockheight")),
        confirmations=_as_int(payload.get("confirmations")),
        time=_as_int(payload.get("time")),
        inputs=payload.get("inputs") or [],
        outputs=payload.get("outputs") or [],
    )


def sochain_info(coin: str) -> dict[str, Any]:
    """Informações da rede: preço, hashrate e dificuldade (SoChain v2).

    ``coin`` aceita ``BTC``, ``LTC``, ``DOGE`` ou ``ZEC``. Os caminhos da
    API v2 (``/api/v2/get_info/{coin}``) seguem o relatório e não foram
    confirmados ao vivo. Levanta ``ValidationError`` para moeda sem suporte.
    """
    coin = _require_sochain_coin(coin)
    data, err = _fetch_json(
        "sochain", f"{_SOCHAIN_API}/get_info/{coin}", _SOCHAIN_HOST,
    )
    if err is not None:
        return err
    payload, problem = _sochain_data(data)
    if problem is not None:
        return _fail("sochain", f"SoChain respondeu: {problem}")
    if not isinstance(payload, dict):
        return _fail("sochain", "resposta inesperada da SoChain")
    return _ok(
        "sochain", coin=coin,
        name=payload.get("name"),
        network=payload.get("network"),
        price_usd=_as_float(payload.get("price_usd")),
        hashrate=_as_float(payload.get("hashrate")),
        difficulty=_as_float(payload.get("difficulty")),
        block_height=_as_int(payload.get("block_height")),
        unconfirmed_txs=_as_int(payload.get("unconfirmed_txs")),
    )
