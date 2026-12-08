"""Testes dos conectores OSINT de cripto e blockchain da segunda onda
(área 19.1) — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_crypto.FETCH`` trocado por stub).
Endereços Dogecoin válidos são gerados no próprio teste a partir de
bytes fixos.
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_crypto as crypto2
from garbage_intel.net import FetchResult

# --- Fixtures ---------------------------------------------------------------

ETH_LOWER = "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"
WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"
SOLANA_ADDRESS = "DYw8jCTfwHNRJhhmFcbXvVDTqWMEVFBX6ZKUmG5CNSKK"
TXID = "a" * 64
BLOCK_HASH = "b" * 64
STELLAR_ACCOUNT = "G" + "A" * 55

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    """Codifica bytes em Base58 (só para gerar fixtures de teste)."""
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, remainder = divmod(number, 58)
        out = _B58_ALPHABET[remainder] + out
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + out


def _make_doge_address() -> str:
    """Gera um endereço Dogecoin válido (Base58Check, versão 0x1E)."""
    payload = b"\x1e" + bytes.fromhex("11" * 20)
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


DOGE_ADDRESS = _make_doge_address()

ALL_KEYS = {
    "COINGECKO_API_KEY": "test-coingecko-key",
    "COINMARKETCAP_API_KEY": "test-cmc-key",
    "DEXPAPRIKA_API_KEY": "test-dexpaprika-key",
}


# --- Stub de FETCH ----------------------------------------------------------

def _fake_result(url: str, status: int, payload, headers=None) -> FetchResult:
    if isinstance(payload, bytes):
        body = payload
    elif payload is None:
        body = b""
    else:
        body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers=headers or {},
        body=body, sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
    )


class _StubFetch:
    """FETCH falso: casa prefixo de URL com (status, payload, headers).

    O valor da rota pode ser um callable ``(url) -> (status, payload, headers)``
    para despachar por parâmetro de consulta. URLs sem rota devolvem 404.
    """

    def __init__(self, routes: dict):
        self.routes = routes
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                if callable(response):
                    status, payload, headers = response(url)
                else:
                    status, payload, headers = response
                return _fake_result(url, status, payload, headers)
        return _fake_result(url, 404, None)


class _Crypto2TestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = crypto2.FETCH
        self.stub = _StubFetch(self.routes)
        crypto2.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        crypto2.FETCH = self._orig_fetch


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_coin_id_valido_e_invalido(self):
        self.assertEqual(crypto2._require_coin_id("Bitcoin"), "bitcoin")
        self.assertEqual(crypto2._require_coin_id("btc-bitcoin"), "btc-bitcoin")
        with self.assertRaises(ValidationError):
            crypto2._require_coin_id("Bitcoin!")
        with self.assertRaises(ValidationError):
            crypto2._require_coin_id("")

    def test_symbol_valido_e_invalido(self):
        self.assertEqual(crypto2._require_symbol("btc"), "BTC")
        with self.assertRaises(ValidationError):
            crypto2._require_symbol("btc!")
        with self.assertRaises(ValidationError):
            crypto2._require_symbol("A" * 13)

    def test_token_address_evm_e_solana(self):
        self.assertEqual(crypto2._require_token_address(ETH_LOWER), ETH_LOWER)
        self.assertEqual(crypto2._require_token_address(SOLANA_ADDRESS), SOLANA_ADDRESS)
        with self.assertRaises(ValidationError):
            crypto2._require_token_address("curto")
        with self.assertRaises(ValidationError):
            crypto2._require_token_address("0x1234")

    def test_stellar_account(self):
        self.assertEqual(crypto2._require_stellar_account(STELLAR_ACCOUNT), STELLAR_ACCOUNT)
        with self.assertRaises(ValidationError):
            crypto2._require_stellar_account("G" + "A" * 54)
        with self.assertRaises(ValidationError):
            crypto2._require_stellar_account("0" * 56)

    def test_doge_address(self):
        self.assertEqual(crypto2._require_doge_address(DOGE_ADDRESS), DOGE_ADDRESS)
        self.assertTrue(DOGE_ADDRESS.startswith("D"))
        tampered = DOGE_ADDRESS[:-1] + ("1" if DOGE_ADDRESS[-1] != "1" else "2")
        with self.assertRaises(ValidationError):
            crypto2._require_doge_address(tampered)
        with self.assertRaises(ValidationError):
            crypto2._require_doge_address(ETH_LOWER)

    def test_sochain_coin(self):
        self.assertEqual(crypto2._require_sochain_coin("btc"), "BTC")
        with self.assertRaises(ValidationError):
            crypto2._require_sochain_coin("ETH")

    def test_timeframe_e_intervalo(self):
        self.assertEqual(crypto2._require_timeframe("Day"), "day")
        with self.assertRaises(ValidationError):
            crypto2._require_timeframe("week")
        self.assertEqual(crypto2._require_interval("1h"), "1h")
        with self.assertRaises(ValidationError):
            crypto2._require_interval("2h")

    def test_txid(self):
        self.assertEqual(crypto2._require_txid(TXID.upper()), TXID)
        with self.assertRaises(ValidationError):
            crypto2._require_txid("xyz")


# --- CoinGecko --------------------------------------------------------------

def _coingecko_dispatch(url: str):
    if "/simple/price" in url:
        return 200, {"bitcoin": {"usd": 97000.0, "usd_market_cap": 1900000000000,
                                 "usd_24h_vol": 30000000000,
                                 "usd_24h_change": 2.5}}, {}
    if "/market_chart" in url:
        return 200, {"prices": [[1700000000000, 97000.0], [1700086400000, 98000.0]],
                     "market_caps": [[1700000000000, 1900000000000]],
                     "total_volumes": [[1700000000000, 30000000000]]}, {}
    if "/search" in url:
        return 200, {"coins": [{"id": "bitcoin", "name": "Bitcoin", "symbol": "BTC",
                                "market_cap_rank": 1}],
                     "exchanges": [], "categories": []}, {}
    return 200, {"id": "bitcoin", "symbol": "btc", "name": "Bitcoin",
                 "market_data": {"market_cap_rank": 1,
                                 "current_price": {"usd": 97000.0},
                                 "market_cap": {"usd": 1900000000000},
                                 "total_volume": {"usd": 30000000000},
                                 "price_change_percentage_24h": 2.5,
                                 "price_change_percentage_7d": 5.0,
                                 "circulating_supply": 19700000,
                                 "total_supply": 21000000,
                                 "max_supply": 21000000,
                                 "ath": {"usd": 100000.0},
                                 "atl": {"usd": 0.01}},
                 "links": {"homepage": ["https://bitcoin.org"],
                           "repos_url": {"github": ["https://github.com/bitcoin/bitcoin"]}},
                 "description": {"en": "Bitcoin is a cryptocurrency."}}, {}


class TestCoinGecko(_Crypto2TestCase):
    routes = {"https://api.coingecko.com/api/v3": _coingecko_dispatch}

    def test_price_sucesso(self):
        result = crypto2.coingecko_price("bitcoin")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "coingecko")
        self.assertEqual(result["price"], 97000.0)
        self.assertEqual(result["market_cap"], 1900000000000)
        self.assertEqual(result["change_24h"], 2.5)
        self.assertIn("rate_limit", result)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.coingecko.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["x-cg-demo-api-key"], "test-coingecko-key")

    def test_price_keyless_sem_header(self):
        with mock.patch.dict(os.environ, {"COINGECKO_API_KEY": ""}):
            result = crypto2.coingecko_price("bitcoin")
        self.assertTrue(result["ok"])
        _, kwargs = self.stub.calls[-1]
        self.assertNotIn("x-cg-demo-api-key", kwargs["headers"])

    def test_coin_sucesso(self):
        result = crypto2.coingecko_coin("bitcoin")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["market_cap_rank"], 1)
        self.assertEqual(result["homepage"], "https://bitcoin.org")
        self.assertEqual(result["max_supply"], 21000000)

    def test_market_chart_sucesso(self):
        result = crypto2.coingecko_market_chart("bitcoin", days=2)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["prices"]), 2)
        self.assertEqual(result["prices"][0][1], 97000.0)

    def test_search_sucesso(self):
        result = crypto2.coingecko_search("bitcoin")
        self.assertTrue(result["ok"])
        self.assertEqual(result["coins"][0]["id"], "bitcoin")

    def test_coin_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.coingecko_price("Bitcoin!")
        with self.assertRaises(ValidationError):
            crypto2.coingecko_price("")

    def test_vs_currency_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.coingecko_price("bitcoin", vs_currency="us-dollar")

    def test_days_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.coingecko_market_chart("bitcoin", days=0)
        with self.assertRaises(ValidationError):
            crypto2.coingecko_market_chart("bitcoin", days=366)


class TestCoinGeckoNotFound(_Crypto2TestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto2.coingecko_coin("bitcoin")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestCoinGeckoRateLimit(_Crypto2TestCase):
    routes = {"https://api.coingecko.com/api/v3": (
        429, {"error": "too many requests"}, {"retry-after": "60"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = crypto2.coingecko_price("bitcoin")
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")
        self.assertEqual(result["status"], 429)


class TestCoinGeckoInvalidJson(_Crypto2TestCase):
    routes = {"https://api.coingecko.com/api/v3": (200, b"isto nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = crypto2.coingecko_price("bitcoin")
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- CoinMarketCap ----------------------------------------------------------

def _cmc_dispatch(url: str):
    if "/listings/latest" in url:
        return 200, {"status": {"error_code": 0, "error_message": None},
                     "data": [{"id": 1, "name": "Bitcoin", "symbol": "BTC",
                               "slug": "bitcoin", "cmc_rank": 1,
                               "circulating_supply": 19700000,
                               "total_supply": 21000000, "max_supply": 21000000,
                               "quote": {"USD": {"price": 97000.0,
                                                 "market_cap": 1900000000000,
                                                 "volume_24h": 30000000000,
                                                 "percent_change_1h": 0.1,
                                                 "percent_change_24h": 2.5,
                                                 "percent_change_7d": 5.0,
                                                 "last_updated": "2026-12-07T00:00:00.000Z"}}}]}, {}
    return 200, {"status": {"error_code": 0, "error_message": None},
                 "data": {"BTC": {"id": 1, "name": "Bitcoin", "symbol": "BTC",
                                  "slug": "bitcoin", "cmc_rank": 1,
                                  "circulating_supply": 19700000,
                                  "total_supply": 21000000, "max_supply": 21000000,
                                  "quote": {"USD": {"price": 97000.0,
                                                    "market_cap": 1900000000000,
                                                    "volume_24h": 30000000000,
                                                    "percent_change_1h": 0.1,
                                                    "percent_change_24h": 2.5,
                                                    "percent_change_7d": 5.0,
                                                    "last_updated": "2026-12-07T00:00:00.000Z"}}}}}, {}


class TestCoinMarketCap(_Crypto2TestCase):
    routes = {"https://pro-api.coinmarketcap.com/v1": _cmc_dispatch}

    def test_price_sucesso(self):
        result = crypto2.coinmarketcap_price("BTC")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "coinmarketcap")
        self.assertTrue(result["found"])
        self.assertEqual(result["price"], 97000.0)
        self.assertEqual(result["rank"], 1)
        self.assertEqual(result["change_24h"], 2.5)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("pro-api.coinmarketcap.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["X-CMC_PRO_API_KEY"], "test-cmc-key")

    def test_price_simbolo_minusculo_normalizado(self):
        result = crypto2.coinmarketcap_price("btc")
        self.assertTrue(result["ok"])
        self.assertIn("symbol=BTC", self.stub.calls[-1][0])

    def test_listings_sucesso(self):
        result = crypto2.coinmarketcap_listings(limit=1)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["listings"]), 1)
        self.assertEqual(result["listings"][0]["symbol"], "BTC")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"COINMARKETCAP_API_KEY": ""}):
            result = crypto2.coinmarketcap_price("BTC")
        self.assertFalse(result["ok"])
        self.assertIn("COINMARKETCAP_API_KEY", result["error"])

    def test_simbolo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.coinmarketcap_price("BTC!")
        with self.assertRaises(ValidationError):
            crypto2.coinmarketcap_price("")

    def test_convert_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.coinmarketcap_price("BTC", convert="US")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.coinmarketcap_listings(limit=0)


class TestCoinMarketCapNotFound(_Crypto2TestCase):
    routes = {"https://pro-api.coinmarketcap.com/v1": (
        200, {"status": {"error_code": 0, "error_message": None}, "data": {}}, {},
    )}

    def test_simbolo_ausente_vira_found_false(self):
        result = crypto2.coinmarketcap_price("ZZZ")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestCoinMarketCapStatusError(_Crypto2TestCase):
    routes = {"https://pro-api.coinmarketcap.com/v1": (
        200, {"status": {"error_code": 1002, "error_message": "API key invalid"},
              "data": {}}, {},
    )}

    def test_erro_no_status_nao_levanta(self):
        result = crypto2.coinmarketcap_price("BTC")
        self.assertFalse(result["ok"])
        self.assertIn("API key invalid", result["error"])


# --- CoinPaprika ------------------------------------------------------------

def _coinpaprika_dispatch(url: str):
    if "/ohlcv/latest" in url:
        return 200, [{"time_open": "2026-12-06T00:00:00Z",
                      "time_close": "2026-12-07T00:00:00Z",
                      "open": 96000.0, "high": 99000.0, "low": 95000.0,
                      "close": 97000.0, "volume": 30000000000,
                      "market_cap": 1900000000000}], {}
    if "/global" in url:
        return 200, {"market_cap_usd": 3500000000000, "volume_24h_usd": 100000000000,
                     "bitcoin_dominance_percentage": 55.0,
                     "cryptocurrencies_number": 12000,
                     "market_cap_ath_value": 4000000000000,
                     "market_cap_change_24h": 1.5,
                     "last_updated": 1700000000}, {}
    return 200, {"id": "btc-bitcoin", "name": "Bitcoin", "symbol": "BTC", "rank": 1,
                 "circulating_supply": 19700000, "total_supply": 21000000,
                 "max_supply": 21000000, "beta_value": 1.0,
                 "last_updated": "2026-12-07T00:00:00Z",
                 "quotes": {"USD": {"price": 97000.0, "market_cap": 1900000000000,
                                    "volume_24h": 30000000000,
                                    "percent_change_24h": 2.5,
                                    "percent_change_7d": 5.0,
                                    "ath_price": 100000.0}}}, {}


class TestCoinPaprika(_Crypto2TestCase):
    routes = {"https://api.coinpaprika.com/v1": _coinpaprika_dispatch}

    def test_ticker_sucesso(self):
        result = crypto2.coinpaprika_ticker("btc-bitcoin")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "coinpaprika")
        self.assertTrue(result["found"])
        self.assertEqual(result["price_usd"], 97000.0)
        self.assertEqual(result["rank"], 1)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.coinpaprika.com", kwargs["allowed_hosts"])

    def test_ohlcv_sucesso(self):
        result = crypto2.coinpaprika_ohlcv("btc-bitcoin")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["close"], 97000.0)
        self.assertEqual(result["high"], 99000.0)

    def test_global_sucesso(self):
        result = crypto2.coinpaprika_global()
        self.assertTrue(result["ok"])
        self.assertEqual(result["bitcoin_dominance"], 55.0)
        self.assertEqual(result["cryptocurrencies_number"], 12000)

    def test_coin_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.coinpaprika_ticker("BTC Bitcoin!")


class TestCoinPaprikaNotFound(_Crypto2TestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto2.coinpaprika_ticker("btc-bitcoin")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- DexScreener ------------------------------------------------------------

_DEX_PAIR = {
    "chainId": "ethereum", "dexId": "uniswap", "pairAddress": WETH,
    "url": "https://dexscreener.com/ethereum/0xabc",
    "baseToken": {"address": WETH, "name": "Wrapped Ether", "symbol": "WETH"},
    "quoteToken": {"address": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                   "name": "Tether USD", "symbol": "USDT"},
    "priceUsd": "3000.5", "priceNative": "1.0",
    "liquidity": {"usd": 50000000, "base": 10000, "quote": 30000000},
    "volume": {"h24": 10000000, "h6": 3000000, "h1": 500000, "m5": 10000},
    "priceChange": {"h24": 2.0, "h6": 1.0, "h1": 0.5, "m5": 0.1},
    "txns": {"h24": {"buys": 100, "sells": 90}},
    "fdv": 300000000, "marketCap": 300000000, "pairCreatedAt": 1600000000000,
}


def _dexscreener_dispatch(url: str):
    return 200, {"schemaVersion": "1.0.0", "pairs": [_DEX_PAIR]}, {}


class TestDexScreener(_Crypto2TestCase):
    routes = {"https://api.dexscreener.com": _dexscreener_dispatch}

    def test_token_pairs_sucesso(self):
        result = crypto2.dexscreener_token_pairs(WETH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "dexscreener")
        self.assertEqual(len(result["pairs"]), 1)
        pair = result["pairs"][0]
        self.assertEqual(pair["price_usd"], 3000.5)
        self.assertEqual(pair["liquidity_usd"], 50000000)
        self.assertEqual(pair["txns_24h"], {"buys": 100, "sells": 90})
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.dexscreener.com", kwargs["allowed_hosts"])

    def test_token_solana_sucesso(self):
        result = crypto2.dexscreener_token_pairs(SOLANA_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["pairs"]), 1)

    def test_pair_sucesso(self):
        result = crypto2.dexscreener_pair("ethereum", WETH)
        self.assertTrue(result["ok"])
        self.assertIn("/latest/dex/pairs/ethereum/", self.stub.calls[-1][0])
        self.assertEqual(result["pairs"][0]["dex_id"], "uniswap")

    def test_search_sucesso(self):
        result = crypto2.dexscreener_search("WETH")
        self.assertTrue(result["ok"])
        self.assertIn("q=WETH", self.stub.calls[-1][0])

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.dexscreener_token_pairs("curto")
        with self.assertRaises(ValidationError):
            crypto2.dexscreener_pair("ethereum", "curto")

    def test_busca_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.dexscreener_search("   ")


# --- GeckoTerminal ----------------------------------------------------------

def _geckoterminal_dispatch(url: str):
    if "/ohlcv/" in url:
        return 200, {"data": {"id": "eth_0xabc", "type": "ohlcv",
                              "attributes": {"ohlcv_list": [
                                  [1700000000, "3000", "3100", "2900", "3050", "1000000"],
                              ]}}}, {}
    if "/tokens/" in url:
        return 200, {"data": {"id": "eth_0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
                              "type": "token",
                              "attributes": {"name": "Wrapped Ether", "symbol": "WETH",
                                           "address": WETH, "decimals": 18,
                                           "total_supply": "100000000000000000000000",
                                           "price_usd": "3000.5", "fdv_usd": "300000000",
                                           "market_cap_usd": "300000000",
                                           "volume_usd": {"h24": "10000000"},
                                           "price_change_percentage": {"h24": "2.0"},
                                           "gt_score": 99.5}}}, {}
    return 200, {"data": {"id": "eth_0xabc", "type": "pool",
                          "attributes": {"name": "WETH / USDT", "address": WETH,
                                       "base_token_price_usd": "3000.5",
                                       "quote_token_price_usd": "1.0",
                                       "fdv_usd": "300000000",
                                       "market_cap_usd": "300000000",
                                       "reserve_in_usd": "50000000",
                                       "price_change_percentage": {"h24": "2.0", "h1": "0.5"},
                                       "volume_usd": {"h24": "10000000", "h1": "500000"},
                                       "pool_created_at": "2021-01-01T00:00:00Z"},
                          "relationships": {
                              "base_token": {"data": {"id": "eth_0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "type": "token"}},
                              "quote_token": {"data": {"id": "eth_0xdac17f958d2ee523a2206206994597c13d831ec7", "type": "token"}}}}}, {}


class TestGeckoTerminal(_Crypto2TestCase):
    routes = {"https://api.geckoterminal.com/api/v2": _geckoterminal_dispatch}

    def test_pool_sucesso(self):
        result = crypto2.geckoterminal_pool("eth", WETH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "geckoterminal")
        self.assertTrue(result["found"])
        self.assertEqual(result["pool"]["base_token_price_usd"], 3000.5)
        self.assertEqual(result["pool"]["volume_24h"], 10000000)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.geckoterminal.com", kwargs["allowed_hosts"])

    def test_token_sucesso(self):
        result = crypto2.geckoterminal_token("eth", WETH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["price_usd"], 3000.5)
        self.assertEqual(result["symbol"], "WETH")

    def test_ohlcv_sucesso(self):
        result = crypto2.geckoterminal_pool_ohlcv("eth", WETH, timeframe="day")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["candles"]), 1)
        self.assertEqual(result["candles"][0][4], "3050")

    def test_timeframe_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.geckoterminal_pool_ohlcv("eth", WETH, timeframe="week")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.geckoterminal_pool_ohlcv("eth", WETH, limit=0)

    def test_rede_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.geckoterminal_pool("ETH!", WETH)


class TestGeckoTerminalNotFound(_Crypto2TestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto2.geckoterminal_pool("eth", WETH)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- DexPaprika -------------------------------------------------------------

_DEXPAPRIKA_POOL = {
    "id": "0xabc", "dex_id": "uniswap_v3", "dex_name": "Uniswap V3",
    "chain_id": "ethereum", "address": WETH, "created_at": "2021-01-01T00:00:00Z",
    "tokens": [{"address": WETH, "name": "Wrapped Ether", "symbol": "WETH",
                "decimals": 18},
               {"address": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                "name": "Tether USD", "symbol": "USDT", "decimals": 6}],
    "summary": {"price_usd": 3000.5, "liquidity_usd": 50000000,
                "volume_usd_24h": 10000000, "price_change_percentage_24h": 2.0,
                "transactions_24h": 190, "fdv_usd": 300000000,
                "market_cap_usd": 300000000},
    "24h": {"volume_usd": 10000000, "buys": 100, "sells": 90, "txns": 190},
    "1h": {"volume_usd": 500000, "buys": 10, "sells": 9, "txns": 19},
}


def _dexpaprika_dispatch(url: str):
    if url.endswith("/networks"):
        return 200, [{"id": "ethereum", "name": "Ethereum", "chain_id": 1,
                      "short_name": "eth", "volume_usd_24h": 5000000000,
                      "pools_count": 100000}], {}
    if "/ohlcv" in url:
        return 200, {"ohlcv": [[1700000000, 3000, 3100, 2900, 3050, 1000000]]}, {}
    if "/tokens/" in url and url.endswith("/pools?limit=10"):
        return 200, {"results": [_DEXPAPRIKA_POOL], "page_info": {"page": 1}}, {}
    if "/tokens/" in url:
        return 200, {"id": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
                     "address": WETH, "name": "Wrapped Ether", "symbol": "WETH",
                     "decimals": 18, "chain_id": "ethereum",
                     "summary": {"price_usd": 3000.5, "liquidity_usd": 50000000,
                                 "volume_usd_24h": 10000000,
                                 "price_change_percentage_24h": 2.0,
                                 "transactions_24h": 190, "fdv_usd": 300000000,
                                 "market_cap_usd": 300000000}}, {}
    return 200, _DEXPAPRIKA_POOL, {}


class TestDexPaprika(_Crypto2TestCase):
    routes = {"https://api.dexpaprika.com": _dexpaprika_dispatch}

    def test_pool_sucesso(self):
        result = crypto2.dexpaprika_pool("ethereum", WETH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "dexpaprika")
        self.assertTrue(result["found"])
        self.assertEqual(result["pool"]["price_usd"], 3000.5)
        self.assertEqual(result["pool"]["dex_name"], "Uniswap V3")
        self.assertEqual(result["pool"]["activity_24h"]["buys"], 100)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.dexpaprika.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Authorization"], "test-dexpaprika-key")

    def test_pool_keyless_sem_header(self):
        with mock.patch.dict(os.environ, {"DEXPAPRIKA_API_KEY": ""}):
            result = crypto2.dexpaprika_pool("ethereum", WETH)
        self.assertTrue(result["ok"])
        _, kwargs = self.stub.calls[-1]
        self.assertNotIn("Authorization", kwargs["headers"])

    def test_token_sucesso(self):
        result = crypto2.dexpaprika_token("ethereum", WETH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["token"]["symbol"], "WETH")
        self.assertEqual(result["token"]["price_usd"], 3000.5)

    def test_token_pools_sucesso(self):
        result = crypto2.dexpaprika_token_pools("ethereum", WETH)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["pools"]), 1)
        self.assertEqual(result["pools"][0]["dex_id"], "uniswap_v3")

    def test_networks_sucesso(self):
        result = crypto2.dexpaprika_networks()
        self.assertTrue(result["ok"])
        self.assertEqual(result["networks"][0]["id"], "ethereum")
        self.assertEqual(result["networks"][0]["pools_count"], 100000)

    def test_ohlcv_sucesso(self):
        result = crypto2.dexpaprika_pool_ohlcv("ethereum", WETH, interval="24h")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["candles"]), 1)
        self.assertIn("interval=24h", self.stub.calls[-1][0])

    def test_ohlcv_com_start(self):
        result = crypto2.dexpaprika_pool_ohlcv("ethereum", WETH, start=1700000000)
        self.assertTrue(result["ok"])
        self.assertIn("start=1700000000", self.stub.calls[-1][0])

    def test_intervalo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.dexpaprika_pool_ohlcv("ethereum", WETH, interval="2h")

    def test_start_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.dexpaprika_pool_ohlcv("ethereum", WETH, start=-1)


class TestDexPaprikaNotFound(_Crypto2TestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto2.dexpaprika_pool("ethereum", WETH)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Dogechain --------------------------------------------------------------

def _dogechain_dispatch(url: str):
    if "/address/balance/" in url:
        return 200, {"success": True, "data": {"balance": 1234.5, "confirmed": 1200.0,
                                              "unconfirmed": 34.5}}, {}
    if "/address/transactions/" in url:
        return 200, {"success": True, "data": {"transactions": [
            {"txid": TXID, "block_height": 5000000, "time": 1700000000,
             "value": 10.5, "confirmations": 100}]}}, {}
    if "/transaction/" in url:
        return 200, {"success": True, "data": {"txid": TXID, "block_hash": BLOCK_HASH,
                                              "block_height": 5000000,
                                              "time": 1700000000, "confirmations": 100,
                                              "fee": 0.01,
                                              "inputs": [{"address": DOGE_ADDRESS, "value": 10.5}],
                                              "outputs": [{"address": DOGE_ADDRESS, "value": 10.49}]}}, {}
    return 200, {"success": True, "data": {"hash": BLOCK_HASH, "height": 5000000,
                                           "time": 1700000000, "tx_count": 50,
                                           "size": 100000, "confirmations": 100}}, {}


class TestDogechain(_Crypto2TestCase):
    routes = {"https://dogechain.info/api/v3": _dogechain_dispatch}

    def test_balance_sucesso(self):
        result = crypto2.dogechain_balance(DOGE_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "dogechain")
        self.assertTrue(result["found"])
        self.assertEqual(result["balance_doge"], 1234.5)
        self.assertEqual(result["confirmed_doge"], 1200.0)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("dogechain.info", kwargs["allowed_hosts"])

    def test_transactions_sucesso(self):
        result = crypto2.dogechain_transactions(DOGE_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["transactions"]), 1)
        self.assertEqual(result["transactions"][0]["txid"], TXID)
        self.assertEqual(result["transactions"][0]["value_doge"], 10.5)

    def test_transaction_sucesso(self):
        result = crypto2.dogechain_transaction(TXID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["block_height"], 5000000)
        self.assertEqual(result["fee_doge"], 0.01)

    def test_block_por_hash(self):
        result = crypto2.dogechain_block(BLOCK_HASH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["height"], 5000000)
        self.assertEqual(result["tx_count"], 50)

    def test_block_por_altura(self):
        result = crypto2.dogechain_block("5000000")
        self.assertTrue(result["ok"])
        self.assertEqual(result["height"], 5000000)

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.dogechain_balance(ETH_LOWER)
        with self.assertRaises(ValidationError):
            crypto2.dogechain_balance("curto")

    def test_txid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.dogechain_transaction("xyz")

    def test_block_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.dogechain_block("nem-hash-nem-altura")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.dogechain_transactions(DOGE_ADDRESS, limit=0)


class TestDogechainNotFound(_Crypto2TestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto2.dogechain_balance(DOGE_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestDogechainFailureBody(_Crypto2TestCase):
    routes = {"https://dogechain.info/api/v3": (
        200, {"success": False, "error": "address not found"}, {},
    )}

    def test_success_false_nao_levanta(self):
        result = crypto2.dogechain_balance(DOGE_ADDRESS)
        self.assertFalse(result["ok"])
        self.assertIn("address not found", result["error"])


# --- Stellar Horizon ---------------------------------------------------------

def _stellar_dispatch(url: str):
    if "/transactions" in url:
        return 200, {"_embedded": {"records": [
            {"id": "1", "hash": TXID, "ledger": 50000000,
             "created_at": "2026-12-07T00:00:00Z",
             "source_account": STELLAR_ACCOUNT, "fee_charged": "100",
             "successful": True, "memo": None, "memo_type": "none"}]}}, {}
    if "/assets" in url:
        return 200, {"_embedded": {"records": [
            {"asset_type": "credit_alphanum4", "asset_code": "USDC",
             "asset_issuer": STELLAR_ACCOUNT, "amount": "1000000000",
             "num_accounts": 500000, "num_claimable_balances": 100,
             "num_liquidity_pools": 50,
             "flags": {"auth_required": False, "auth_revocable": False,
                       "auth_immutable": False}}]}}, {}
    if "/order_book" in url:
        return 200, {"bids": [{"price": "0.10", "price_r": {"n": 1, "d": 10},
                               "amount": "1000"}],
                     "asks": [{"price": "0.11", "price_r": {"n": 11, "d": 100},
                               "amount": "2000"}]}, {}
    return 200, {"id": STELLAR_ACCOUNT, "account_id": STELLAR_ACCOUNT,
                 "sequence": "123456789", "subentry_count": 2,
                 "num_sponsoring": 0, "num_sponsored": 0,
                 "thresholds": {"low_threshold": 0, "med_threshold": 0,
                                "high_threshold": 0},
                 "flags": {"auth_required": False, "auth_revocable": False,
                           "auth_immutable": False},
                 "signers": [{"weight": 1, "key": STELLAR_ACCOUNT, "type": "ed25519_public_key"}],
                 "balances": [{"balance": "100.5", "asset_type": "native"},
                              {"balance": "50.0", "asset_type": "credit_alphanum4",
                               "asset_code": "USDC", "asset_issuer": STELLAR_ACCOUNT,
                               "limit": "1000000"}]}, {}


class TestStellar(_Crypto2TestCase):
    routes = {"https://horizon.stellar.org": _stellar_dispatch}

    def test_account_sucesso(self):
        result = crypto2.stellar_account(STELLAR_ACCOUNT)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "stellar")
        self.assertTrue(result["found"])
        self.assertEqual(result["sequence"], 123456789)
        self.assertEqual(len(result["balances"]), 2)
        self.assertEqual(result["balances"][0]["balance"], "100.5")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("horizon.stellar.org", kwargs["allowed_hosts"])

    def test_transactions_sucesso(self):
        result = crypto2.stellar_transactions(STELLAR_ACCOUNT)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["transactions"]), 1)
        self.assertEqual(result["transactions"][0]["hash"], TXID)
        self.assertTrue(result["transactions"][0]["successful"])

    def test_assets_sucesso(self):
        result = crypto2.stellar_assets("USDC")
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["assets"]), 1)
        self.assertEqual(result["assets"][0]["num_accounts"], 500000)
        self.assertFalse(result["assets"][0]["auth_required"])

    def test_order_book_sucesso(self):
        result = crypto2.stellar_order_book("USDC", STELLAR_ACCOUNT)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["bids"]), 1)
        self.assertEqual(result["bids"][0]["price"], "0.10")
        self.assertIn("buying_asset_type=credit_alphanum4", self.stub.calls[-1][0])
        self.assertIn("selling_asset_type=native", self.stub.calls[-1][0])

    def test_order_book_codigo_longo_usa_alphanum12(self):
        result = crypto2.stellar_order_book("LONGCODE12", STELLAR_ACCOUNT)
        self.assertTrue(result["ok"])
        self.assertIn("buying_asset_type=credit_alphanum12", self.stub.calls[-1][0])

    def test_conta_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.stellar_account("curta")
        with self.assertRaises(ValidationError):
            crypto2.stellar_transactions("0" * 56)

    def test_codigo_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.stellar_assets("USDC!")
        with self.assertRaises(ValidationError):
            crypto2.stellar_order_book("USDC", "curto")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.stellar_transactions(STELLAR_ACCOUNT, limit=101)


class TestStellarNotFound(_Crypto2TestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto2.stellar_account(STELLAR_ACCOUNT)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- SoChain ----------------------------------------------------------------

def _sochain_dispatch(url: str):
    if "/get_tx/" in url:
        return 200, {"status": "success", "data": {"txid": TXID, "confirmations": 6,
                                                  "time": 1700000000,
                                                  "blockhash": BLOCK_HASH,
                                                  "blockheight": 800000,
                                                  "inputs": [{"address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                                                              "value": 1.0}],
                                                  "outputs": [{"address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                                                               "value": 0.99}]}}, {}
    if "/get_info/" in url:
        return 200, {"status": "success", "data": {"network": "BTC", "name": "Bitcoin",
                                                  "price_usd": 97000.0,
                                                  "hashrate": 500000000000000000000,
                                                  "difficulty": 70000000000000,
                                                  "block_height": 800000,
                                                  "unconfirmed_txs": 5000}}, {}
    return 200, {"status": "success", "data": {"network": "BTC",
                                              "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                                              "confirmed_balance": 40.0,
                                              "unconfirmed_balance": 0.0,
                                              "txs": [{"txid": TXID, "confirmations": 6,
                                                       "time": 1700000000, "value": 1.0}]}}, {}


class TestSoChain(_Crypto2TestCase):
    routes = {"https://chain.so/api/v2": _sochain_dispatch}

    def test_address_sucesso(self):
        result = crypto2.sochain_address("BTC", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "sochain")
        self.assertTrue(result["found"])
        self.assertEqual(result["confirmed_balance"], 40.0)
        self.assertEqual(len(result["transactions"]), 1)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("chain.so", kwargs["allowed_hosts"])

    def test_address_moeda_minuscula(self):
        result = crypto2.sochain_address("doge", DOGE_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertIn("/address/DOGE/", self.stub.calls[-1][0])

    def test_transaction_sucesso(self):
        result = crypto2.sochain_transaction("BTC", TXID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["confirmations"], 6)
        self.assertEqual(result["blockheight"], 800000)

    def test_info_sucesso(self):
        result = crypto2.sochain_info("BTC")
        self.assertTrue(result["ok"])
        self.assertEqual(result["price_usd"], 97000.0)
        self.assertEqual(result["name"], "Bitcoin")

    def test_moeda_sem_suporte_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.sochain_address("ETH", "0xabc")
        with self.assertRaises(ValidationError):
            crypto2.sochain_info("XRP")

    def test_txid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.sochain_transaction("BTC", "xyz")

    def test_endereco_vazio_levanta(self):
        with self.assertRaises(ValidationError):
            crypto2.sochain_address("BTC", "   ")


class TestSoChainFailure(_Crypto2TestCase):
    routes = {"https://chain.so/api/v2": (
        200, {"status": "fail", "data": None, "message": "address not found"}, {},
    )}

    def test_status_fail_nao_levanta(self):
        result = crypto2.sochain_address("BTC", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        self.assertFalse(result["ok"])
        self.assertIn("address not found", result["error"])


class TestSoChainNotFound(_Crypto2TestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto2.sochain_address("BTC", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in crypto2.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(crypto2.__all__))
        self.assertEqual(len(crypto2.SOURCES), 9)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in crypto2.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(crypto2, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        for key in ("coingecko", "coinpaprika", "dexscreener", "geckoterminal",
                    "dexpaprika", "dogechain", "stellar", "sochain"):
            self.assertFalse(crypto2.SOURCES[key]["needs_key"], key)
        self.assertTrue(crypto2.SOURCES["coinmarketcap"]["needs_key"])

    def test_not_linked_e_dict(self):
        self.assertIsInstance(crypto2.NOT_LINKED, dict)
        self.assertEqual(crypto2.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
