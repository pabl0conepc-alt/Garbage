"""Testes do lote C03 (grupo C): cripto e blockchain — candidatas.

Fixtures sintéticas em memória; nenhuma requisição sai para a rede: o
``FETCH`` do módulo é substituído por um fake que devolve respostas
gravadas (mempool.space, Blockscout, Solana, TronGrid, BscScan,
PolygonScan, Blockchair, XRPL, Koios e CoinGecko).
"""

import hashlib
import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_crypto_cand_c1 as cr
from garbage_intel.modules.osint_crypto import keccak_256
from garbage_intel.net import FetchResult

ADDR_BTC = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
ADDR_BTC2 = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
ADDR_ETH = "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"
TX_ETH = "0x" + "ab" * 32
ADDR_SOL = "11111111111111111111111111111111"
ADDR_XRP = "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59"


def result(url, payload, status=200, final_url=None):
    """Monta um FetchResult sintético a partir de dict/str/bytes."""
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return FetchResult(
        url=url,
        final_url=final_url or url,
        status=status,
        headers={},
        body=body,
        sha256=hashlib.sha256(body).hexdigest(),
        address="93.184.216.34",
        elapsed_ms=1,
    )


class FakeWeb:
    """Devolve respostas gravadas por prefixo de URL (maior prefixo primeiro)."""

    def __init__(self, routes):
        self.routes = sorted(routes, key=lambda item: -len(item[0]))
        self.urls = []

    def __call__(self, url, **options):
        self.urls.append(url)
        for prefix, response in self.routes:
            if url.startswith(prefix):
                if isinstance(response, FetchResult):
                    return response
                if callable(response):
                    return response(url, options)
                return result(url, response)
        return result(url, {}, status=404)


def btc_tx(txid, *, fee=1000, size=200, weight=800, height=800000,
           time=1700000000, vin=None, vout=None):
    """Transação BTC no formato bruto do mempool.space."""
    return {
        "txid": txid,
        "fee": fee,
        "size": size,
        "weight": weight,
        "status": {"confirmed": True, "block_height": height, "block_time": time},
        "vin": vin if vin is not None else [
            {"txid": "b" * 64, "prevout": {"scriptpubkey_address": ADDR_BTC, "value": 100000}}
        ],
        "vout": vout if vout is not None else [
            {"scriptpubkey_address": ADDR_BTC2, "value": 90000},
            {"scriptpubkey_address": ADDR_BTC, "value": 9000},
        ],
    }


def rpc_result(value):
    return {"jsonrpc": "2.0", "id": 1, "result": value}


class CryptoTest(unittest.TestCase):
    def setUp(self):
        self._old = cr.FETCH

    def tearDown(self):
        cr.FETCH = self._old

    def set_fetch(self, fake):
        cr.FETCH = fake
        return fake


# ---------------------------------------------------------------------------
# Bitcoin — mempool.space
# ---------------------------------------------------------------------------

class BtcNetworkTest(CryptoTest):
    def test_balance_history(self):
        txs = [btc_tx("a" * 64, time=1700000000), btc_tx("c" * 64, time=1700001000)]
        self.set_fetch(FakeWeb([(f"https://mempool.space/api/address/{ADDR_BTC}/txs", txs)]))
        out = cr.crypto_btc_address_balance_history(ADDR_BTC)
        self.assertEqual(len(out["entries"]), 2)
        self.assertEqual(out["entries"][0]["delta_sats"], -91000)
        self.assertEqual(out["entries"][1]["balance_sats"], -182000)
        self.assertEqual(out["entries"][0]["balance_btc"], -0.00091)

    def test_balance_history_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_btc_address_balance_history("endereco-invalido")
        with self.assertRaises(ValidationError):
            cr.crypto_btc_address_balance_history(ADDR_BTC, limit=0)

    def test_first_seen(self):
        page1 = [btc_tx("a" * 64, time=1700001000)]
        page2 = [btc_tx("d" * 64, time=1700000000, height=799999)]
        self.set_fetch(FakeWeb([
            (f"https://mempool.space/api/address/{ADDR_BTC}/txs/chain/", page2),
            (f"https://mempool.space/api/address/{ADDR_BTC}/txs", page1),
        ]))
        # Página 1 tem só 1 tx (< 25), logo não pagina: a mais antiga é a da pág. 1.
        out = cr.crypto_btc_address_first_seen(ADDR_BTC)
        self.assertTrue(out["found"])
        self.assertEqual(out["txid"], "a" * 64)

    def test_first_seen_empty(self):
        self.set_fetch(FakeWeb([(f"https://mempool.space/api/address/{ADDR_BTC}/txs", [])]))
        out = cr.crypto_btc_address_first_seen(ADDR_BTC)
        self.assertFalse(out["found"])

    def test_tx_count_profile(self):
        payload = {"chain_stats": {"funded_txo_sum": 500000, "spent_txo_sum": 200000, "tx_count": 5},
                   "mempool_stats": {"tx_count": 1, "funded_txo_sum": 1000, "spent_txo_sum": 0}}
        self.set_fetch(FakeWeb([(f"https://mempool.space/api/address/{ADDR_BTC}", payload)]))
        out = cr.crypto_btc_address_tx_count_profile(ADDR_BTC)
        self.assertEqual(out["tx_count"], 5)
        self.assertEqual(out["activity"], "baixa")
        self.assertEqual(out["total_received_sats"], 500000)
        self.assertEqual(out["avg_received_sats_per_tx"], 100000.0)

    def test_tx_count_profile_not_found(self):
        self.set_fetch(FakeWeb([(f"https://mempool.space/api/address/{ADDR_BTC}", {})]))
        out = cr.crypto_btc_address_tx_count_profile(ADDR_BTC)
        self.assertEqual(out["tx_count"], 0)
        self.assertEqual(out["activity"], "sem_atividade")

    def test_counterparty_list(self):
        txs = [btc_tx("a" * 64)]
        self.set_fetch(FakeWeb([(f"https://mempool.space/api/address/{ADDR_BTC}/txs", txs)]))
        out = cr.crypto_btc_address_counterparty_list(ADDR_BTC)
        self.assertEqual(out["counterparty_count"], 1)
        self.assertEqual(out["counterparties"][0]["address"], ADDR_BTC2)
        self.assertEqual(out["counterparties"][0]["directions"], ["sent_to"])
        self.assertEqual(out["counterparties"][0]["total_sats"], 90000)

    def test_counterparty_list_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_btc_address_counterparty_list("x")

    def test_tx_fee_profile(self):
        self.set_fetch(FakeWeb([(f"https://mempool.space/api/tx/{'a' * 64}", btc_tx("a" * 64, fee=2000, weight=800))]))
        out = cr.crypto_btc_tx_fee_profile("A" * 64)
        self.assertEqual(out["fee_sats"], 2000)
        self.assertEqual(out["fee_rate_sat_per_vbyte"], 10.0)
        self.assertEqual(out["fee_level"], "média")

    def test_tx_fee_profile_invalid_txid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_btc_tx_fee_profile("zz")

    def test_tx_input_output_profile(self):
        self.set_fetch(FakeWeb([(f"https://mempool.space/api/tx/{'a' * 64}", btc_tx("a" * 64))]))
        out = cr.crypto_btc_tx_input_output_profile("a" * 64)
        self.assertEqual(out["input_count"], 1)
        self.assertEqual(out["output_count"], 2)
        self.assertEqual(out["total_in_sats"], 100000)
        self.assertEqual(out["total_out_sats"], 99000)
        self.assertEqual(out["largest_output_sats"], 90000)
        self.assertEqual(out["dust_output_count"], 0)

    def test_tx_confirmations(self):
        routes = [
            (f"https://mempool.space/api/tx/{'a' * 64}", btc_tx("a" * 64, height=800000)),
            ("https://mempool.space/api/blocks/tip/height", result("https://mempool.space/api/blocks/tip/height", b"800005")),
        ]
        self.set_fetch(FakeWeb(routes))
        out = cr.crypto_btc_tx_confirmations("a" * 64)
        self.assertEqual(out["confirmations"], 6)
        self.assertEqual(out["tip_height"], 800005)

    def test_tx_confirmations_unconfirmed(self):
        tx = btc_tx("a" * 64)
        tx["status"] = {"confirmed": False}
        self.set_fetch(FakeWeb([(f"https://mempool.space/api/tx/{'a' * 64}", tx)]))
        out = cr.crypto_btc_tx_confirmations("a" * 64)
        self.assertEqual(out["confirmations"], 0)
        self.assertFalse(out["confirmed"])

    def test_block_info_by_height(self):
        block = {"id": "h" * 64, "height": 800000, "timestamp": 1700000000,
                 "tx_count": 3000, "size": 1000000, "weight": 4000000}
        self.set_fetch(FakeWeb([("https://mempool.space/api/block/800000", block)]))
        out = cr.crypto_btc_block_info(800000)
        self.assertEqual(out["height"], 800000)
        self.assertEqual(out["tx_count"], 3000)

    def test_block_info_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_btc_block_info("nao-um-hash")
        with self.assertRaises(ValidationError):
            cr.crypto_btc_block_info(-1)

    def test_mempool_fee_estimate(self):
        fees = {"fastestFee": 12, "halfHourFee": 8, "hourFee": 5, "economyFee": 3, "minimumFee": 1}
        self.set_fetch(FakeWeb([("https://mempool.space/api/v1/fees/recommended", fees)]))
        out = cr.crypto_btc_mempool_fee_estimate()
        self.assertEqual(out["fastest_fee"], 12)
        self.assertEqual(out["suggested_fee_sat_per_vbyte"], 12)
        self.assertEqual(out["unit"], "sat/vB")

    def test_cluster_hint(self):
        txs = [btc_tx("a" * 64, vout=[
            {"scriptpubkey_address": ADDR_BTC2, "value": 90000},
            {"scriptpubkey_address": "1ChangeAddrXyz123456789abcdefgh", "value": 9123},
        ])]
        out = cr.crypto_btc_address_cluster_hint(ADDR_BTC, transactions=txs)
        self.assertEqual(out["cluster_size"], 2)
        self.assertIn("1ChangeAddrXyz123456789abcdefgh", out["cluster_addresses"])

    def test_cluster_hint_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_btc_address_cluster_hint("invalido", transactions=[])

    def test_dust_detect(self):
        txs = [btc_tx("a" * 64, vout=[
            {"scriptpubkey_address": ADDR_BTC, "value": 100},
            {"scriptpubkey_address": ADDR_BTC2, "value": 90000},
        ])]
        out = cr.crypto_btc_dust_tx_detect(ADDR_BTC, transactions=txs)
        self.assertTrue(out["found"])
        self.assertEqual(out["dust_received_count"], 1)
        self.assertEqual(out["dust_received"][0]["value_sats"], 100)

    def test_dust_detect_none(self):
        out = cr.crypto_btc_dust_tx_detect(ADDR_BTC, transactions=[btc_tx("a" * 64)])
        self.assertFalse(out["found"])

    def test_dust_detect_bad_threshold(self):
        with self.assertRaises(ValidationError):
            cr.crypto_btc_dust_tx_detect(ADDR_BTC, transactions=[], dust_sats=0)

    def test_mixing_signals(self):
        tx = {
            "txid": "e" * 64,
            "vin": [{"address": f"in{i}", "value_sats": 100000} for i in range(5)],
            "vout": [{"address": f"out{i}", "value_sats": 100000} for i in range(5)],
        }
        out = cr.crypto_btc_mixing_pattern_signals([tx])
        self.assertEqual(out["signals"]["equal_output_txs"], 1)
        self.assertEqual(out["signals"]["many_input_txs"], 1)
        self.assertEqual(out["level"], "alto")

    def test_mixing_signals_none(self):
        tx = btc_tx("a" * 64, vout=[{"scriptpubkey_address": ADDR_BTC2, "value": 99001}])
        out = cr.crypto_btc_mixing_pattern_signals([tx])
        self.assertEqual(out["level"], "nenhum")
        self.assertEqual(out["score"], 0)

    def test_mixing_signals_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_btc_mixing_pattern_signals("nao-lista")


# ---------------------------------------------------------------------------
# Ethereum — Blockscout
# ---------------------------------------------------------------------------

class EthNetworkTest(CryptoTest):
    def _eth_tx(self):
        return {"hash": TX_ETH, "from": {"hash": ADDR_ETH}, "to": {"hash": ADDR_ETH},
                "value": "1000000000000000000", "status": "ok", "timestamp": "2024-01-01T00:00:00.000000Z",
                "block_number": 19000000, "gas_used": "21000", "gas_limit": "21000",
                "gas_price": "20000000000", "fee": {"value": "420000000000000"}}

    def test_eth_tx_info(self):
        self.set_fetch(FakeWeb([(f"https://eth.blockscout.com/api/v2/transactions/{TX_ETH}", self._eth_tx())]))
        out = cr.crypto_eth_tx_info(TX_ETH)
        self.assertTrue(out["found"])
        self.assertEqual(out["from"], ADDR_ETH)
        self.assertEqual(out["block_number"], 19000000)

    def test_eth_tx_info_not_found(self):
        self.set_fetch(FakeWeb([]))
        out = cr.crypto_eth_tx_info(TX_ETH)
        self.assertFalse(out["found"])

    def test_eth_tx_info_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_eth_tx_info("0x1234")

    def test_eth_address_tx_list(self):
        page = {"items": [self._eth_tx()], "next_page_params": None}
        self.set_fetch(FakeWeb([(f"https://eth.blockscout.com/api/v2/addresses/{ADDR_ETH}/transactions", page)]))
        out = cr.crypto_eth_address_tx_list(ADDR_ETH)
        self.assertEqual(out["tx_count"], 1)
        self.assertEqual(out["transactions"][0]["hash"], TX_ETH)

    def test_eth_address_tx_list_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_eth_address_tx_list("0xzz")

    def test_eth_token_list(self):
        payload = [{"token": {"address": "0x" + "11" * 20, "symbol": "TKN", "name": "Token",
                              "decimals": "18", "type": "ERC-20"}, "value": "5000000000000000000"}]
        self.set_fetch(FakeWeb([(f"https://eth.blockscout.com/api/v2/addresses/{ADDR_ETH}/token-balances", payload)]))
        out = cr.crypto_eth_address_token_list(ADDR_ETH)
        self.assertEqual(out["token_count"], 1)
        self.assertEqual(out["tokens"][0]["symbol"], "TKN")

    def test_eth_nft_list(self):
        payload = {"items": [{"id": "42", "token": {"address": "0x" + "22" * 20,
                               "name": "Colecao", "symbol": "NFT", "type": "ERC-721"}, "metadata": {}}]}
        self.set_fetch(FakeWeb([(f"https://eth.blockscout.com/api/v2/addresses/{ADDR_ETH}/nft-tokens", payload)]))
        out = cr.crypto_eth_address_nft_list(ADDR_ETH)
        self.assertEqual(out["nft_count"], 1)
        self.assertEqual(out["nfts"][0]["token_id"], "42")

    def test_eth_contract_verify_status(self):
        payload = {"is_verified": True, "name": "MeuContrato", "compiler_version": "v0.8.20",
                   "language": "solidity", "source_code": "pragma solidity;"}
        self.set_fetch(FakeWeb([(f"https://eth.blockscout.com/api/v2/smart-contracts/{ADDR_ETH}", payload)]))
        out = cr.crypto_eth_contract_verify_status(ADDR_ETH)
        self.assertTrue(out["verified"])
        self.assertEqual(out["name"], "MeuContrato")

    def test_eth_contract_verify_status_unverified(self):
        self.set_fetch(FakeWeb([]))
        out = cr.crypto_eth_contract_verify_status(ADDR_ETH)
        self.assertFalse(out["verified"])

    def test_eth_contract_source_extract(self):
        payload = {"name": "MeuContrato", "source_code": "pragma solidity;",
                   "abi": "[]", "compiler_version": "v0.8.20",
                   "optimization_enabled": True, "optimization_runs": 200, "language": "solidity"}
        self.set_fetch(FakeWeb([(f"https://eth.blockscout.com/api/v2/smart-contracts/{ADDR_ETH}", payload)]))
        out = cr.crypto_eth_contract_source_extract(ADDR_ETH)
        self.assertTrue(out["found"])
        self.assertEqual(out["source_code"], "pragma solidity;")
        self.assertEqual(out["abi"], [])
        self.assertTrue(out["optimization_enabled"])

    def test_eth_gas_profile(self):
        self.set_fetch(FakeWeb([(f"https://eth.blockscout.com/api/v2/transactions/{TX_ETH}", self._eth_tx())]))
        out = cr.crypto_eth_gas_profile_tx(TX_ETH)
        self.assertEqual(out["gas_used"], 21000)
        self.assertEqual(out["gas_price_gwei"], 20.0)
        self.assertEqual(out["gas_used_pct"], 100.0)

    def test_eth_internal_tx_list(self):
        payload = {"items": [{"from": {"hash": ADDR_ETH}, "to": {"hash": "0x" + "33" * 20},
                              "value": "100", "block_number": 19000000,
                              "timestamp": "2024-01-01T00:00:00Z", "type": "call",
                              "transaction_hash": TX_ETH, "success": True}]}
        self.set_fetch(FakeWeb([(f"https://eth.blockscout.com/api/v2/addresses/{ADDR_ETH}/internal-transactions", payload)]))
        out = cr.crypto_eth_internal_tx_list(ADDR_ETH)
        self.assertEqual(out["internal_tx_count"], 1)
        self.assertEqual(out["internal_transactions"][0]["type"], "call")

    def test_eth_first_tx(self):
        page1 = {"items": [self._eth_tx()],
                 "next_page_params": {"block_number": 18000000, "index": 0, "items_count": 25}}
        older = dict(self._eth_tx())
        older["hash"] = "0x" + "cd" * 32
        older["block_number"] = 17000000
        page2 = {"items": [older], "next_page_params": None}
        self.set_fetch(FakeWeb([
            (f"https://eth.blockscout.com/api/v2/addresses/{ADDR_ETH}/transactions?page_size=25&block_number=18000000", page2),
            (f"https://eth.blockscout.com/api/v2/addresses/{ADDR_ETH}/transactions", page1),
        ]))
        out = cr.crypto_eth_address_first_tx(ADDR_ETH)
        self.assertTrue(out["found"])
        self.assertEqual(out["hash"], "0x" + "cd" * 32)
        self.assertEqual(out["block_number"], 17000000)


# ---------------------------------------------------------------------------
# Solana, Tron, BNB, Polygon, Litecoin, Dogecoin, XRPL, Cardano
# ---------------------------------------------------------------------------

class OtherChainsTest(CryptoTest):
    def test_solana_valid(self):
        self.assertTrue(cr.crypto_solana_address_valid(ADDR_SOL)["valid"])
        self.assertFalse(cr.crypto_solana_address_valid("curto")["valid"])
        self.assertFalse(cr.crypto_solana_address_valid("0OIl")["valid"])

    def test_solana_info(self):
        def fake(url, options):
            body = options.get("body") or b""
            if b"getBalance" in body:
                return result(url, rpc_result({"value": 1500000000}))
            if b"getSignaturesForAddress" in body:
                return result(url, rpc_result([{"signature": "s" * 88, "slot": 123, "blockTime": 1700000000, "err": None}]))
            return result(url, {}, status=404)
        self.set_fetch(FakeWeb([("https://api.mainnet-beta.solana.com", fake)]))
        out = cr.crypto_solana_address_info(ADDR_SOL)
        self.assertEqual(out["balance_sol"], 1.5)
        self.assertEqual(out["signature_count"], 1)

    def test_solana_info_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_solana_address_info("invalido")

    def test_solana_tx_info(self):
        sig = cr._base58_encode(bytes(range(64)))
        def fake(url, options):
            return result(url, rpc_result({"slot": 123, "blockTime": 1700000000,
                                           "meta": {"fee": 5000, "err": None}}))
        self.set_fetch(FakeWeb([("https://api.mainnet-beta.solana.com", fake)]))
        out = cr.crypto_solana_tx_info(sig)
        self.assertTrue(out["found"])
        self.assertEqual(out["fee_lamports"], 5000)
        self.assertTrue(out["success"])

    def test_solana_tx_info_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_solana_tx_info("assinatura-curta")

    def test_tron_valid(self):
        addr = cr._base58check_encode(b"\x41" + bytes(range(20)))
        self.assertTrue(cr.crypto_tron_address_valid(addr)["valid"])
        self.assertFalse(cr.crypto_tron_address_valid(ADDR_BTC)["valid"])
        self.assertFalse(cr.crypto_tron_address_valid("T" + "x" * 33)["valid"])

    def test_tron_info(self):
        addr = cr._base58check_encode(b"\x41" + bytes(range(20)))
        routes = [
            (f"https://api.trongrid.io/v1/accounts/{addr}/transactions",
             {"data": [{"txID": "t" * 64, "blockNumber": 5000, "block_timestamp": 1700000000}]}),
            (f"https://api.trongrid.io/v1/accounts/{addr}",
             {"data": [{"balance": 2000000, "create_time": 1600000000000}]}),
        ]
        self.set_fetch(FakeWeb(routes))
        out = cr.crypto_tron_address_info(addr)
        self.assertEqual(out["balance_trx"], 2.0)
        self.assertEqual(out["tx_count"], 1)

    def test_tron_info_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_tron_address_info("T-invalido")

    def test_bnb_info(self):
        routes = [
            ("https://api.bscscan.com/api?module=account&action=txlist",
             {"status": "1", "result": [{"hash": TX_ETH, "from": ADDR_ETH, "to": ADDR_ETH,
                                         "value": "100", "blockNumber": "30000000",
                                         "timeStamp": "1700000000", "isError": "0"}]}),
            ("https://api.bscscan.com/api?module=account&action=balance",
             {"status": "1", "result": "2500000000000000000"}),
        ]
        self.set_fetch(FakeWeb(routes))
        out = cr.crypto_bnb_address_info(ADDR_ETH)
        self.assertEqual(out["balance"], 2.5)
        self.assertEqual(out["tx_count"], 1)
        self.assertEqual(out["coin"], "bnb")

    def test_polygon_info(self):
        routes = [
            ("https://api.polygonscan.com/api?module=account&action=txlist",
             {"status": "1", "result": []}),
            ("https://api.polygonscan.com/api?module=account&action=balance",
             {"status": "1", "result": "1000000000000000000"}),
        ]
        self.set_fetch(FakeWeb(routes))
        out = cr.crypto_polygon_address_info(ADDR_ETH)
        self.assertEqual(out["balance"], 1.0)
        self.assertEqual(out["coin"], "polygon")

    def test_litecoin_info(self):
        addr = cr._base58check_encode(b"\x30" + bytes(range(20)))
        payload = {"data": {addr: {"address": {"balance": 123456, "received": 200000,
                                                "spent": 76544, "transaction_count": 3,
                                                "unconfirmed_transaction_count": 0},
                                     "transactions": ["h" * 64]}}}
        self.set_fetch(FakeWeb([(f"https://api.blockchair.com/litecoin/dashboards/address/{addr}", payload)]))
        out = cr.crypto_litecoin_address_info(addr)
        self.assertEqual(out["balance"], 123456)
        self.assertEqual(out["transaction_count"], 3)

    def test_litecoin_info_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_litecoin_address_info(ADDR_BTC)

    def test_dogecoin_info(self):
        addr = cr._base58check_encode(b"\x1e" + bytes(range(20)))
        payload = {"data": {addr: {"address": {"balance": 999, "received": 999,
                                                "spent": 0, "transaction_count": 1,
                                                "unconfirmed_transaction_count": 0},
                                     "transactions": []}}}
        self.set_fetch(FakeWeb([(f"https://api.blockchair.com/dogecoin/dashboards/address/{addr}", payload)]))
        out = cr.crypto_dogecoin_address_info(addr)
        self.assertEqual(out["balance"], 999)
        self.assertEqual(out["coin"], "dogecoin")

    def test_ripple_valid(self):
        self.assertTrue(cr.crypto_ripple_address_valid(ADDR_XRP)["valid"])
        self.assertFalse(cr.crypto_ripple_address_valid(ADDR_BTC)["valid"])
        self.assertFalse(cr.crypto_ripple_address_valid("r" + "0" * 30)["valid"])

    def test_ripple_info(self):
        def fake(url, options):
            body = options.get("body") or b""
            if b"account_info" in body:
                return result(url, rpc_result({"account_data": {"Balance": "2000000", "Flags": 0}}))
            if b"account_tx" in body:
                return result(url, rpc_result({"transactions": [
                    {"tx_json": {"hash": "h" * 64, "Account": ADDR_XRP,
                                 "Destination": ADDR_XRP, "Amount": "100",
                                 "TransactionType": "Payment", "date": 0},
                     "ledger_index": 80000000}]}))
            return result(url, {}, status=404)
        self.set_fetch(FakeWeb([("https://xrplcluster.com/", fake)]))
        out = cr.crypto_ripple_address_info(ADDR_XRP)
        self.assertEqual(out["balance_xrp"], 2.0)
        self.assertEqual(out["tx_count"], 1)
        self.assertEqual(out["transactions"][0]["date"], "2000-01-01T00:00:00Z")

    def test_ripple_info_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_ripple_address_info("r-invalido")

    def test_cardano_valid(self):
        payload = bytes([0]) + bytes(range(28))
        data = cr._bech32_convertbits(list(payload), 8, 5, pad=True) or []
        polymod = cr._bech32_polymod(cr._bech32_hrp_expand("addr") + data + [0] * 6) ^ 1
        checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
        addr = "addr1" + "".join(cr._BECH32_ALPHABET[v] for v in data + checksum)
        self.assertTrue(cr.crypto_cardano_address_valid(addr)["valid"])
        self.assertEqual(cr.crypto_cardano_address_valid(addr)["network"], "mainnet")
        self.assertFalse(cr.crypto_cardano_address_valid(ADDR_BTC)["valid"])

    def test_cardano_info(self):
        payload = bytes([0]) + bytes(range(28))
        data = cr._bech32_convertbits(list(payload), 8, 5, pad=True) or []
        polymod = cr._bech32_polymod(cr._bech32_hrp_expand("addr") + data + [0] * 6) ^ 1
        checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
        addr = "addr1" + "".join(cr._BECH32_ALPHABET[v] for v in data + checksum)
        routes = [
            (f"https://api.koios.rest/api/v1/address_txs?_address={addr}",
             [{"tx_hash": "h" * 64}]),
            (f"https://api.koios.rest/api/v1/address_info?_address={addr}",
             [{"balance": "3000000", "tx_count": 2}]),
        ]
        self.set_fetch(FakeWeb(routes))
        out = cr.crypto_cardano_address_info(addr)
        self.assertEqual(out["balance_ada"], 3.0)
        self.assertEqual(out["tx_count"], 2)
        self.assertEqual(out["transactions"], ["h" * 64])


# ---------------------------------------------------------------------------
# Validação offline e análise local
# ---------------------------------------------------------------------------

class OfflineTest(unittest.TestCase):
    def test_xmr_classify(self):
        payload = b"\x12" + bytes(64)
        addr = cr._xmr_base58_encode(payload + keccak_256(payload)[:4])
        out = cr.crypto_xmr_address_format_classify(addr)
        self.assertTrue(out["valid"])
        self.assertEqual(out["format"], "standard")
        self.assertFalse(out["has_payment_id"])

    def test_xmr_classify_integrated(self):
        payload = b"\x13" + bytes(72)
        addr = cr._xmr_base58_encode(payload + keccak_256(payload)[:4])
        out = cr.crypto_xmr_address_format_classify(addr)
        self.assertTrue(out["valid"])
        self.assertEqual(out["format"], "integrated")
        self.assertTrue(out["has_payment_id"])

    def test_xmr_classify_invalid(self):
        self.assertFalse(cr.crypto_xmr_address_format_classify("curto")["valid"])
        self.assertFalse(cr.crypto_xmr_address_format_classify("4" * 95)["valid"])

    def test_zcash_valid(self):
        taddr = cr._base58check_encode(b"\x1c\xb8" + bytes(range(20)))
        self.assertEqual(cr.crypto_zcash_address_valid(taddr)["format"], "transparent-p2pkh")
        self.assertFalse(cr.crypto_zcash_address_valid(ADDR_BTC)["valid"])
        self.assertFalse(cr.crypto_zcash_address_valid("zs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")["valid"])

    def test_bch_valid(self):
        self.assertEqual(cr.crypto_bitcoin_cash_address_valid(ADDR_BTC)["format"], "legacy-p2pkh")
        cash = cr._cashaddr_encode("bitcoincash", 0, bytes(range(20)))
        out = cr.crypto_bitcoin_cash_address_valid(cash)
        self.assertTrue(out["valid"])
        self.assertEqual(out["format"], "cashaddr-p2pkh")
        self.assertFalse(cr.crypto_bitcoin_cash_address_valid("invalido")["valid"])

    def test_reuse_detect(self):
        sources = [
            {"source": "site-a", "content": f"doação para {ADDR_BTC} e {ADDR_BTC}"},
            {"source": "site-b", "addresses": [ADDR_BTC2]},
            "nada aqui",
        ]
        out = cr.crypto_address_reuse_detect(ADDR_BTC, sources)
        self.assertTrue(out["found"])
        self.assertEqual(out["total_matches"], 2)
        self.assertEqual(out["sources"][0]["source"], "site-a")

    def test_reuse_detect_not_found(self):
        out = cr.crypto_address_reuse_detect(ADDR_BTC, ["sem endereco"])
        self.assertFalse(out["found"])

    def test_reuse_detect_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_address_reuse_detect(ADDR_BTC, "nao-lista")

    def test_mention_search_urls(self):
        out = cr.crypto_address_mention_search_urls(ADDR_BTC)
        self.assertIn(ADDR_BTC, out["mempool_space"])
        self.assertIn("google.com", out["google"])
        with self.assertRaises(ValidationError):
            cr.crypto_address_mention_search_urls("")

    def test_ransomware_match(self):
        local = [{"address": ADDR_BTC, "family": "LockBit", "source": "lista-operador"}]
        out = cr.crypto_ransomware_address_match_local(ADDR_BTC, local)
        self.assertTrue(out["matched"])
        self.assertEqual(out["family"], "LockBit")
        self.assertFalse(cr.crypto_ransomware_address_match_local(ADDR_BTC2, local)["matched"])

    def test_ransomware_match_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_ransomware_address_match_local(ADDR_BTC, "nao-lista")

    def test_sanctioned_match(self):
        local = [{"address": ADDR_ETH, "program": "OFAC SDN", "source": "lista-operador"}]
        out = cr.crypto_sanctioned_address_match_local(ADDR_ETH.lower(), local)
        self.assertTrue(out["matched"])
        self.assertEqual(out["program"], "OFAC SDN")
        self.assertFalse(cr.crypto_sanctioned_address_match_local(ADDR_BTC, local)["matched"])

    def test_exchange_deposit_pattern(self):
        txs = []
        for i in range(6):
            txs.append({
                "txid": f"{i:064x}",
                "vin": [{"address": f"remetente{i}", "value_sats": 10000}],
                "vout": [{"address": ADDR_BTC, "value_sats": 10000}],
            })
        txs.append({
            "txid": "f" * 64,
            "vin": [{"address": ADDR_BTC, "value_sats": 60000}],
            "vout": [{"address": ADDR_BTC2, "value_sats": 59000}],
        })
        out = cr.crypto_exchange_deposit_pattern(ADDR_BTC, transactions=txs)
        self.assertEqual(out["pattern"], "depositos_fragmentados_com_consolidacao")
        self.assertEqual(out["distinct_senders"], 6)

    def test_exchange_deposit_pattern_no_data(self):
        out = cr.crypto_exchange_deposit_pattern(ADDR_ETH)
        self.assertEqual(out["pattern"], "sem_dados")

    def test_known_service_label(self):
        out = cr.crypto_known_service_label_match(ADDR_BTC)
        self.assertTrue(out["matched"])
        self.assertIn("génesis", out["label"])
        # Rótulos do operador somam-se à tabela embutida (o génesis continua).
        out2 = cr.crypto_known_service_label_match(ADDR_BTC2, {"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2": "Exemplo"})
        self.assertTrue(out2["matched"])
        self.assertEqual(out2["label"], "Exemplo")
        self.assertFalse(cr.crypto_known_service_label_match(ADDR_BTC2)["matched"])

    def test_vanity_detect(self):
        out = cr.crypto_vanity_address_pattern_detect("1Love" + "x" * 28)
        self.assertTrue(out["vanity"])
        self.assertEqual(out["matches"][0]["word"], "love")
        out2 = cr.crypto_vanity_address_pattern_detect(ADDR_BTC)
        self.assertFalse(out2["matches"])

    def test_multisig_detect(self):
        p2sh = cr._base58check_encode(b"\x05" + bytes(range(20)))
        out = cr.crypto_multisig_address_detect(p2sh)
        self.assertTrue(out["is_multisig_candidate"])
        self.assertEqual(out["format"], "p2sh")
        out2 = cr.crypto_multisig_address_detect(ADDR_BTC)
        self.assertFalse(out2["is_multisig_candidate"])
        out3 = cr.crypto_multisig_address_detect(ADDR_ETH)
        self.assertFalse(out3["is_multisig_candidate"])

    def test_bech32_decode_fields(self):
        out = cr.crypto_bech32_decode_fields("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
        self.assertEqual(out["hrp"], "bc")
        self.assertEqual(out["witness_version"], 0)
        self.assertEqual(out["program_length"], 20)
        with self.assertRaises(ValidationError):
            cr.crypto_bech32_decode_fields("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5md0")

    def test_base58check_decode_fields(self):
        out = cr.crypto_base58check_decode_fields(ADDR_BTC)
        self.assertEqual(out["version"], 0)
        self.assertEqual(out["payload_length"], 20)
        self.assertTrue(out["checksum_valid"])
        with self.assertRaises(ValidationError):
            cr.crypto_base58check_decode_fields("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")

    def test_tx_graph_cluster_label(self):
        txs = [
            {"txid": "a" * 64,
             "vin": [{"address": "alice1", "value_sats": 100}, {"address": "alice2", "value_sats": 100}],
             "vout": [{"address": "bob", "value_sats": 150}]},
            {"txid": "b" * 64,
             "vin": [{"address": "carol", "value_sats": 50}],
             "vout": [{"address": "dave", "value_sats": 40}]},
        ]
        out = cr.crypto_tx_graph_cluster_label(txs, {"alice1": "Alice", "alice2": "Alice"})
        self.assertEqual(out["cluster_count"], 4)
        cluster = next(c for c in out["clusters"] if "alice1" in c["addresses"])
        self.assertEqual(cluster["label"], "Alice")
        self.assertEqual(cluster["size"], 2)

    def test_tx_graph_cluster_label_invalid(self):
        with self.assertRaises(ValidationError):
            cr.crypto_tx_graph_cluster_label("nao-lista")


class PriceTest(CryptoTest):
    def test_price_history(self):
        payload = {"market_data": {"current_price": {"usd": 50000.0},
                                    "market_cap": {"usd": 1000000000000}}}
        self.set_fetch(FakeWeb([("https://api.coingecko.com/api/v3/coins/bitcoin/history?date=01-01-2024", payload)]))
        out = cr.crypto_price_history_public("btc", "2024-01-01")
        self.assertEqual(out["price_usd"], 50000.0)
        self.assertEqual(out["coin_id"], "bitcoin")
        self.assertTrue(out["found"])

    def test_price_history_unknown_coin(self):
        with self.assertRaises(ValidationError):
            cr.crypto_price_history_public("moeda-inexistente", "2024-01-01")

    def test_price_history_bad_date(self):
        with self.assertRaises(ValidationError):
            cr.crypto_price_history_public("btc", "01/01/2024")

    def test_tx_value_usd_with_price(self):
        out = cr.crypto_tx_value_usd_estimate(0.5, "bitcoin", price_usd=60000)
        self.assertEqual(out["value_usd"], 30000.0)

    def test_tx_value_usd_with_date(self):
        payload = {"market_data": {"current_price": {"usd": 50000.0}, "market_cap": {"usd": 1}}}
        self.set_fetch(FakeWeb([("https://api.coingecko.com/api/v3/coins/bitcoin/history?date=01-01-2024", payload)]))
        out = cr.crypto_tx_value_usd_estimate(2, "btc", date="2024-01-01")
        self.assertEqual(out["value_usd"], 100000.0)

    def test_tx_value_usd_no_price_no_date(self):
        with self.assertRaises(ValidationError):
            cr.crypto_tx_value_usd_estimate(1, "btc")

    def test_tx_value_usd_negative(self):
        with self.assertRaises(ValidationError):
            cr.crypto_tx_value_usd_estimate(-1, "btc", price_usd=100)


if __name__ == "__main__":
    unittest.main()
