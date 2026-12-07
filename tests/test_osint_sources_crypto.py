"""Testes dos conectores OSINT de cripto e blockchain — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources_crypto.FETCH`` trocado por stub). Endereços
com checksum (TRON, SS58, TON amigável) são gerados no próprio teste a
partir de bytes fixos.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_crypto as crypto
from garbage_intel.modules.osint_sources_crypto import _crc16_ccitt
from garbage_intel.net import FetchResult

# --- Fixtures: endereços ----------------------------------------------------
ETH_CHECKSUMMED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"  # vetor EIP-55
ETH_LOWER = "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"
ETH_BAD_CHECKSUM = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAee"
BTC_P2PKH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"  # genesis (vetor público)
BTC_P2WPKH = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"  # vetor BIP-173
SOLANA_ADDRESS = "DYw8jCTfwHNRJhhmFcbXvVDTqWMEVFBX6ZKUmG5CNSKK"
TON_RAW = "0:0000000000000000000000000000000000000000000000000000000000000000"
TXID = "a" * 64
BLOCK_HASH = "b" * 64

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


def _make_tron_address() -> str:
    """Gera um endereço TRON válido (Base58Check, versão 0x41)."""
    payload = b"\x41" + bytes.fromhex("11" * 20)
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


def _make_ss58_address(prefix: int) -> str:
    """Gera um endereço SS58 válido (prefixo de 1 byte + chave de 32 bytes)."""
    payload = bytes([prefix]) + bytes.fromhex("22" * 32)
    checksum = hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]
    return _b58encode(payload + checksum)


def _make_ton_friendly() -> str:
    """Gera um endereço TON amigável válido (base64url, 48 chars, CRC-16).

    Formato de 36 bytes: flags (0x11) + workchain (0x00) + hash (32 bytes)
    + CRC-16 dos 34 primeiros bytes.
    """
    raw = b"\x11\x00" + bytes.fromhex("33" * 32)
    crc = _crc16_ccitt(raw)
    return base64.urlsafe_b64encode(raw + crc.to_bytes(2, "big")).decode("ascii")


TRON_ADDRESS = _make_tron_address()
SS58_POLKADOT = _make_ss58_address(0)
SS58_KUSAMA = _make_ss58_address(2)
SS58_GENERIC = _make_ss58_address(42)
TON_FRIENDLY = _make_ton_friendly()

ALL_KEYS = {
    "ETHERSCAN_API_KEY": "test-etherscan-key",
    "POLYGONSCAN_API_KEY": "test-polygonscan-key",
    "SOLSCAN_API_KEY": "test-solscan-key",
    "TRONSCAN_API_KEY": "test-tronscan-key",
    "OKLINK_API_KEY": "test-oklink-key",
    "HELIUS_API_KEY": "test-helius-key",
    "ALCHEMY_API_KEY": "test-alchemy-key",
    "ANKR_API_KEY": "test-ankr-key",
    "TATUM_API_KEY": "test-tatum-key",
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


class _CryptoTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = crypto.FETCH
        self.stub = _StubFetch(self.routes)
        crypto.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        crypto.FETCH = self._orig_fetch


# --- Validadores ------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_evm_vetor_eip55(self):
        check = crypto._evm_validate(ETH_CHECKSUMMED)
        self.assertEqual(check, {"valid": True, "checksummed": True, "warning": None})

    def test_evm_minusculo_valido(self):
        self.assertTrue(crypto._evm_validate(ETH_LOWER)["valid"])

    def test_evm_checksum_errado_aceito_com_aviso(self):
        check = crypto._evm_validate(ETH_BAD_CHECKSUM)
        self.assertTrue(check["valid"])
        self.assertFalse(check["checksummed"])
        self.assertIsNotNone(check["warning"])

    def test_evm_formato_invalido(self):
        self.assertFalse(crypto._evm_validate("0x1234")["valid"])
        self.assertFalse(crypto._evm_validate("de0b295669a9fd93d5f28d9ec85e40f4cb697bae")["valid"])

    def test_btc_p2pkh_e_bech32(self):
        self.assertEqual(crypto._btc_validate(BTC_P2PKH)["format"], "p2pkh")
        self.assertEqual(crypto._btc_validate(BTC_P2WPKH)["format"], "p2wpkh")

    def test_btc_checksum_invalido(self):
        self.assertFalse(crypto._btc_validate("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")["valid"])
        self.assertFalse(crypto._btc_validate("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr")["valid"])

    def test_tron_gerado_valido(self):
        check = crypto._tron_validate(TRON_ADDRESS)
        self.assertTrue(check["valid"])
        self.assertTrue(TRON_ADDRESS.startswith("T"))

    def test_tron_tamper_invalido(self):
        tampered = TRON_ADDRESS[:-1] + ("1" if TRON_ADDRESS[-1] != "1" else "2")
        self.assertFalse(crypto._tron_validate(tampered)["valid"])
        self.assertFalse(crypto._tron_validate(ETH_CHECKSUMMED)["valid"])

    def test_solana_valido_e_invalido(self):
        self.assertTrue(crypto._solana_validate(SOLANA_ADDRESS)["valid"])
        self.assertFalse(crypto._solana_validate("curto")["valid"])
        self.assertFalse(crypto._solana_validate("0" * 44)["valid"])

    def test_ton_cru_e_amigavel(self):
        self.assertEqual(crypto._ton_validate(TON_RAW)["format"], "raw")
        check = crypto._ton_validate(TON_FRIENDLY)
        self.assertTrue(check["valid"])
        self.assertEqual(check["format"], "friendly")

    def test_ton_crc_invalido_aceito_com_aviso(self):
        bad = TON_FRIENDLY[:-1] + ("A" if TON_FRIENDLY[-1] != "A" else "B")
        check = crypto._ton_validate(bad)
        self.assertTrue(check["valid"])
        self.assertIsNotNone(check["warning"])

    def test_ss58_gerados_validos(self):
        self.assertEqual(crypto._substrate_validate(SS58_POLKADOT)["format"], "ss58-polkadot")
        self.assertEqual(crypto._substrate_validate(SS58_KUSAMA)["format"], "ss58-kusama")
        self.assertEqual(crypto._substrate_validate(SS58_GENERIC)["format"], "ss58-generic")

    def test_ss58_tamper_invalido(self):
        tampered = SS58_POLKADOT[:-1] + ("1" if SS58_POLKADOT[-1] != "1" else "2")
        self.assertFalse(crypto._substrate_validate(tampered)["valid"])

    def test_bsv_legado(self):
        self.assertTrue(crypto._bsv_validate(BTC_P2PKH)["valid"])
        self.assertFalse(crypto._bsv_validate(BTC_P2WPKH)["valid"])


# --- Etherscan V2 -----------------------------------------------------------

def _etherscan_dispatch(url: str):
    if "action=balance" in url:
        return 200, {"status": "1", "message": "OK", "result": "1234567890000000000"}, {}
    if "action=txlist" in url:
        return 200, {"status": "1", "message": "OK", "result": [
            {"hash": "0x" + "c" * 64, "from": ETH_LOWER, "to": ETH_CHECKSUMMED,
             "value": "1000000000000000000", "blockNumber": "19000000",
             "timeStamp": "1700000000", "isError": "0", "gasUsed": "21000"},
        ]}, {}
    if "action=tokentx" in url:
        return 200, {"status": "1", "message": "OK", "result": [
            {"hash": "0x" + "d" * 64, "from": ETH_LOWER, "to": ETH_CHECKSUMMED,
             "tokenName": "Test Token", "tokenSymbol": "TST", "tokenDecimal": "18",
             "value": "5000000000000000000", "contractAddress": ETH_CHECKSUMMED,
             "blockNumber": "19000001", "timeStamp": "1700000001"},
        ]}, {}
    if "action=getsourcecode" in url:
        return 200, {"status": "1", "message": "OK", "result": [
            {"SourceCode": "pragma solidity ^0.8.0;", "ContractName": "Test",
             "CompilerVersion": "v0.8.20+commit.a1b79de6",
             "OptimizationUsed": "1", "ABI": "[{\"type\":\"function\"}]"},
        ]}, {}
    return 200, {"status": "0", "message": "NOTOK", "result": "Error!"}, {}


class TestEtherscan(_CryptoTestCase):
    routes = {"https://api.etherscan.io/v2/api": _etherscan_dispatch}

    def test_balance_sucesso(self):
        result = crypto.etherscan_balance(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "etherscan")
        self.assertEqual(result["balance_wei"], 1234567890000000000)
        self.assertAlmostEqual(result["balance_eth"], 1.23456789)
        self.assertIn("rate_limit", result)
        # host permitido vai no allowed_hosts
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.etherscan.io", kwargs["allowed_hosts"])

    def test_transactions_sucesso(self):
        result = crypto.etherscan_transactions(ETH_CHECKSUMMED, limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["transactions"]), 1)
        self.assertEqual(result["transactions"][0]["value_eth"], 1.0)
        self.assertEqual(result["transactions"][0]["block_number"], 19000000)

    def test_token_transfers_sucesso(self):
        result = crypto.etherscan_token_transfers(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transfers"][0]["token_symbol"], "TST")

    def test_contract_source_sucesso(self):
        result = crypto.etherscan_contract_source(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertTrue(result["is_contract"])
        self.assertEqual(result["contract_name"], "Test")

    def test_balance_outra_rede(self):
        result = crypto.etherscan_balance(ETH_CHECKSUMMED, chain="polygon")
        self.assertTrue(result["ok"])
        self.assertIn("chainid=137", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"ETHERSCAN_API_KEY": ""}):
            result = crypto.etherscan_balance(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])
        self.assertIn("ETHERSCAN_API_KEY", result["error"])

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.etherscan_balance("nao-e-endereco")

    def test_rede_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.etherscan_balance(ETH_CHECKSUMMED, chain="rede-inexistente")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.etherscan_transactions(ETH_CHECKSUMMED, limit=0)


class TestEtherscanRateLimit(_CryptoTestCase):
    routes = {"https://api.etherscan.io/v2/api": (
        429, {"status": "0", "message": "NOTOK", "result": "Max rate limit reached"},
        {"retry-after": "5", "x-ratelimit-remaining": "0"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = crypto.etherscan_balance(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "5")
        self.assertEqual(result["status"], 429)


class TestEtherscanHttpError(_CryptoTestCase):
    routes = {"https://api.etherscan.io/v2/api": (500, {"error": "boom"}, {})}

    def test_500_nao_levanta(self):
        result = crypto.etherscan_balance(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


class TestEtherscanInvalidJson(_CryptoTestCase):
    routes = {"https://api.etherscan.io/v2/api": (200, b"isto nao e json", {})}

    def test_json_invalido_nao_levanta(self):
        result = crypto.etherscan_balance(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- Polygonscan ------------------------------------------------------------

class TestPolygonscan(_CryptoTestCase):
    routes = {"https://api.polygonscan.com/api": (
        200, {"status": "1", "message": "OK", "result": "2000000000000000000"}, {},
    )}

    def test_balance_sucesso(self):
        result = crypto.polygonscan_balance(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_matic"], 2.0)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.polygonscan.com", kwargs["allowed_hosts"])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"POLYGONSCAN_API_KEY": ""}):
            result = crypto.polygonscan_balance(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.polygonscan_transactions("xyz")


# --- Solscan ----------------------------------------------------------------

class TestSolscan(_CryptoTestCase):
    routes = {
        "https://public-api.solscan.io/account/transactions/": (
            200, [{"txHash": "sig1", "status": "Success", "blockTime": 1700000000,
                   "slot": 250000000, "fee": 5000, "signer": [SOLANA_ADDRESS]}], {},
        ),
        "https://public-api.solscan.io/account/tokens/": (
            200, [{"tokenAddress": SOLANA_ADDRESS, "tokenAccount": SOLANA_ADDRESS,
                   "tokenAmount": {"amount": "1000", "decimals": 6, "uiAmount": 0.001}}], {},
        ),
        "https://public-api.solscan.io/account/": (
            200, {"lamports": 1500000000, "ownerProgram": "11111111111111111111111111111111",
                  "type": "account", "executable": False, "rentEpoch": 361}, {},
        ),
    }

    def test_account_sucesso(self):
        result = crypto.solscan_account(SOLANA_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_sol"], 1.5)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("public-api.solscan.io", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["token"], "test-solscan-key")

    def test_transactions_sucesso(self):
        result = crypto.solscan_transactions(SOLANA_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transactions"][0]["signature"], "sig1")

    def test_token_accounts_sucesso(self):
        result = crypto.solscan_token_accounts(SOLANA_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["tokens"][0]["ui_amount"], 0.001)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"SOLSCAN_API_KEY": ""}):
            result = crypto.solscan_account(SOLANA_ADDRESS)
        self.assertFalse(result["ok"])

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.solscan_account("curto")


class TestSolscanNotFound(_CryptoTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto.solscan_account(SOLANA_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Tronscan ---------------------------------------------------------------

class TestTronscan(_CryptoTestCase):
    routes = {
        "https://apilist.tronscanapi.com/api/account/tokens": (
            200, {"data": [{"tokenId": "1002000", "tokenName": "Test",
                            "tokenAbbr": "TST", "balance": "12345",
                            "tokenDecimal": 6, "tokenType": "trc20"}]}, {},
        ),
        "https://apilist.tronscanapi.com/api/transaction": (
            200, {"data": [{"hash": TXID, "ownerAddress": TRON_ADDRESS,
                            "toAddress": TRON_ADDRESS, "contractType": 1,
                            "contractData": {"amount": 1000000},
                            "timestamp": 1700000000000, "confirmed": True}]}, {},
        ),
        "https://apilist.tronscanapi.com/api/account": (
            200, {"balance": 2500000, "accountName": "Teste",
                  "energy": 100, "bandwidth": 200, "createTime": 1600000000000}, {},
        ),
    }

    def test_account_sucesso(self):
        result = crypto.tronscan_account(TRON_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_trx"], 2.5)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("apilist.tronscanapi.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["TRON-PRO-API-KEY"], "test-tronscan-key")

    def test_transactions_sucesso(self):
        result = crypto.tronscan_transactions(TRON_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transactions"][0]["txid"], TXID)

    def test_token_balances_sucesso(self):
        result = crypto.tronscan_token_balances(TRON_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["tokens"][0]["token_abbr"], "TST")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"TRONSCAN_API_KEY": ""}):
            result = crypto.tronscan_account(TRON_ADDRESS)
        self.assertFalse(result["ok"])

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.tronscan_account(ETH_CHECKSUMMED)

# --- Blockstream.info -------------------------------------------------------

class TestBlockstream(_CryptoTestCase):
    routes = {
        # /block-height/{altura} devolve o hash como texto puro, não JSON.
        "https://blockstream.info/api/block-height/": (200, BLOCK_HASH.encode(), {}),
        "https://blockstream.info/api/block/": (
            200, {"id": BLOCK_HASH, "height": 800000, "timestamp": 1700000000,
                  "tx_count": 3000, "size": 1500000, "weight": 4000000,
                  "merkle_root": "c" * 64, "previousblockhash": "d" * 64}, {},
        ),
        "https://blockstream.info/api/tx/": (
            200, {"txid": TXID, "fee": 1200, "size": 250, "weight": 1000,
                  "status": {"confirmed": True, "block_height": 800000,
                             "block_time": 1700000000},
                  "vin": [{"txid": "b" * 64, "prevout": {
                      "scriptpubkey_address": BTC_P2PKH, "value": 2000000}}],
                  "vout": [{"scriptpubkey_address": BTC_P2PKH, "value": 1500000}]}, {},
        ),
        "https://blockstream.info/api/address/": (
            200, {"address": BTC_P2PKH,
                  "chain_stats": {"funded_txo_count": 3, "funded_txo_sum": 5000000000,
                                  "spent_txo_count": 1, "spent_txo_sum": 1000000000,
                                  "tx_count": 3},
                  "mempool_stats": {"funded_txo_count": 0, "funded_txo_sum": 0,
                                    "spent_txo_count": 0, "spent_txo_sum": 0,
                                    "tx_count": 0}}, {},
        ),
    }

    def test_address_sucesso(self):
        result = crypto.blockstream_address(BTC_P2PKH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_sats"], 4000000000)
        self.assertEqual(result["balance_btc"], 40.0)
        self.assertEqual(result["tx_count"], 3)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("blockstream.info", kwargs["allowed_hosts"])

    def test_transaction_sucesso(self):
        result = crypto.blockstream_transaction(TXID)
        self.assertTrue(result["ok"])
        self.assertTrue(result["confirmed"])
        self.assertEqual(result["inputs"][0]["value_sats"], 2000000)

    def test_block_por_hash(self):
        result = crypto.blockstream_block(BLOCK_HASH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["height"], 800000)

    def test_block_por_altura(self):
        result = crypto.blockstream_block("800000")
        self.assertTrue(result["ok"])
        self.assertEqual(result["height"], 800000)

    def test_txid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.blockstream_transaction("xyz")

    def test_block_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.blockstream_block("nem-hash-nem-altura")

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.blockstream_address(ETH_CHECKSUMMED)


class TestBlockstreamNotFound(_CryptoTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = crypto.blockstream_address(BTC_P2PKH)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Blockchain.com ---------------------------------------------------------

class TestBlockchainCom(_CryptoTestCase):
    routes = {
        "https://blockchain.info/rawaddr/": (
            200, {"address": BTC_P2PKH, "final_balance": 4000000000,
                  "total_received": 5000000000, "total_sent": 1000000000,
                  "n_tx": 3, "txs": [
                      {"hash": TXID, "time": 1700000000, "block_height": 800000,
                       "fee": 1200, "result": 1500000,
                       "inputs": [{"prev_out": {"addr": BTC_P2PKH, "value": 2000000}}],
                       "out": [{"addr": BTC_P2PKH, "value": 1500000}]}]}, {},
        ),
        "https://blockchain.info/rawtx/": (
            200, {"hash": TXID, "time": 1700000000, "block_height": 800000,
                  "fee": 1200, "size": 250,
                  "inputs": [{"prev_out": {"addr": BTC_P2PKH, "value": 2000000}}],
                  "out": [{"addr": BTC_P2PKH, "value": 1500000}]}, {},
        ),
        "https://blockchain.info/rawblock/": (
            200, {"hash": BLOCK_HASH, "height": 800000, "time": 1700000000,
                  "n_tx": 3000, "fee": 500000, "size": 1500000,
                  "mrkl_root": "c" * 64, "prev_block": "d" * 64}, {},
        ),
    }

    def test_address_sucesso(self):
        result = crypto.blockchaincom_address(BTC_P2PKH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_btc"], 40.0)
        self.assertEqual(len(result["transactions"]), 1)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("blockchain.info", kwargs["allowed_hosts"])

    def test_transaction_sucesso(self):
        result = crypto.blockchaincom_transaction(TXID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["fee_sats"], 1200)

    def test_block_sucesso(self):
        result = crypto.blockchaincom_block(BLOCK_HASH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["height"], 800000)

    def test_block_hash_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.blockchaincom_block("800000")


class TestBlockchainComRateLimit(_CryptoTestCase):
    routes = {"https://blockchain.info/rawaddr/": (
        429, None, {"retry-after": "10"},
    )}

    def test_429_registra_retry_after(self):
        result = crypto.blockchaincom_address(BTC_P2PKH)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "10")


# --- Routescan --------------------------------------------------------------

class TestRoutescan(_CryptoTestCase):
    routes = {"https://api.routescan.io/v2/network/mainnet/evm/": (
        200, {"status": "1", "message": "OK", "result": [
            {"hash": "0x" + "e" * 64, "from": ETH_LOWER, "to": ETH_CHECKSUMMED,
             "value": "2000000000000000000", "blockNumber": "45000000",
             "timeStamp": "1700000000", "isError": "0"},
        ]}, {},
    )}

    def test_transactions_sucesso(self):
        result = crypto.routescan_transactions(ETH_CHECKSUMMED, chain="avalanche")
        self.assertTrue(result["ok"])
        self.assertEqual(result["transactions"][0]["value_native"], 2.0)
        self.assertIn("/43114/", self.stub.calls[-1][0])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.routescan.io", kwargs["allowed_hosts"])

    def test_balance_fantom(self):
        result = crypto.routescan_balance(ETH_CHECKSUMMED, chain="fantom")
        self.assertTrue(result["ok"])
        self.assertIn("/250/", self.stub.calls[-1][0])

    def test_rede_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.routescan_balance(ETH_CHECKSUMMED, chain="ethereum")

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.routescan_balance("xyz")


# --- TONAPI -----------------------------------------------------------------

class TestTonapi(_CryptoTestCase):
    routes = {
        "https://tonapi.io/v2/accounts/": (
            200, {"balance": 3000000000, "status": "active", "is_scam": False,
                  "interfaces": ["wallet_v4r2"]}, {},
        ),
    }

    def test_account_sucesso(self):
        result = crypto.tonapi_account(TON_FRIENDLY)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_ton"], 3.0)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("tonapi.io", kwargs["allowed_hosts"])

    def test_account_raw_sucesso(self):
        result = crypto.tonapi_account(TON_RAW)
        self.assertTrue(result["ok"])

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.tonapi_account("nao-e-ton")


class TestTonapiEvents(_CryptoTestCase):
    routes = {
        "https://tonapi.io/v2/accounts/": lambda url: (
            200,
            {"events": [{"event_id": "evt1", "timestamp": 1700000000,
                         "is_scam": False, "actions": []}]} if "/events" in url else
            {"nft_items": [{"address": TON_FRIENDLY, "index": 1,
                            "metadata": {"name": "NFT Teste", "description": "d",
                                         "image": "https://example.com/img.png"},
                            "collection": {"address": TON_FRIENDLY}}]},
            {},
        ),
    }

    def test_transactions_sucesso(self):
        result = crypto.tonapi_transactions(TON_FRIENDLY)
        self.assertTrue(result["ok"])
        self.assertEqual(result["events"][0]["event_id"], "evt1")

    def test_nfts_sucesso(self):
        result = crypto.tonapi_nfts(TON_FRIENDLY)
        self.assertTrue(result["ok"])
        self.assertEqual(result["nfts"][0]["name"], "NFT Teste")


# --- Chainalysis ------------------------------------------------------------

class TestChainalysis(_CryptoTestCase):
    routes = {"https://api.chainalysis.com/api/risk/v2/entities/": (
        200, {"address": ETH_CHECKSUMMED, "risk": "Severe",
              "riskReason": "Sanctions",
              "identifications": [{"category": "sanctions", "name": "OFAC SDN",
                                   "description": "Lista de sanções"}]}, {},
    )}

    def test_sancionado(self):
        result = crypto.chainalysis_sanctions_check(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertTrue(result["sanctioned"])
        self.assertEqual(result["risk"], "Severe")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.chainalysis.com", kwargs["allowed_hosts"])

    def test_entrada_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.chainalysis_sanctions_check("   ")


class TestChainalysisNotFound(_CryptoTestCase):
    routes = {}

    def test_404_nao_sancionado(self):
        result = crypto.chainalysis_sanctions_check(ETH_LOWER)
        self.assertTrue(result["ok"])
        self.assertFalse(result["sanctioned"])


# --- OKLink -----------------------------------------------------------------

class TestOklink(_CryptoTestCase):
    routes = {
        "https://www.oklink.com/api/v5/explorer/address/transaction-list": (
            200, {"code": "0", "data": [
                {"txId": TXID, "from": ETH_LOWER, "to": ETH_CHECKSUMMED,
                 "amount": "1.5", "transactionTime": "1700000000000",
                 "state": "success"}]}, {},
        ),
        "https://www.oklink.com/api/v5/explorer/address/address-summary": (
            200, {"code": "0", "data": [
                {"balance": "1.2345", "balanceSymbol": "ETH",
                 "transactionCount": "42", "isContract": False,
                 "firstTransactionTime": "1600000000000",
                 "lastTransactionTime": "1700000000000"}]}, {},
        ),
    }

    def test_address_sucesso(self):
        result = crypto.oklink_address(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transaction_count"], "42")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("www.oklink.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Ok-Access-Key"], "test-oklink-key")

    def test_transactions_sucesso(self):
        result = crypto.oklink_transactions(ETH_CHECKSUMMED, limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transactions"][0]["txid"], TXID)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"OKLINK_API_KEY": ""}):
            result = crypto.oklink_address(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])

    def test_rede_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.oklink_address(ETH_CHECKSUMMED, chain="rede-inexistente")


# --- WhatsOnChain -----------------------------------------------------------

class TestWhatsOnChain(_CryptoTestCase):
    routes = {
        "https://api.whatsonchain.com/v1/bsv/main/address/": (
            200, {"confirmed": 700000000, "unconfirmed": 100000}, {},
        ),
        "https://api.whatsonchain.com/v1/bsv/main/tx/hash/": (
            200, {"txid": TXID, "blockheight": 800000, "blockhash": BLOCK_HASH,
                  "time": 1700000000, "fee": 500,
                  "vin": [{"addr": BTC_P2PKH, "value": 2000000}],
                  "vout": [{"value": 1500000, "scriptPubKey": {
                      "addresses": [BTC_P2PKH]}}]}, {},
        ),
    }

    def test_address_sucesso(self):
        result = crypto.whatsonchain_address(BTC_P2PKH)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_confirmed_bsv"], 7.0)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.whatsonchain.com", kwargs["allowed_hosts"])

    def test_transaction_sucesso(self):
        result = crypto.whatsonchain_transaction(TXID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["fee_sats"], 500)
        self.assertEqual(result["outputs"][0]["address"], BTC_P2PKH)

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.whatsonchain_address(BTC_P2WPKH)


# --- Subscan ----------------------------------------------------------------

def _subscan_dispatch(url: str):
    # O stub não vê o corpo do POST; despacha pela URL.
    if url.endswith("/scan/transfers"):
        return 200, {"code": 0, "data": {"transfers": [
            {"hash": "0x" + "f" * 64, "from": SS58_POLKADOT, "to": SS58_KUSAMA,
             "amount": "10000000000", "block_num": 20000000,
             "block_timestamp": 1700000000, "success": True,
             "asset_symbol": "DOT"}]}}, {}
    return 200, {"code": 0, "data": {
        "balance": "50000000000", "balance_lock": "1000000000",
        "reserved": "0", "nonce": 12, "bonded": "20000000000",
        "account_index": "5", "account_display": {"display": "Teste"}}}, {}


class TestSubscan(_CryptoTestCase):
    routes = {"https://polkadot.api.subscan.io/api": _subscan_dispatch,
              "https://kusama.api.subscan.io/api": _subscan_dispatch}

    def test_account_sucesso(self):
        result = crypto.subscan_account(SS58_POLKADOT)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance"], "50000000000")
        self.assertEqual(result["display"], "Teste")
        url, kwargs = self.stub.calls[-1]
        self.assertIn("polkadot.api.subscan.io", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["method"], "POST")

    def test_account_kusama(self):
        result = crypto.subscan_account(SS58_KUSAMA, network="kusama")
        self.assertTrue(result["ok"])
        self.assertIn("kusama.api.subscan.io", self.stub.calls[-1][0])

    def test_transfers_sucesso(self):
        result = crypto.subscan_transfers(SS58_POLKADOT)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transfers"][0]["asset_symbol"], "DOT")

    def test_rede_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.subscan_account(SS58_POLKADOT, network="ethereum")

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.subscan_account(ETH_CHECKSUMMED)


# --- Helius -----------------------------------------------------------------

class TestHelius(_CryptoTestCase):
    routes = {
        "https://api.helius.xyz/v0/addresses/": (
            200, {"nativeBalance": 2500000000, "tokens": [
                {"mint": SOLANA_ADDRESS, "amount": 1000, "decimals": 6}]}, {},
        ),
    }

    def test_balances_sucesso(self):
        result = crypto.helius_balances(SOLANA_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["native_balance_sol"], 2.5)
        self.assertEqual(result["tokens"][0]["amount"], 1000)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.helius.xyz", kwargs["allowed_hosts"])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"HELIUS_API_KEY": ""}):
            result = crypto.helius_balances(SOLANA_ADDRESS)
        self.assertFalse(result["ok"])

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.helius_balances("curto")


class TestHeliusTransactions(_CryptoTestCase):
    routes = {"https://api.helius.xyz/v0/addresses/": (
        200, [{"signature": "sig1", "type": "TRANSFER", "description": "t",
               "timestamp": 1700000000, "fee": 5000, "slot": 250000000}], {},
    )}

    def test_transactions_sucesso(self):
        result = crypto.helius_transactions(SOLANA_ADDRESS)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transactions"][0]["type"], "TRANSFER")


# --- Alchemy ----------------------------------------------------------------

def _alchemy_dispatch(url: str):
    return 200, {"jsonrpc": "2.0", "id": 1, "result": "0xde0b6b3a7640000"}, {}


class TestAlchemy(_CryptoTestCase):
    routes = {"https://eth-mainnet.g.alchemy.com/v2/": _alchemy_dispatch}

    def test_balance_sucesso(self):
        result = crypto.alchemy_balance(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_wei"], 10**18)
        self.assertEqual(result["balance_native"], 1.0)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("eth-mainnet.g.alchemy.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["method"], "POST")
        body = json.loads(kwargs["body"])
        self.assertEqual(body["method"], "eth_getBalance")

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"ALCHEMY_API_KEY": ""}):
            result = crypto.alchemy_balance(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])

    def test_rede_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.alchemy_balance(ETH_CHECKSUMMED, network="solana-mainnet")


class TestAlchemyTokens(_CryptoTestCase):
    routes = {"https://eth-mainnet.g.alchemy.com/v2/": (
        200, {"jsonrpc": "2.0", "id": 1, "result": {"tokenBalances": [
            {"contractAddress": ETH_CHECKSUMMED,
             "tokenBalance": "0x0000000000000000000000000000000000000000000000000000000000000064",
             "error": None}]}}, {},
    )}

    def test_token_balances_sucesso(self):
        result = crypto.alchemy_token_balances(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["tokens"][0]["contract_address"], ETH_CHECKSUMMED)


class TestAlchemyRpcError(_CryptoTestCase):
    routes = {"https://eth-mainnet.g.alchemy.com/v2/": (
        200, {"jsonrpc": "2.0", "id": 1,
              "error": {"code": -32601, "message": "the method does not exist"}}, {},
    )}

    def test_erro_rpc_nao_levanta(self):
        result = crypto.alchemy_balance(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])
        self.assertIn("does not exist", result["error"])


# --- Ankr -------------------------------------------------------------------

class TestAnkr(_CryptoTestCase):
    routes = {"https://rpc.ankr.com/eth": (
        200, {"jsonrpc": "2.0", "id": 1, "result": "0x56bc75e2d63100000"}, {},
    )}

    def test_balance_sucesso_sem_chave(self):
        # Sem chave, o endpoint público é usado (sem segmento de chave na URL).
        with mock.patch.dict(os.environ, {"ANKR_API_KEY": ""}):
            result = crypto.ankr_balance(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_wei"], 100 * 10**18)
        self.assertEqual(self.stub.calls[-1][0], "https://rpc.ankr.com/eth")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("rpc.ankr.com", kwargs["allowed_hosts"])

    def test_balance_com_chave(self):
        result = crypto.ankr_balance(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(self.stub.calls[-1][0],
                         "https://rpc.ankr.com/eth/test-ankr-key")

    def test_block_number_sucesso(self):
        result = crypto.ankr_block_number("eth")
        self.assertTrue(result["ok"])
        self.assertEqual(result["block_number"], 100 * 10**18)

    def test_rede_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.ankr_balance(ETH_CHECKSUMMED, network="solana")


# --- Tatum ------------------------------------------------------------------

class TestTatum(_CryptoTestCase):
    routes = {
        "https://api.tatum.io/v3/ethereum/account/transaction/": (
            200, [{"hash": "0x" + "c" * 64, "from": ETH_LOWER,
                   "to": ETH_CHECKSUMMED, "value": "1000000000000000000",
                   "blockNumber": 19000000, "timestamp": 1700000000}], {},
        ),
        "https://api.tatum.io/v3/ethereum/account/balance/": (
            200, {"balance": "3000000000000000000"}, {},
        ),
        "https://api.tatum.io/v3/bitcoin/address/info/": (
            200, {"incoming": 5000000000, "outgoing": 1000000000, "txs": 3}, {},
        ),
        "https://api.tatum.io/v3/tron/account/": (
            200, {"balance": 2500000}, {},
        ),
    }

    def test_balance_ethereum_sucesso(self):
        result = crypto.tatum_balance(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_native"], 3.0)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.tatum.io", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["x-api-key"], "test-tatum-key")

    def test_balance_bitcoin_sucesso(self):
        result = crypto.tatum_balance(BTC_P2PKH, chain="bitcoin")
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_btc"], 40.0)

    def test_balance_tron_sucesso(self):
        result = crypto.tatum_balance(TRON_ADDRESS, chain="tron")
        self.assertTrue(result["ok"])
        self.assertEqual(result["balance_trx"], 2.5)

    def test_transactions_sucesso(self):
        result = crypto.tatum_transactions(ETH_CHECKSUMMED)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transactions"][0]["value_native"], 1.0)

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"TATUM_API_KEY": ""}):
            result = crypto.tatum_balance(ETH_CHECKSUMMED)
        self.assertFalse(result["ok"])

    def test_rede_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.tatum_balance(ETH_CHECKSUMMED, chain="solana")

    def test_txs_rede_sem_suporte_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.tatum_transactions(ETH_CHECKSUMMED, chain="bitcoin")


# --- Catálogo de fontes -----------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in crypto.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(crypto.__all__))
        self.assertEqual(len(crypto.SOURCES), 16)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in crypto.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(crypto, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        for key in ("blockstream", "blockchaincom", "routescan", "tonapi",
                    "chainalysis", "whatsonchain", "subscan", "ankr"):
            self.assertFalse(crypto.SOURCES[key]["needs_key"], key)
        for key in ("etherscan", "polygonscan", "solscan", "tronscan",
                    "oklink", "helius", "alchemy", "tatum"):
            self.assertTrue(crypto.SOURCES[key]["needs_key"], key)


if __name__ == "__main__":
    unittest.main()
