"""Testes do grupo G13 (cripto e blockchain) — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória: endereços fictícios gerados
com checksums válidos (Base58Check, Bech32, EIP-55 e Monero) e vetores
públicos conhecidos (genesis do Bitcoin, vetores do BIP-173 e do EIP-55).
As consultas HTTP usam um FETCH mockado.
"""

from __future__ import annotations

import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_crypto as crypto
from garbage_intel.net import FetchResult

# --- Fixtures: endereços fictícios com checksums válidos -------------------
# Gerados com os próprios codificadores do módulo a partir de hashes fixos
# (0x11... para Base58Check/Bech32, 0xaa/0xbb para Monero) e conferidos
# contra os vetores públicos abaixo.
BTC_P2PKH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"  # genesis (vetor público)
BTC_P2SH = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"  # vetor público
BTC_P2WPKH = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"  # vetor BIP-173
BTC_P2WPKH_UPPER = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"  # vetor BIP-173
BTC_P2TR = "bc1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3quazd9m"
BTC_TESTNET_P2PKH = "mh5CE8Nbj38iND267s4XnvhSmhDW7yWc6Q"  # testnet, checksum válido
ETH_CHECKSUMMED = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"  # vetor EIP-55
ETH_CHECKSUMMED_2 = "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"  # vetor EIP-55
ETH_LOWER = "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"
LTC_P2PKH = "LLnCCHbSzfwWquEdaS5TF2Yt7uz5Qb1SZ1"
LTC_P2SH = "M9TQAWC2R2sGUmWodGk6DH6TNvVxiqXnU6"
LTC_BECH32 = "ltc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3nmndwj"
DOGE_P2PKH = "D6hLULEGDRbk86j58t5iWmeinqM6acA16V"
DOGE_P2SH = "9szWbTqxXytjadcNwXRAdmURkoHYpkTR8m"
XMR_STANDARD = "486DvjcsgfKVYgU3S5r7KwVYgU3S5r7KwVYgU3S5r7KwVZKyi9sYgcSYQFQwsnw2AEYQFQwsnw2AEYQFQwsnw2AENBoSAaW"
XMR_INTEGRATED = "4HntwYSNHvqVYgU3S5r7KwVYgU3S5r7KwVYgU3S5r7KwVZKyi9sYgcSYQFQwsnw2AEYQFQwsnw2AEYQFQwsnw2AEYQtvcbadbSjQ7Eseb9"
XMR_SUBADDRESS = "88vNG7GiH5jVYgU3S5r7KwVYgU3S5r7KwVYgU3S5r7KwVZKyi9sYgcSYQFQwsnw2AEYQFQwsnw2AEYQFQwsnw2AENBv773C"
TXID = "a" * 64

MEMPOOL_ADDRESS = {
    "address": BTC_P2PKH,
    "chain_stats": {
        "funded_txo_count": 3,
        "funded_txo_sum": 5000000000,
        "spent_txo_count": 1,
        "spent_txo_sum": 1000000000,
        "tx_count": 3,
    },
    "mempool_stats": {
        "funded_txo_count": 0,
        "funded_txo_sum": 0,
        "spent_txo_count": 0,
        "spent_txo_sum": 0,
        "tx_count": 0,
    },
}

MEMPOOL_TX = {
    "txid": TXID,
    "fee": 1200,
    "size": 250,
    "weight": 1000,
    "status": {"confirmed": True, "block_height": 800000, "block_time": 1700000000},
    "vin": [
        {"txid": "b" * 64, "prevout": {"scriptpubkey_address": BTC_P2PKH, "value": 2000000}},
        {"txid": "c" * 64, "prevout": {"scriptpubkey_address": None, "value": 0}},
    ],
    "vout": [
        {"scriptpubkey_address": BTC_P2SH, "value": 1500000},
        {"scriptpubkey_address": LTC_P2PKH, "value": 498800},
    ],
}

BLOCKSCOUT_ADDRESS = {
    "hash": ETH_CHECKSUMMED,
    "coin_balance": "1234567890000000000",
    "tx_count": 42,
    "is_contract": False,
}

BLOCKSCOUT_TXS = {
    "items": [
        {
            "hash": "0x" + "d" * 64,
            "from": {"hash": ETH_CHECKSUMMED},
            "to": {"hash": ETH_LOWER},
            "value": "1000000000000000000",
            "status": "ok",
            "timestamp": "2024-01-01T00:00:00.000000Z",
            "block_number": 19000000,
        }
    ],
    "next_page_params": None,
}


def _fake_result(url: str, status: int, payload) -> FetchResult:
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers={},
        body=body,
        sha256="",
        address="127.0.0.1",
        elapsed_ms=1,
    )


class FakeFetcher:
    """FETCH mockado: responde por URL e registra as chamadas."""

    def __init__(self, routes: dict[str, tuple[int, object]]):
        self.routes = routes
        self.calls: list[str] = []

    def __call__(self, url: str, **kwargs) -> FetchResult:
        self.calls.append(url)
        for prefix, (status, payload) in self.routes.items():
            if url.startswith(prefix):
                return _fake_result(url, status, payload)
        return _fake_result(url, 404, None)


class TestKeccak256(unittest.TestCase):
    def test_vetores_conhecidos(self):
        self.assertEqual(
            crypto.keccak_256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            crypto.keccak_256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )

    def test_difere_do_sha3(self):
        import hashlib

        self.assertNotEqual(crypto.keccak_256(b"abc"), hashlib.sha3_256(b"abc").digest())

    def test_entrada_nao_bytes(self):
        with self.assertRaises(ValidationError):
            crypto.keccak_256("abc")  # type: ignore[arg-type]


class TestBtcAddressValid(unittest.TestCase):
    def test_p2pkh_genesis(self):
        self.assertEqual(crypto.btc_address_valid(BTC_P2PKH), {"valid": True, "format": "p2pkh"})

    def test_p2sh(self):
        self.assertEqual(crypto.btc_address_valid(BTC_P2SH), {"valid": True, "format": "p2sh"})

    def test_bech32_p2wpkh(self):
        self.assertEqual(crypto.btc_address_valid(BTC_P2WPKH), {"valid": True, "format": "p2wpkh"})

    def test_bech32_maiusculo(self):
        self.assertEqual(crypto.btc_address_valid(BTC_P2WPKH_UPPER), {"valid": True, "format": "p2wpkh"})

    def test_taproot(self):
        self.assertEqual(crypto.btc_address_valid(BTC_P2TR), {"valid": True, "format": "p2tr"})

    def test_testnet(self):
        result = crypto.btc_address_valid(BTC_TESTNET_P2PKH)
        self.assertEqual(result, {"valid": True, "format": "p2pkh-testnet"})

    def test_checksum_invalido(self):
        self.assertFalse(crypto.btc_address_valid("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")["valid"])

    def test_caractere_invalido_base58(self):
        self.assertFalse(crypto.btc_address_valid("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0")["valid"])

    def test_bech32_checksum_invalido(self):
        self.assertFalse(crypto.btc_address_valid("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr")["valid"])

    def test_bech32_caso_misto(self):
        self.assertFalse(crypto.btc_address_valid("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5MDQ")["valid"])

    def test_lixo(self):
        self.assertFalse(crypto.btc_address_valid("nao-e-endereco")["valid"])
        self.assertFalse(crypto.btc_address_valid("1" * 34)["valid"])

    def test_entrada_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.btc_address_valid("")

    def test_entrada_nao_texto_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.btc_address_valid(123)  # type: ignore[arg-type]


class TestEthAddressValid(unittest.TestCase):
    def test_eip55_vetores(self):
        self.assertEqual(
            crypto.eth_address_valid(ETH_CHECKSUMMED), {"valid": True, "checksummed": True}
        )
        self.assertEqual(
            crypto.eth_address_valid(ETH_CHECKSUMMED_2), {"valid": True, "checksummed": True}
        )

    def test_minusculo_valido_sem_checksum(self):
        self.assertEqual(
            crypto.eth_address_valid(ETH_LOWER), {"valid": True, "checksummed": False}
        )

    def test_checksum_errado_invalido(self):
        self.assertFalse(crypto.eth_address_valid("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed")["valid"])

    def test_tamanho_errado(self):
        self.assertFalse(crypto.eth_address_valid("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeA")["valid"])

    def test_sem_prefixo(self):
        self.assertFalse(crypto.eth_address_valid("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")["valid"])

    def test_nao_hex(self):
        self.assertFalse(crypto.eth_address_valid("0x" + "g" * 40)["valid"])


class TestLtcDogeAddressValid(unittest.TestCase):
    def test_ltc_p2pkh(self):
        self.assertEqual(
            crypto.ltc_doge_address_valid(LTC_P2PKH),
            {"valid": True, "coin": "litecoin", "format": "p2pkh"},
        )

    def test_ltc_p2sh(self):
        self.assertEqual(
            crypto.ltc_doge_address_valid(LTC_P2SH),
            {"valid": True, "coin": "litecoin", "format": "p2sh"},
        )

    def test_ltc_bech32(self):
        self.assertEqual(
            crypto.ltc_doge_address_valid(LTC_BECH32),
            {"valid": True, "coin": "litecoin", "format": "p2wpkh"},
        )

    def test_doge_p2pkh(self):
        self.assertEqual(
            crypto.ltc_doge_address_valid(DOGE_P2PKH),
            {"valid": True, "coin": "dogecoin", "format": "p2pkh"},
        )

    def test_doge_p2sh(self):
        self.assertEqual(
            crypto.ltc_doge_address_valid(DOGE_P2SH),
            {"valid": True, "coin": "dogecoin", "format": "p2sh"},
        )

    def test_btc_nao_e_ltc_nem_doge(self):
        self.assertFalse(crypto.ltc_doge_address_valid(BTC_P2PKH)["valid"])

    def test_checksum_invalido(self):
        self.assertFalse(crypto.ltc_doge_address_valid(LTC_P2PKH[:-1] + "2")["valid"])


class TestXmrAddressValid(unittest.TestCase):
    def test_standard(self):
        self.assertEqual(
            crypto.xmr_address_valid(XMR_STANDARD), {"valid": True, "format": "standard"}
        )

    def test_integrated(self):
        self.assertEqual(
            crypto.xmr_address_valid(XMR_INTEGRATED), {"valid": True, "format": "integrated"}
        )

    def test_subaddress(self):
        self.assertEqual(
            crypto.xmr_address_valid(XMR_SUBADDRESS), {"valid": True, "format": "subaddress"}
        )

    def test_checksum_invalido(self):
        corrompido = XMR_STANDARD[:-1] + ("1" if XMR_STANDARD[-1] != "1" else "2")
        self.assertFalse(crypto.xmr_address_valid(corrompido)["valid"])

    def test_tamanho_invalido(self):
        self.assertFalse(crypto.xmr_address_valid(XMR_STANDARD[:94])["valid"])
        self.assertFalse(crypto.xmr_address_valid(XMR_STANDARD + "1")["valid"])

    def test_caractere_invalido(self):
        self.assertFalse(crypto.xmr_address_valid("0" + XMR_STANDARD[1:])["valid"])

    def test_endereco_btc_nao_e_xmr(self):
        self.assertFalse(crypto.xmr_address_valid(BTC_P2PKH)["valid"])


class TestCryptoAddressClassify(unittest.TestCase):
    def test_bitcoin(self):
        self.assertEqual(
            crypto.crypto_address_classify(BTC_P2WPKH),
            {"coin": "bitcoin", "format": "p2wpkh", "valid": True},
        )

    def test_ethereum(self):
        self.assertEqual(
            crypto.crypto_address_classify(ETH_CHECKSUMMED),
            {"coin": "ethereum", "format": "eip55", "valid": True},
        )

    def test_litecoin(self):
        self.assertEqual(
            crypto.crypto_address_classify(LTC_P2PKH),
            {"coin": "litecoin", "format": "p2pkh", "valid": True},
        )

    def test_dogecoin(self):
        self.assertEqual(
            crypto.crypto_address_classify(DOGE_P2PKH),
            {"coin": "dogecoin", "format": "p2pkh", "valid": True},
        )

    def test_monero(self):
        self.assertEqual(
            crypto.crypto_address_classify(XMR_STANDARD),
            {"coin": "monero", "format": "standard", "valid": True},
        )

    def test_desconhecido(self):
        self.assertEqual(
            crypto.crypto_address_classify("nao-e-endereco"),
            {"coin": None, "format": None, "valid": False},
        )


class TestBtcAddressInfo(unittest.TestCase):
    def test_saldo_e_estatisticas(self):
        fetcher = FakeFetcher({"https://mempool.space/api/address/": (200, MEMPOOL_ADDRESS)})
        info = crypto.btc_address_info(BTC_P2PKH, fetcher=fetcher)
        self.assertTrue(info["found"])
        self.assertEqual(info["balance_sats"], 4000000000)
        self.assertAlmostEqual(info["balance_btc"], 40.0)
        self.assertEqual(info["total_received_sats"], 5000000000)
        self.assertEqual(info["total_sent_sats"], 1000000000)
        self.assertEqual(info["tx_count"], 3)
        self.assertEqual(info["mempool_tx_count"], 0)
        self.assertIn("mempool.space/address/", info["source"])
        self.assertTrue(fetcher.calls[0].startswith("https://mempool.space/api/address/"))

    def test_nao_encontrado_404(self):
        fetcher = FakeFetcher({"https://mempool.space/api/address/": (404, None)})
        info = crypto.btc_address_info(BTC_P2PKH, fetcher=fetcher)
        self.assertEqual(info, {"address": BTC_P2PKH, "found": False})

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.btc_address_info("invalido", fetcher=FakeFetcher({}))

    def test_erro_http_levanta_network_error(self):
        from garbage_intel.net import NetworkError

        fetcher = FakeFetcher({"https://mempool.space/api/address/": (500, {})})
        with self.assertRaises(NetworkError):
            crypto.btc_address_info(BTC_P2PKH, fetcher=fetcher)


class TestBtcTxInfo(unittest.TestCase):
    def test_detalhes(self):
        fetcher = FakeFetcher({"https://mempool.space/api/tx/": (200, MEMPOOL_TX)})
        info = crypto.btc_tx_info(TXID, fetcher=fetcher)
        self.assertTrue(info["found"])
        self.assertEqual(info["txid"], TXID)
        self.assertEqual(info["fee_sats"], 1200)
        self.assertTrue(info["confirmed"])
        self.assertEqual(info["block_height"], 800000)
        self.assertEqual(len(info["inputs"]), 2)
        self.assertEqual(info["inputs"][0]["address"], BTC_P2PKH)
        self.assertEqual(info["inputs"][0]["value_sats"], 2000000)
        self.assertEqual(len(info["outputs"]), 2)
        self.assertEqual(info["outputs"][0]["value_sats"], 1500000)

    def test_nao_encontrado_404(self):
        fetcher = FakeFetcher({"https://mempool.space/api/tx/": (404, None)})
        info = crypto.btc_tx_info(TXID, fetcher=fetcher)
        self.assertEqual(info, {"txid": TXID, "found": False})

    def test_txid_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.btc_tx_info("abc", fetcher=FakeFetcher({}))
        with self.assertRaises(ValidationError):
            crypto.btc_tx_info("z" * 64, fetcher=FakeFetcher({}))


class TestBtcAddressTxs(unittest.TestCase):
    def test_lista(self):
        fetcher = FakeFetcher({"https://mempool.space/api/address/": (200, [MEMPOOL_TX])})
        txs = crypto.btc_address_txs(BTC_P2PKH, fetcher=fetcher)
        self.assertEqual(len(txs), 1)
        self.assertEqual(txs[0]["txid"], TXID)
        self.assertEqual(txs[0]["outputs"][1]["address"], LTC_P2PKH)

    def test_limite(self):
        fetcher = FakeFetcher({"https://mempool.space/api/address/": (200, [MEMPOOL_TX, MEMPOOL_TX])})
        self.assertEqual(len(crypto.btc_address_txs(BTC_P2PKH, fetcher=fetcher, limit=1)), 1)

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.btc_address_txs(BTC_P2PKH, fetcher=FakeFetcher({}), limit=0)
        with self.assertRaises(ValidationError):
            crypto.btc_address_txs(BTC_P2PKH, fetcher=FakeFetcher({}), limit=26)

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.btc_address_txs("invalido", fetcher=FakeFetcher({}))

    def test_sem_transacoes(self):
        fetcher = FakeFetcher({"https://mempool.space/api/address/": (200, [])})
        self.assertEqual(crypto.btc_address_txs(BTC_P2PKH, fetcher=fetcher), [])


class TestEthAddressInfo(unittest.TestCase):
    def test_saldo_e_transacoes(self):
        # Rotas por prefixo: a mais específica (transações) primeiro.
        routes = {
            f"https://eth.blockscout.com/api/v2/addresses/{ETH_CHECKSUMMED}/transactions": (200, BLOCKSCOUT_TXS),
            "https://eth.blockscout.com/api/v2/addresses/": (200, BLOCKSCOUT_ADDRESS),
        }
        fetcher = FakeFetcher(routes)
        info = crypto.eth_address_info(ETH_CHECKSUMMED, fetcher=fetcher)
        self.assertTrue(info["found"])
        self.assertEqual(info["balance_wei"], "1234567890000000000")
        self.assertAlmostEqual(info["balance_eth"], 1.23456789)
        self.assertEqual(info["tx_count"], 42)
        self.assertFalse(info["is_contract"])
        self.assertEqual(len(info["transactions"]), 1)
        self.assertEqual(info["transactions"][0]["hash"], "0x" + "d" * 64)
        self.assertEqual(info["transactions"][0]["to"], ETH_LOWER)
        self.assertEqual(len(fetcher.calls), 2)

    def test_nao_encontrado_404(self):
        fetcher = FakeFetcher({"https://eth.blockscout.com/api/v2/addresses/": (404, None)})
        info = crypto.eth_address_info(ETH_CHECKSUMMED, fetcher=fetcher)
        self.assertEqual(info, {"address": ETH_CHECKSUMMED, "found": False})

    def test_endereco_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.eth_address_info("0x123", fetcher=FakeFetcher({}))


class TestTxGraphBuild(unittest.TestCase):
    def test_grafo_basico(self):
        graph = crypto.tx_graph_build([MEMPOOL_TX])
        node_ids = {node["id"] for node in graph["nodes"]}
        self.assertIn(TXID, node_ids)
        self.assertIn(BTC_P2PKH, node_ids)
        self.assertIn(BTC_P2SH, node_ids)
        self.assertIn(LTC_P2PKH, node_ids)
        self.assertEqual(len(graph["edges"]), 4)  # 2 entradas + 2 saídas
        inputs = [e for e in graph["edges"] if e["kind"] == "input"]
        outputs = [e for e in graph["edges"] if e["kind"] == "output"]
        self.assertEqual(inputs[0]["from"], BTC_P2PKH)
        self.assertEqual(inputs[0]["to"], TXID)
        self.assertEqual(inputs[0]["value"], 2000000)
        self.assertEqual(outputs[0]["from"], TXID)
        self.assertEqual(outputs[0]["to"], BTC_P2SH)
        self.assertEqual(outputs[0]["value"], 1500000)

    def test_coinbase_sem_endereco(self):
        tx = {"txid": TXID, "inputs": [{"address": None}], "outputs": []}
        graph = crypto.tx_graph_build([tx])
        node_ids = {node["id"] for node in graph["nodes"]}
        self.assertIn("coinbase", node_ids)
        coinbase = next(n for n in graph["nodes"] if n["id"] == "coinbase")
        self.assertEqual(coinbase["kind"], "coinbase")

    def test_duas_transacoes_compartilham_endereco(self):
        tx2 = {
            "txid": "e" * 64,
            "inputs": [{"address": BTC_P2SH, "value_sats": 100}],
            "outputs": [{"address": BTC_P2PKH, "value_sats": 90}],
        }
        graph = crypto.tx_graph_build([MEMPOOL_TX, tx2])
        # BTC_P2PKH aparece uma só vez como nó, mas com arestas nos dois txs.
        self.assertEqual(
            sum(1 for node in graph["nodes"] if node["id"] == BTC_P2PKH), 1
        )
        self.assertEqual(len(graph["edges"]), 6)

    def test_vazio(self):
        self.assertEqual(crypto.tx_graph_build([]), {"nodes": [], "edges": []})

    def test_formato_mempool_bruto(self):
        # Aceita também o formato bruto do mempool.space (vin/vout).
        graph = crypto.tx_graph_build([MEMPOOL_TX])
        self.assertTrue(any(e["from"] == BTC_P2PKH for e in graph["edges"]))

    def test_entrada_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            crypto.tx_graph_build("nao-lista")  # type: ignore[arg-type]
        with self.assertRaises(ValidationError):
            crypto.tx_graph_build([{"inputs": [], "outputs": []}])  # sem txid/hash
        with self.assertRaises(ValidationError):
            crypto.tx_graph_build([123])  # type: ignore[list-item]


if __name__ == "__main__":
    unittest.main()
