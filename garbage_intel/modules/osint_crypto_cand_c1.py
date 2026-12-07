"""Funções OSINT de cripto e blockchain (lote C03, grupo C — conteúdo e contexto).

Consultas passivas a exploradores públicos sem chave (mempool.space,
Blockscout, Solana, TronGrid, BscScan, PolygonScan, Blockchair, XRPL,
Koios e CoinGecko), validação offline de endereços de várias moedas e
heurísticas sobre transações públicas (cluster por troco, poeira, mistura,
reuso, rótulos de serviços conhecidos e listas locais de ransomware e
sanções).

Limitação LGPD: endereços de criptomoedas e transações são dados de fontes
públicas (blockchains e exploradores públicos), mas podem estar associados
a pessoas. Use apenas para investigação lícita, com finalidade legítima,
sem doxxing e sem cruzar com dados restritos ou obtidos por burla de
autenticação. Nenhuma função aqui acessa carteiras, chaves privadas ou
serviços autenticados. As funções de listas locais (ransomware e sanções)
só comparam com listas fornecidas pelo operador; nenhuma lista externa é
embutida ou baixada.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime, timezone
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError
from .osint_crypto import keccak_256

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "crypto_btc_address_balance_history",
    "crypto_btc_address_first_seen",
    "crypto_btc_address_tx_count_profile",
    "crypto_btc_address_counterparty_list",
    "crypto_btc_tx_fee_profile",
    "crypto_btc_tx_input_output_profile",
    "crypto_btc_tx_confirmations",
    "crypto_btc_block_info",
    "crypto_btc_mempool_fee_estimate",
    "crypto_btc_address_cluster_hint",
    "crypto_btc_dust_tx_detect",
    "crypto_btc_mixing_pattern_signals",
    "crypto_eth_tx_info",
    "crypto_eth_address_tx_list",
    "crypto_eth_address_token_list",
    "crypto_eth_address_nft_list",
    "crypto_eth_contract_verify_status",
    "crypto_eth_contract_source_extract",
    "crypto_eth_gas_profile_tx",
    "crypto_eth_internal_tx_list",
    "crypto_eth_address_first_tx",
    "crypto_solana_address_valid",
    "crypto_solana_address_info",
    "crypto_solana_tx_info",
    "crypto_tron_address_valid",
    "crypto_tron_address_info",
    "crypto_bnb_address_info",
    "crypto_polygon_address_info",
    "crypto_litecoin_address_info",
    "crypto_dogecoin_address_info",
    "crypto_xmr_address_format_classify",
    "crypto_zcash_address_valid",
    "crypto_ripple_address_valid",
    "crypto_ripple_address_info",
    "crypto_cardano_address_valid",
    "crypto_cardano_address_info",
    "crypto_bitcoin_cash_address_valid",
    "crypto_address_reuse_detect",
    "crypto_address_mention_search_urls",
    "crypto_ransomware_address_match_local",
    "crypto_sanctioned_address_match_local",
    "crypto_exchange_deposit_pattern",
    "crypto_known_service_label_match",
    "crypto_tx_value_usd_estimate",
    "crypto_price_history_public",
    "crypto_vanity_address_pattern_detect",
    "crypto_multisig_address_detect",
    "crypto_bech32_decode_fields",
    "crypto_base58check_decode_fields",
    "crypto_tx_graph_cluster_label",
]

_MEMPOOL = "https://mempool.space/api"
_MEMPOOL_HOST = ("mempool.space",)
_BLOCKSCOUT = "https://eth.blockscout.com/api/v2"
_BLOCKSCOUT_HOST = ("eth.blockscout.com",)
_SOLANA_URL = "https://api.mainnet-beta.solana.com"
_SOLANA_HOST = ("api.mainnet-beta.solana.com",)
_TRONGRID = "https://api.trongrid.io/v1"
_TRONGRID_HOST = ("api.trongrid.io",)
_BSCSCAN = "https://api.bscscan.com/api"
_BSCSCAN_HOST = ("api.bscscan.com",)
_POLYGONSCAN = "https://api.polygonscan.com/api"
_POLYGONSCAN_HOST = ("api.polygonscan.com",)
_BLOCKCHAIR = "https://api.blockchair.com"
_BLOCKCHAIR_HOST = ("api.blockchair.com",)
_XRPL_URL = "https://xrplcluster.com/"
_XRPL_HOST = ("xrplcluster.com",)
_KOIOS = "https://api.koios.rest/api/v1"
_KOIOS_HOST = ("api.koios.rest",)
_COINGECKO = "https://api.coingecko.com/api/v3"
_COINGECKO_HOST = ("api.coingecko.com",)

_MAX_ITEMS = 1000
_MAX_TXS = 100
_DUST_DEFAULT_SATS = 546

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {char: index for index, char in enumerate(_B58_ALPHABET)}
# O XRP Ledger usa o seu próprio alfabeto Base58 (o 'r' marca zeros).
_RIPPLE_B58_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
_RIPPLE_B58_MAP = {char: index for index, char in enumerate(_RIPPLE_B58_ALPHABET)}
_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {char: index for index, char in enumerate(_BECH32_ALPHABET)}
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_BTC_TXID_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_ETH_ADDRESS_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
_ETH_TX_RE = re.compile(r"\A0x[0-9a-fA-F]{64}\Z")

# Rótulos públicos bem conhecidos (endereços de domínio público, sem
# atribuição a pessoa identificável). O operador pode ampliar a tabela.
_KNOWN_SERVICE_LABELS: dict[str, str] = {
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": "Bloco génesis do Bitcoin (rótulo público)",
}

_COIN_IDS: dict[str, str] = {
    "btc": "bitcoin", "bitcoin": "bitcoin",
    "eth": "ethereum", "ethereum": "ethereum",
    "sol": "solana", "solana": "solana",
    "bnb": "binancecoin", "binancecoin": "binancecoin",
    "xrp": "ripple", "ripple": "ripple",
    "ada": "cardano", "cardano": "cardano",
    "ltc": "litecoin", "litecoin": "litecoin",
    "doge": "dogecoin", "dogecoin": "dogecoin",
    "trx": "tron", "tron": "tron",
    "xmr": "monero", "monero": "monero",
    "bch": "bitcoin-cash", "bitcoin-cash": "bitcoin-cash",
}

_VANITY_WORDS = (
    "bitcoin", "btc", "satoshi", "crypto", "coin", "eth", "doge", "love",
    "god", "king", "queen", "moon", "rich", "gold", "cash", "elon", "musk",
    "free", "win", "luck", "star", "dark", "fire", "wolf", "dragon",
    "angel", "hack", "safe", "bank", "pay", "shop", "nft", "dao", "defi",
    "web3", "mine", "mint", "bull", "bear", "zero", "one", "dead", "life",
)


# ---------------------------------------------------------------------------
# Validação e utilidades internas
# ---------------------------------------------------------------------------


def _require_text(value: Any, name: str) -> str:
    """Valida uma string não vazia e devolve-a sem espaços nas pontas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def _validate_limit(limit: Any, *, name: str = "limit", low: int = 1, high: int = 25) -> int:
    """Valida um limite inteiro dentro de ``[low, high]``."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not low <= limit <= high:
        raise ValidationError(f"{name} deve ser um inteiro entre {low} e {high}")
    return limit


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _request_json(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    *,
    method: str = "GET",
    body: bytes | None = None,
    not_found: tuple[int, ...] = (404,),
) -> Any | None:
    """GET/POST JSON via ``fetcher``; ``None`` para os códigos de "não achado"."""
    result = fetcher(
        url,
        method=method,
        body=body,
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        allowed_hosts=hosts,
        max_bytes=4 * 1024 * 1024,
        timeout=20.0,
    )
    if result.status in not_found:
        return None
    if result.status == 429:
        raise NetworkError("a fonte limitou a taxa de requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte devolveu JSON inválido") from exc


def _request_text(url: str, hosts: tuple[str, ...], fetcher: Callable[..., FetchResult]) -> str | None:
    """GET de texto simples via ``fetcher``; ``None`` para HTTP 404."""
    result = fetcher(
        url,
        method="GET",
        headers={"Accept": "text/plain"},
        allowed_hosts=hosts,
        max_bytes=1024 * 1024,
        timeout=20.0,
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError("a fonte limitou a taxa de requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    return result.body.decode("utf-8", errors="replace").strip()


def _parse_time(value: Any) -> datetime | None:
    """Converte ISO 8601, unix (s ou ms) ou datetime em datetime UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e12:
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit() or (text.startswith("-") and text[1:].isdigit()):
            return _parse_time(int(text))
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _iso(value: Any) -> str | None:
    """Data normalizada em ISO 8601 (UTC) ou None."""
    parsed = _parse_time(value)
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if parsed else None


def _num(value: Any) -> int | float | None:
    """Converte para número (int quando inteiro) ou None se inválido."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            try:
                return float(text)
            except ValueError:
                return None
    return None


def _sats_to_btc(sats: Any) -> float | None:
    if isinstance(sats, bool) or not isinstance(sats, int):
        return None
    return sats / 100_000_000


def _validate_tx_list(transactions: Any, *, name: str = "transactions") -> list[dict[str, Any]]:
    """Valida uma lista de transações (dicts) e devolve uma cópia."""
    if not isinstance(transactions, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista de dicionários")
    if len(transactions) > _MAX_TXS:
        raise ValidationError(f"{name} excede {_MAX_TXS} transações")
    if any(not isinstance(tx, dict) for tx in transactions):
        raise ValidationError(f"{name} deve conter só dicionários")
    return list(transactions)


def _tx_inputs(tx: dict[str, Any]) -> list[dict[str, Any]]:
    """Entradas de uma transação (formato simplificado ou bruto mempool)."""
    inputs: list[dict[str, Any]] = []
    for vin in tx.get("inputs") or tx.get("vin") or []:
        if not isinstance(vin, dict):
            continue
        prevout = vin.get("prevout") or {}
        inputs.append({
            "address": vin.get("address") or prevout.get("scriptpubkey_address"),
            "value_sats": vin.get("value_sats", prevout.get("value")),
            "txid": vin.get("txid"),
        })
    return inputs


def _tx_outputs(tx: dict[str, Any]) -> list[dict[str, Any]]:
    """Saídas de uma transação (formato simplificado ou bruto mempool)."""
    outputs: list[dict[str, Any]] = []
    for vout in tx.get("outputs") or tx.get("vout") or []:
        if not isinstance(vout, dict):
            continue
        outputs.append({
            "address": vout.get("address") or vout.get("scriptpubkey_address"),
            "value_sats": vout.get("value_sats", vout.get("value")),
        })
    return outputs


def _tx_time(tx: dict[str, Any]) -> datetime | None:
    """Data de uma transação (block_time, timestamp ou time)."""
    status = tx.get("status") or {}
    for key in ("block_time", "timestamp", "time", "blockTime"):
        value = tx.get(key) if key != "block_time" else (status.get("block_time") or tx.get("block_time"))
        parsed = _parse_time(value)
        if parsed is not None:
            return parsed
    return None


def _simplify_btc_tx(tx: dict[str, Any]) -> dict[str, Any]:
    """Resume uma transação do mempool.space (entradas/saídas e valores)."""
    status = tx.get("status") or {}
    return {
        "txid": tx.get("txid"),
        "fee_sats": tx.get("fee"),
        "size_bytes": tx.get("size"),
        "weight": tx.get("weight"),
        "confirmed": bool(status.get("confirmed")),
        "block_height": status.get("block_height"),
        "block_time": status.get("block_time"),
        "inputs": _tx_inputs(tx),
        "outputs": _tx_outputs(tx),
    }


def _btc_txs(address: str, fetcher: Callable[..., FetchResult], *, limit: int = 25) -> list[dict[str, Any]]:
    """Primeira página de transações de um endereço BTC (mempool.space)."""
    data = _request_json(f"{_MEMPOOL}/address/{address}/txs", _MEMPOOL_HOST, fetcher)
    if data is None or not isinstance(data, list):
        return []
    return [_simplify_btc_tx(tx) for tx in data[:limit] if isinstance(tx, dict)]


# ---------------------------------------------------------------------------
# Base58 / Base58Check / Bech32 / CashAddr / Monero Base58
# ---------------------------------------------------------------------------


def _base58_decode(value: str) -> bytes:
    """Decodifica Base58 (alfabeto Bitcoin) preservando zeros à esquerda."""
    if not value or any(char not in _B58_MAP for char in value):
        raise ValidationError("cadeia Base58 inválida")
    number = 0
    for char in value:
        number = number * 58 + _B58_MAP[char]
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(value) - len(value.lstrip("1"))
    return b"\x00" * leading + raw


def _base58_encode(data: bytes) -> str:
    """Codifica bytes em Base58 (alfabeto Bitcoin)."""
    number = int.from_bytes(data, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = _B58_ALPHABET[remainder] + encoded
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + (encoded or "")


def _base58check_decode(value: str) -> bytes:
    """Decodifica Base58Check e valida o checksum duplo SHA-256.

    Retorna o payload sem o checksum (versão + hash). Levanta
    ``ValidationError`` se o alfabeto, o tamanho ou o checksum forem inválidos.
    """
    decoded = _base58_decode(value)
    if len(decoded) < 5:
        raise ValidationError("endereço Base58Check curto demais")
    payload, checksum = decoded[:-4], decoded[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise ValidationError("checksum Base58Check inválido")
    return payload


def _base58check_encode(payload: bytes) -> str:
    """Codifica um payload (versão + hash) em Base58Check."""
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _base58_encode(payload + checksum)


def _bech32_polymod(values: list[int]) -> int:
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(_BECH32_GEN):
            if (top >> index) & 1:
                checksum ^= generator
    return checksum


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def _bech32_verify_checksum(hrp: str, data: list[int]) -> bool:
    return _bech32_polymod(_bech32_hrp_expand(hrp) + data) == 1


def _bech32_convertbits(data: list[int], from_bits: int, to_bits: int, pad: bool) -> list[int] | None:
    """Converte grupos de bits (BIP-173); sem padding na decodificação."""
    accumulator = 0
    bits = 0
    result: list[int] = []
    max_value = (1 << to_bits) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            return None
        accumulator = (accumulator << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((accumulator >> bits) & max_value)
    if pad:
        if bits:
            result.append((accumulator << (to_bits - bits)) & max_value)
    elif bits >= from_bits or ((accumulator << (to_bits - bits)) & max_value):
        return None
    return result


def _bech32_decode(address: str) -> tuple[str, int, bytes] | None:
    """Decodifica um endereço Bech32 BIP-173. Retorna ``(hrp, versão, programa)`` ou None."""
    if address != address.lower() and address != address.upper():
        return None
    lowered = address.lower()
    separator = lowered.rfind("1")
    if separator < 1 or separator + 7 > len(lowered):
        return None
    hrp = lowered[:separator]
    if not hrp or any(ord(char) < 33 or ord(char) > 126 for char in hrp):
        return None
    try:
        data = [_BECH32_MAP[char] for char in lowered[separator + 1:]]
    except KeyError:
        return None
    if not _bech32_verify_checksum(hrp, data):
        return None
    if not data:
        return None
    version = data[0]
    program = _bech32_convertbits(data[1:-6], 5, 8, pad=False)
    if program is None or len(program) < 2 or len(program) > 40:
        return None
    return hrp, version, bytes(program)


def _bech32_encode(hrp: str, version: int, program: bytes) -> str:
    """Codifica um endereço Bech32 BIP-173 (versão + programa)."""
    data = [version] + (_bech32_convertbits(list(program), 8, 5, pad=True) or [])
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - index)) & 31 for index in range(6)]
    return hrp + "1" + "".join(_BECH32_ALPHABET[value] for value in data + checksum)


def _bech32_payload(address: str) -> tuple[str, bytes] | None:
    """Decodifica um Bech32 genérico (sem byte de versão, ex. Cardano/Zcash).

    Retorna ``(hrp, payload)`` ou None quando o checksum ou o formato falham.
    """
    if address != address.lower() and address != address.upper():
        return None
    lowered = address.lower()
    separator = lowered.rfind("1")
    if separator < 1 or separator + 7 > len(lowered):
        return None
    hrp = lowered[:separator]
    if not hrp or any(ord(char) < 33 or ord(char) > 126 for char in hrp):
        return None
    try:
        data = [_BECH32_MAP[char] for char in lowered[separator + 1:]]
    except KeyError:
        return None
    if not _bech32_verify_checksum(hrp, data):
        return None
    payload = _bech32_convertbits(data[:-6], 5, 8, pad=False)
    if payload is None:
        return None
    return hrp, bytes(payload)


def _cashaddr_polymod(values: list[int]) -> int:
    return _bech32_polymod(values)


def _cashaddr_decode(address: str) -> tuple[str, int, bytes] | None:
    """Decodifica um endereço CashAddr (Bitcoin Cash).

    Retorna ``(prefixo, byte_de_versão, payload)`` ou None. O prefixo é
    ``bitcoincash`` (mainnet) ou ``bchtest``/``testnet`` (testnet).
    """
    value = address.strip()
    if ":" in value:
        prefix, _, body = value.partition(":")
        prefix = prefix.lower()
        if prefix not in ("bitcoincash", "bchtest", "testnet"):
            return None
    else:
        prefix, body = "bitcoincash", value
    body = body.lower()
    if not body or any(char not in _BECH32_MAP for char in body):
        return None
    data = [_BECH32_MAP[char] for char in body]
    expanded = [ord(char) & 31 for char in prefix] + [0]
    if _cashaddr_polymod(expanded + data) != 0:
        return None
    if not data:
        return None
    version = data[0]
    payload = _bech32_convertbits(data[1:-8], 5, 8, pad=False)
    if payload is None or len(payload) not in (20, 24, 28, 32, 40, 48, 56, 64):
        return None
    return prefix, version, bytes(payload)


def _cashaddr_encode(prefix: str, version: int, payload: bytes) -> str:
    """Codifica um endereço CashAddr (usado em testes e como referência)."""
    data = [version] + (_bech32_convertbits(list(payload), 8, 5, pad=True) or [])
    expanded = [ord(char) & 31 for char in prefix] + [0]
    polymod = _cashaddr_polymod(expanded + data + [0] * 8)
    checksum = [(polymod >> 5 * (7 - index)) & 31 for index in range(8)]
    return prefix + ":" + "".join(_BECH32_ALPHABET[value] for value in data + checksum)


_XMR_BLOCK_CHARS = {0: 0, 1: 2, 2: 3, 3: 5, 4: 6, 5: 7, 6: 9, 7: 10}
_XMR_PREFIXES = {0x12: "standard", 0x13: "integrated", 0x2A: "subaddress"}


def _xmr_base58_decode(value: str) -> bytes:
    """Decodifica o Base58 do Monero (blocos de 11 caracteres -> 8 bytes)."""
    if len(value) not in (95, 106):
        raise ValidationError("endereço Monero deve ter 95 ou 106 caracteres")
    full_blocks, remainder = divmod(len(value), 11)
    decoded = bytearray()
    for block_index in range(full_blocks):
        block = value[block_index * 11:(block_index + 1) * 11]
        number = 0
        for char in block:
            if char not in _B58_MAP:
                raise ValidationError("caractere Base58 inválido no endereço Monero")
            number = number * 58 + _B58_MAP[char]
        if number >= 256 ** 8:
            raise ValidationError("bloco Base58 do Monero fora do alcance")
        decoded += number.to_bytes(8, "big")
    if remainder:
        block = value[full_blocks * 11:]
        number = 0
        for char in block:
            if char not in _B58_MAP:
                raise ValidationError("caractere Base58 inválido no endereço Monero")
            number = number * 58 + _B58_MAP[char]
        decoded_bytes = next(
            size for size, chars in _XMR_BLOCK_CHARS.items() if chars == remainder
        )
        if number >= 256 ** decoded_bytes:
            raise ValidationError("bloco final Base58 do Monero fora do alcance")
        decoded += number.to_bytes(decoded_bytes, "big")
    return bytes(decoded)


def _xmr_base58_encode(data: bytes) -> str:
    """Codifica bytes no Base58 do Monero (blocos de 8 bytes -> 11 caracteres)."""
    out = []
    for offset in range(0, len(data), 8):
        block = data[offset:offset + 8]
        number = int.from_bytes(block, "big")
        chars = 11 if len(block) == 8 else _XMR_BLOCK_CHARS[len(block)]
        encoded = ""
        while number:
            number, remainder = divmod(number, 58)
            encoded = _B58_ALPHABET[remainder] + encoded
        out.append(encoded.rjust(chars, "1"))
    return "".join(out)


# ---------------------------------------------------------------------------
# Validadores de endereço (offline)
# ---------------------------------------------------------------------------


def _btc_valid(address: str) -> dict[str, Any]:
    """Valida um endereço Bitcoin; devolve ``{valid, format}``."""
    result: dict[str, Any] = {"valid": False, "format": None}
    lowered = address.lower()
    if lowered.startswith(("bc1", "tb1")):
        decoded = _bech32_decode(address)
        if decoded is None:
            return result
        hrp, version, program = decoded
        if hrp not in ("bc", "tb") or version > 16:
            return result
        if version == 0 and len(program) not in (20, 32):
            return result
        if version == 1 and len(program) != 32:
            return result
        suffix = "-testnet" if hrp == "tb" else ""
        kind = "p2wpkh" if version == 0 and len(program) == 20 else (
            "p2wsh" if version == 0 else ("p2tr" if version == 1 else f"witness-v{version}")
        )
        result.update(valid=True, format=kind + suffix)
        return result
    try:
        payload = _base58check_decode(address)
    except ValidationError:
        return result
    if len(payload) != 21:
        return result
    formats = {0x00: "p2pkh", 0x05: "p2sh", 0x6F: "p2pkh-testnet", 0xC4: "p2sh-testnet"}
    if payload[0] not in formats:
        return result
    result.update(valid=True, format=formats[payload[0]])
    return result


def _eth_valid(address: str) -> bool:
    """True quando o endereço tem o formato Ethereum (0x + 40 hex)."""
    return bool(_ETH_ADDRESS_RE.match(address))


def _ltc_doge_valid(address: str) -> dict[str, Any]:
    """Valida Litecoin/Dogecoin; devolve ``{valid, coin, format}``."""
    result: dict[str, Any] = {"valid": False, "coin": None, "format": None}
    if address.lower().startswith("ltc1"):
        decoded = _bech32_decode(address)
        if decoded is None:
            return result
        hrp, version, program = decoded
        if hrp != "ltc" or version != 0 or len(program) not in (20, 32):
            return result
        result.update(valid=True, coin="litecoin",
                      format="p2wpkh" if len(program) == 20 else "p2wsh")
        return result
    try:
        payload = _base58check_decode(address)
    except ValidationError:
        return result
    if len(payload) != 21:
        return result
    versions = {
        "litecoin": {0x30: "p2pkh", 0x32: "p2sh"},
        "dogecoin": {0x1E: "p2pkh", 0x16: "p2sh"},
    }
    for coin, table in versions.items():
        if payload[0] in table:
            result.update(valid=True, coin=coin, format=table[payload[0]])
            return result
    return result


# ---------------------------------------------------------------------------
# Bitcoin — mempool.space
# ---------------------------------------------------------------------------


def crypto_btc_address_balance_history(
    address: str,
    limit: int = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Série histórica de saldo de um endereço BTC (mempool.space, sem chave).

    Reconstrói o saldo a partir das transações da primeira página (até
    ``limit``). Como só a janela é conhecida, a série começa em zero e é
    marcada como ``partial`` quando a página veio cheia. Cada entrada tem
    ``txid``, ``block_time``, ``delta_sats`` e o saldo acumulado.
    """
    value = _require_text(address, "address")
    if not _btc_valid(value)["valid"]:
        raise ValidationError("endereço Bitcoin inválido")
    limit = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    txs = _btc_txs(value, fetch, limit=limit)
    ordered = sorted(txs, key=lambda tx: (_tx_time(tx) or datetime.min.replace(tzinfo=timezone.utc)))
    running = 0
    entries: list[dict[str, Any]] = []
    for tx in ordered:
        received = sum(
            out["value_sats"] for out in tx["outputs"]
            if out["address"] == value and isinstance(out["value_sats"], int)
        )
        sent = sum(
            vin["value_sats"] for vin in tx["inputs"]
            if vin["address"] == value and isinstance(vin["value_sats"], int)
        )
        running += received - sent
        entries.append({
            "txid": tx["txid"],
            "block_time": tx["block_time"],
            "block_height": tx["block_height"],
            "confirmed": tx["confirmed"],
            "received_sats": received,
            "sent_sats": sent,
            "delta_sats": received - sent,
            "balance_sats": running,
            "balance_btc": _sats_to_btc(running),
        })
    return {
        "address": value,
        "entries": entries,
        "tx_count": len(entries),
        "partial": len(txs) >= limit,
        "final_balance_sats": running,
        "final_balance_btc": _sats_to_btc(running),
        "source": f"https://mempool.space/address/{value}",
    }


def crypto_btc_address_first_seen(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Primeira transação conhecida de um endereço BTC (mempool.space).

    Pagina pelas transações encadeadas (``/txs/chain/<last_seen_txid>``)
    até à página mais antiga, com um teto de 20 páginas. Sem transações,
    devolve ``found`` falso.
    """
    value = _require_text(address, "address")
    if not _btc_valid(value)["valid"]:
        raise ValidationError("endereço Bitcoin inválido")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_MEMPOOL}/address/{value}/txs", _MEMPOOL_HOST, fetch)
    if data is None or not isinstance(data, list) or not data:
        return {"address": value, "found": False}
    page = [tx for tx in data if isinstance(tx, dict)]
    for _ in range(19):
        if len(page) < 25 or not page:
            break
        last_txid = page[-1].get("txid")
        if not last_txid:
            break
        nxt = _request_json(
            f"{_MEMPOOL}/address/{value}/txs/chain/{last_txid}", _MEMPOOL_HOST, fetch
        )
        if nxt is None or not isinstance(nxt, list) or not nxt:
            break
        page = [tx for tx in nxt if isinstance(tx, dict)]
    oldest = _simplify_btc_tx(page[-1])
    return {
        "address": value,
        "found": True,
        "txid": oldest["txid"],
        "block_time": oldest["block_time"],
        "block_height": oldest["block_height"],
        "confirmed": oldest["confirmed"],
        "source": f"https://mempool.space/tx/{oldest['txid']}",
    }


def crypto_btc_address_tx_count_profile(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Perfil de contagem de transações de um endereço BTC (mempool.space).

    Devolve contagens confirmadas e em mempool, totais recebido/enviado e
    médias por transação, com uma classe de atividade (``sem_atividade``,
    ``baixa``, ``média`` ou ``alta``).
    """
    value = _require_text(address, "address")
    if not _btc_valid(value)["valid"]:
        raise ValidationError("endereço Bitcoin inválido")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_MEMPOOL}/address/{value}", _MEMPOOL_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"address": value, "found": False}
    chain = data.get("chain_stats") or {}
    mempool = data.get("mempool_stats") or {}
    tx_count = chain.get("tx_count") or 0
    funded = chain.get("funded_txo_sum") or 0
    spent = chain.get("spent_txo_sum") or 0
    if tx_count == 0:
        activity = "sem_atividade"
    elif tx_count < 10:
        activity = "baixa"
    elif tx_count < 100:
        activity = "média"
    else:
        activity = "alta"
    return {
        "address": value,
        "found": True,
        "tx_count": tx_count,
        "mempool_tx_count": mempool.get("tx_count") or 0,
        "total_received_sats": funded,
        "total_received_btc": _sats_to_btc(funded),
        "total_sent_sats": spent,
        "total_sent_btc": _sats_to_btc(spent),
        "avg_received_sats_per_tx": (funded / tx_count) if tx_count else None,
        "avg_sent_sats_per_tx": (spent / tx_count) if tx_count else None,
        "activity": activity,
        "source": f"https://mempool.space/address/{value}",
    }


def crypto_btc_address_counterparty_list(
    address: str,
    limit: int = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista contrapartes de um endereço BTC (mempool.space, sem chave).

    A partir das transações da primeira página: quem enviou para o endereço
    (entradas das transações em que ele recebe) e quem recebeu dele
    (saídas das transações em que ele gasta). Agrega por contraparte com
    contagem de transações e total em satoshis.
    """
    value = _require_text(address, "address")
    if not _btc_valid(value)["valid"]:
        raise ValidationError("endereço Bitcoin inválido")
    limit = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    txs = _btc_txs(value, fetch, limit=limit)
    totals: dict[str, dict[str, Any]] = {}
    for tx in txs:
        is_sender = any(vin["address"] == value for vin in tx["inputs"])
        is_receiver = any(out["address"] == value for out in tx["outputs"])
        if is_receiver:
            for vin in tx["inputs"]:
                other = vin["address"]
                if not other or other == value or not isinstance(vin["value_sats"], int):
                    continue
                entry = totals.setdefault(other, {"address": other, "tx_count": 0, "total_sats": 0, "directions": set()})
                entry["tx_count"] += 1
                entry["total_sats"] += vin["value_sats"]
                entry["directions"].add("received_from")
        if is_sender:
            for out in tx["outputs"]:
                other = out["address"]
                if not other or other == value or not isinstance(out["value_sats"], int):
                    continue
                entry = totals.setdefault(other, {"address": other, "tx_count": 0, "total_sats": 0, "directions": set()})
                entry["tx_count"] += 1
                entry["total_sats"] += out["value_sats"]
                entry["directions"].add("sent_to")
    counterparties = [
        {
            "address": item["address"],
            "tx_count": item["tx_count"],
            "total_sats": item["total_sats"],
            "total_btc": _sats_to_btc(item["total_sats"]),
            "directions": sorted(item["directions"]),
        }
        for item in sorted(totals.values(), key=lambda item: (-item["tx_count"], -item["total_sats"]))
    ]
    return {
        "address": value,
        "counterparties": counterparties,
        "counterparty_count": len(counterparties),
        "tx_count": len(txs),
        "source": f"https://mempool.space/address/{value}",
    }


def crypto_btc_tx_fee_profile(
    txid: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Perfil de taxa de uma transação BTC (mempool.space, sem chave).

    Devolve taxa absoluta, taxa por vbyte e uma classe (``baixa`` até
    2 sat/vB, ``média`` até 10, ``alta`` até 50, ``muito_alta`` acima).
    """
    value = _require_text(txid, "txid").lower()
    if not _BTC_TXID_RE.match(value):
        raise ValidationError("txid deve ter 64 caracteres hexadecimais")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_MEMPOOL}/tx/{value}", _MEMPOOL_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"txid": value, "found": False}
    fee = data.get("fee")
    weight = data.get("weight")
    vsize = (weight / 4) if isinstance(weight, (int, float)) and weight else data.get("size")
    fee_rate = (fee / vsize) if isinstance(fee, (int, float)) and isinstance(vsize, (int, float)) and vsize else None
    if fee_rate is None:
        level = None
    elif fee_rate <= 2:
        level = "baixa"
    elif fee_rate <= 10:
        level = "média"
    elif fee_rate <= 50:
        level = "alta"
    else:
        level = "muito_alta"
    return {
        "txid": value,
        "found": True,
        "fee_sats": fee,
        "fee_btc": _sats_to_btc(fee) if isinstance(fee, int) else None,
        "size_bytes": data.get("size"),
        "weight": weight,
        "vsize": vsize,
        "fee_rate_sat_per_vbyte": round(fee_rate, 2) if fee_rate is not None else None,
        "fee_level": level,
        "source": f"https://mempool.space/tx/{value}",
    }


def crypto_btc_tx_input_output_profile(
    txid: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Perfil de entradas e saídas de uma transação BTC (mempool.space).

    Contagens, totais de entrada/saída, taxa implícita, maior saída,
    média das saídas e quantas saídas são poeira (<= 546 sats).
    """
    value = _require_text(txid, "txid").lower()
    if not _BTC_TXID_RE.match(value):
        raise ValidationError("txid deve ter 64 caracteres hexadecimais")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_MEMPOOL}/tx/{value}", _MEMPOOL_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"txid": value, "found": False}
    tx = _simplify_btc_tx(data)
    in_values = [vin["value_sats"] for vin in tx["inputs"] if isinstance(vin["value_sats"], int)]
    out_values = [out["value_sats"] for out in tx["outputs"] if isinstance(out["value_sats"], int)]
    total_in = sum(in_values)
    total_out = sum(out_values)
    return {
        "txid": value,
        "found": True,
        "input_count": len(tx["inputs"]),
        "output_count": len(tx["outputs"]),
        "total_in_sats": total_in,
        "total_in_btc": _sats_to_btc(total_in),
        "total_out_sats": total_out,
        "total_out_btc": _sats_to_btc(total_out),
        "fee_sats": tx["fee_sats"],
        "fee_btc": _sats_to_btc(tx["fee_sats"]) if isinstance(tx["fee_sats"], int) else None,
        "largest_output_sats": max(out_values) if out_values else None,
        "avg_output_sats": (total_out / len(out_values)) if out_values else None,
        "dust_output_count": sum(1 for amount in out_values if amount <= _DUST_DEFAULT_SATS),
        "inputs": tx["inputs"],
        "outputs": tx["outputs"],
        "source": f"https://mempool.space/tx/{value}",
    }


def crypto_btc_tx_confirmations(
    txid: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Confirmações de uma transação BTC (mempool.space, sem chave).

    Confirmações = altura da ponta da cadeia - altura do bloco + 1.
    Transação sem confirmação (em mempool) devolve 0 confirmações.
    """
    value = _require_text(txid, "txid").lower()
    if not _BTC_TXID_RE.match(value):
        raise ValidationError("txid deve ter 64 caracteres hexadecimais")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_MEMPOOL}/tx/{value}", _MEMPOOL_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"txid": value, "found": False}
    status = data.get("status") or {}
    if not status.get("confirmed"):
        return {"txid": value, "found": True, "confirmed": False, "confirmations": 0, "block_height": None}
    tip_text = _request_text(f"{_MEMPOOL}/blocks/tip/height", _MEMPOOL_HOST, fetch)
    tip = _num(tip_text)
    height = status.get("block_height")
    confirmations = (int(tip) - int(height) + 1) if isinstance(tip, (int, float)) and isinstance(height, int) else None
    return {
        "txid": value,
        "found": True,
        "confirmed": True,
        "block_height": height,
        "block_time": status.get("block_time"),
        "tip_height": int(tip) if isinstance(tip, (int, float)) else None,
        "confirmations": confirmations,
        "source": f"https://mempool.space/tx/{value}",
    }


def crypto_btc_block_info(
    block: str | int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Informações de um bloco BTC por altura ou hash (mempool.space).

    ``block`` pode ser a altura (int ou string de dígitos) ou o hash do
    bloco (64 hex). Sem bloco correspondente, devolve ``found`` falso.
    """
    if isinstance(block, bool):
        raise ValidationError("block deve ser uma altura ou um hash")
    if isinstance(block, int):
        if block < 0:
            raise ValidationError("altura do bloco não pode ser negativa")
        key = str(block)
    elif isinstance(block, str) and block.strip():
        key = block.strip()
        if key.isdigit():
            key = str(int(key))
        elif not _BTC_TXID_RE.match(key):
            raise ValidationError("block deve ser uma altura ou um hash de 64 hex")
        else:
            key = key.lower()
    else:
        raise ValidationError("block deve ser uma altura ou um hash")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_MEMPOOL}/block/{key}", _MEMPOOL_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"block": key, "found": False}
    return {
        "block": key,
        "found": True,
        "id": data.get("id"),
        "height": data.get("height"),
        "timestamp": data.get("timestamp"),
        "tx_count": data.get("tx_count"),
        "size": data.get("size"),
        "weight": data.get("weight"),
        "version": data.get("version"),
        "nonce": data.get("nonce"),
        "difficulty": data.get("difficulty"),
        "merkle_root": data.get("merkle_root"),
        "previousblockhash": data.get("previousblockhash"),
        "mediantime": data.get("mediantime"),
        "source": f"https://mempool.space/block/{data.get('id') or key}",
    }


def crypto_btc_mempool_fee_estimate(
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estimativa de taxa da mempool BTC (mempool.space, sem chave).

    Devolve as taxas recomendadas em sat/vB (mais rápida, meia hora, uma
    hora, económica e mínima) e a mais rápida como sugestão padrão.
    """
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_MEMPOOL}/v1/fees/recommended", _MEMPOOL_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"found": False}
    return {
        "found": True,
        "fastest_fee": data.get("fastestFee"),
        "half_hour_fee": data.get("halfHourFee"),
        "hour_fee": data.get("hourFee"),
        "economy_fee": data.get("economyFee"),
        "minimum_fee": data.get("minimumFee"),
        "suggested_fee_sat_per_vbyte": data.get("fastestFee"),
        "unit": "sat/vB",
        "source": "https://mempool.space/api/v1/fees/recommended",
    }


def crypto_btc_address_cluster_hint(
    address: str,
    transactions: list[dict[str, Any]] | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Indica cluster por heurística de endereço de troco (transações públicas).

    Nas transações em que o endereço gasta, uma saída é candidata a troco
    quando aparece uma única vez no conjunto, não é um valor redondo e é
    menor que o total de entrada. É uma heurística — não prova controlo
    comum. Aceita transações já obtidas ou busca a primeira página.
    """
    value = _require_text(address, "address")
    if not _btc_valid(value)["valid"]:
        raise ValidationError("endereço Bitcoin inválido")
    fetch = _resolve_fetcher(fetcher)
    if transactions is None:
        txs = _btc_txs(value, fetch)
    else:
        txs = [_simplify_btc_tx(tx) for tx in _validate_tx_list(transactions)]
    seen: dict[str, int] = {}
    for tx in txs:
        for out in tx["outputs"]:
            if out["address"]:
                seen[out["address"]] = seen.get(out["address"], 0) + 1
    candidates: list[dict[str, Any]] = []
    for tx in txs:
        if not any(vin["address"] == value for vin in tx["inputs"]):
            continue
        total_in = sum(vin["value_sats"] for vin in tx["inputs"] if isinstance(vin["value_sats"], int))
        for out in tx["outputs"]:
            other = out["address"]
            amount = out["value_sats"]
            if not other or other == value or not isinstance(amount, int):
                continue
            reasons: list[str] = []
            if seen.get(other, 0) == 1:
                reasons.append("aparece uma única vez")
            if amount % 1000 != 0:
                reasons.append("valor não redondo")
            if total_in and amount < total_in:
                reasons.append("menor que o total de entrada")
            if len(reasons) >= 2:
                candidates.append({
                    "address": other,
                    "txid": tx["txid"],
                    "value_sats": amount,
                    "reasons": reasons,
                })
    cluster = sorted({item["address"] for item in candidates})
    return {
        "address": value,
        "change_candidates": candidates,
        "cluster_addresses": cluster,
        "cluster_size": len(cluster),
        "tx_count": len(txs),
        "heuristic": "endereço de troco (saída única, valor não redondo, menor que a entrada)",
        "note": "Heurística: não prova controlo comum entre os endereços.",
    }


def crypto_btc_dust_tx_detect(
    address: str,
    transactions: list[dict[str, Any]] | None = None,
    dust_sats: int = _DUST_DEFAULT_SATS,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detecta transações de poeira envolvendo um endereço BTC.

    Poeira é uma saída de valor igual ou inferior a ``dust_sats`` (546 por
    omissão). Conta poeira recebida e enviada pelo endereço. Aceita
    transações já obtidas ou busca a primeira página.
    """
    value = _require_text(address, "address")
    if not _btc_valid(value)["valid"]:
        raise ValidationError("endereço Bitcoin inválido")
    if isinstance(dust_sats, bool) or not isinstance(dust_sats, int) or not 1 <= dust_sats <= 100_000:
        raise ValidationError("dust_sats deve ser um inteiro entre 1 e 100000")
    fetch = _resolve_fetcher(fetcher)
    if transactions is None:
        txs = _btc_txs(value, fetch)
    else:
        txs = [_simplify_btc_tx(tx) for tx in _validate_tx_list(transactions)]
    received: list[dict[str, Any]] = []
    sent: list[dict[str, Any]] = []
    for tx in txs:
        for out in tx["outputs"]:
            if out["address"] == value and isinstance(out["value_sats"], int) and out["value_sats"] <= dust_sats:
                received.append({"txid": tx["txid"], "value_sats": out["value_sats"], "block_time": tx["block_time"]})
        for vin in tx["inputs"]:
            if vin["address"] == value and isinstance(vin["value_sats"], int) and vin["value_sats"] <= dust_sats:
                sent.append({"txid": tx["txid"], "value_sats": vin["value_sats"], "block_time": tx["block_time"]})
    return {
        "address": value,
        "dust_sats": dust_sats,
        "dust_received": received,
        "dust_sent": sent,
        "dust_received_count": len(received),
        "dust_sent_count": len(sent),
        "found": bool(received or sent),
        "tx_count": len(txs),
    }


def crypto_btc_mixing_pattern_signals(
    transactions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Sinais de padrão de mistura em transações BTC (offline, transações públicas).

    Analisa uma lista de transações já obtidas e conta sinais típicos de
    CoinJoin/mistura: muitas saídas de valor igual, muitas entradas e
    saídas, valores redondos e estrutura de "peel chain" (1 entrada,
    2 saídas). Devolve um score e um nível (``nenhum``, ``baixo``,
    ``moderado`` ou ``alto``). São sinais, não prova de mistura.
    """
    txs = _validate_tx_list(transactions)
    details: list[dict[str, Any]] = []
    equal_output_txs = 0
    many_input_txs = 0
    many_output_txs = 0
    round_amount_txs = 0
    peel_chain_txs = 0
    for raw in txs:
        tx = _simplify_btc_tx(raw)
        inputs = tx["inputs"]
        outputs = tx["outputs"]
        out_values = [out["value_sats"] for out in outputs if isinstance(out["value_sats"], int)]
        signals: list[str] = []
        if out_values:
            counts: dict[int, int] = {}
            for amount in out_values:
                counts[amount] = counts.get(amount, 0) + 1
            if max(counts.values()) >= 3:
                signals.append("saídas_iguais")
                equal_output_txs += 1
            if out_values and all(amount % 100_000 == 0 for amount in out_values):
                signals.append("valores_redondos")
                round_amount_txs += 1
        if len(inputs) >= 5:
            signals.append("muitas_entradas")
            many_input_txs += 1
        if len(outputs) >= 5:
            signals.append("muitas_saídas")
            many_output_txs += 1
        if len(inputs) == 1 and len(outputs) == 2:
            signals.append("peel_chain")
            peel_chain_txs += 1
        if signals:
            details.append({"txid": tx["txid"], "signals": signals})
    score = equal_output_txs * 2 + many_input_txs + many_output_txs + round_amount_txs + peel_chain_txs
    if score == 0:
        level = "nenhum"
    elif score <= 2:
        level = "baixo"
    elif score <= 4:
        level = "moderado"
    else:
        level = "alto"
    return {
        "tx_count": len(txs),
        "signals": {
            "equal_output_txs": equal_output_txs,
            "many_input_txs": many_input_txs,
            "many_output_txs": many_output_txs,
            "round_amount_txs": round_amount_txs,
            "peel_chain_txs": peel_chain_txs,
        },
        "score": score,
        "level": level,
        "details": details,
        "note": "Sinais heurísticos: não provam uso de misturador.",
    }


# ---------------------------------------------------------------------------
# Ethereum — Blockscout
# ---------------------------------------------------------------------------


def _eth_tx_simplify(item: dict[str, Any]) -> dict[str, Any]:
    """Resume uma transação do Blockscout (from/to, valor, gás, estado)."""
    sender = item.get("from") or {}
    recipient = item.get("to") or {}
    return {
        "hash": item.get("hash"),
        "from": sender.get("hash") if isinstance(sender, dict) else sender,
        "to": recipient.get("hash") if isinstance(recipient, dict) else recipient,
        "value_wei": item.get("value"),
        "status": item.get("status"),
        "timestamp": item.get("timestamp"),
        "block_number": item.get("block_number"),
        "gas_used": item.get("gas_used"),
        "gas_limit": item.get("gas_limit"),
        "gas_price": item.get("gas_price"),
        "fee": item.get("fee"),
    }


def _require_eth_address(address: str) -> str:
    value = _require_text(address, "address")
    if not _eth_valid(value):
        raise ValidationError("endereço Ethereum inválido (0x + 40 hex)")
    return value


def crypto_eth_tx_info(
    tx_hash: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhes de uma transação ETH (Blockscout público, sem chave)."""
    value = _require_text(tx_hash, "tx_hash").lower()
    if not _ETH_TX_RE.match(value):
        raise ValidationError("tx_hash deve ser 0x + 64 hex")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_BLOCKSCOUT}/transactions/{value}", _BLOCKSCOUT_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"hash": value, "found": False}
    out = _eth_tx_simplify(data)
    out["found"] = True
    out["method"] = data.get("method")
    out["transaction_types"] = data.get("transaction_types")
    out["source"] = f"https://eth.blockscout.com/tx/{value}"
    return out


def crypto_eth_address_tx_list(
    address: str,
    limit: int = 25,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista transações de um endereço ETH (Blockscout público, sem chave)."""
    value = _require_eth_address(address)
    limit = _validate_limit(limit)
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(
        f"{_BLOCKSCOUT}/addresses/{value}/transactions?page_size={limit}",
        _BLOCKSCOUT_HOST, fetch,
    )
    items: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in data.get("items") or []:
            if isinstance(item, dict):
                items.append(_eth_tx_simplify(item))
    return {
        "address": value,
        "transactions": items,
        "tx_count": len(items),
        "source": f"https://eth.blockscout.com/address/{value}",
    }


def crypto_eth_address_token_list(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista tokens ERC-20 de um endereço ETH (Blockscout público, sem chave)."""
    value = _require_eth_address(address)
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_BLOCKSCOUT}/addresses/{value}/token-balances", _BLOCKSCOUT_HOST, fetch)
    tokens: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            token = item.get("token") or {}
            tokens.append({
                "contract": token.get("address"),
                "symbol": token.get("symbol"),
                "name": token.get("name"),
                "decimals": token.get("decimals"),
                "type": token.get("type"),
                "balance": item.get("value"),
                "token_id": item.get("token_id"),
            })
    return {"address": value, "tokens": tokens, "token_count": len(tokens),
            "source": f"https://eth.blockscout.com/address/{value}"}


def crypto_eth_address_nft_list(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista NFTs de um endereço ETH (Blockscout público, sem chave)."""
    value = _require_eth_address(address)
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_BLOCKSCOUT}/addresses/{value}/nft-tokens", _BLOCKSCOUT_HOST, fetch)
    nfts: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in data.get("items") or []:
            if not isinstance(item, dict):
                continue
            token = item.get("token") or {}
            nfts.append({
                "contract": token.get("address"),
                "token_id": item.get("id"),
                "name": token.get("name"),
                "symbol": token.get("symbol"),
                "type": token.get("type"),
                "metadata": item.get("metadata"),
            })
    return {"address": value, "nfts": nfts, "nft_count": len(nfts),
            "source": f"https://eth.blockscout.com/address/{value}"}


def crypto_eth_contract_verify_status(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Verifica se um contrato ETH tem fonte verificada (Blockscout, sem chave).

    O Blockscout devolve 404 quando o contrato não tem fonte verificada.
    """
    value = _require_eth_address(address)
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_BLOCKSCOUT}/smart-contracts/{value}", _BLOCKSCOUT_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"address": value, "verified": False, "is_contract": False}
    return {
        "address": value,
        "verified": bool(data.get("is_verified") or data.get("source_code")),
        "is_contract": True,
        "name": data.get("name"),
        "compiler_version": data.get("compiler_version"),
        "language": data.get("language"),
        "source": f"https://eth.blockscout.com/address/{value}",
    }


def crypto_eth_contract_source_extract(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Extrai fonte verificada pública de um contrato ETH (Blockscout, sem chave).

    Devolve o código-fonte, a ABI (quando presente), o compilador e as
    opções de otimização. Contrato sem fonte verificada devolve ``found``
    falso.
    """
    value = _require_eth_address(address)
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_BLOCKSCOUT}/smart-contracts/{value}", _BLOCKSCOUT_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"address": value, "found": False}
    abi = data.get("abi")
    if isinstance(abi, str):
        try:
            abi = json.loads(abi)
        except json.JSONDecodeError:
            pass
    return {
        "address": value,
        "found": True,
        "name": data.get("name"),
        "source_code": data.get("source_code"),
        "abi": abi,
        "compiler_version": data.get("compiler_version"),
        "optimization_enabled": data.get("optimization_enabled"),
        "optimization_runs": data.get("optimization_runs"),
        "language": data.get("language"),
        "source": f"https://eth.blockscout.com/address/{value}",
    }


def crypto_eth_gas_profile_tx(
    tx_hash: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Perfil de gás de uma transação ETH (Blockscout público, sem chave).

    Devolve gás usado/limite, preço do gás, taxa total e o tipo da
    transação, com a percentagem do limite que foi usada.
    """
    value = _require_text(tx_hash, "tx_hash").lower()
    if not _ETH_TX_RE.match(value):
        raise ValidationError("tx_hash deve ser 0x + 64 hex")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(f"{_BLOCKSCOUT}/transactions/{value}", _BLOCKSCOUT_HOST, fetch)
    if data is None or not isinstance(data, dict):
        return {"hash": value, "found": False}
    gas_used = _num(data.get("gas_used"))
    gas_limit = _num(data.get("gas_limit"))
    gas_price = _num(data.get("gas_price"))
    fee = data.get("fee") or {}
    fee_value = fee.get("value") if isinstance(fee, dict) else data.get("fee")
    return {
        "hash": value,
        "found": True,
        "gas_used": gas_used,
        "gas_limit": gas_limit,
        "gas_price_wei": gas_price,
        "gas_price_gwei": (gas_price / 10**9) if isinstance(gas_price, (int, float)) else None,
        "fee_wei": _num(fee_value),
        "gas_used_pct": round(gas_used / gas_limit * 100, 2) if gas_used and gas_limit else None,
        "type": data.get("type"),
        "status": data.get("status"),
        "source": f"https://eth.blockscout.com/tx/{value}",
    }


def crypto_eth_internal_tx_list(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista transações internas de um endereço ETH (Blockscout, sem chave).

    Transações internas são chamadas entre contratos (ex. ``CALL``) que
    não aparecem como transações normais na cadeia.
    """
    value = _require_eth_address(address)
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(
        f"{_BLOCKSCOUT}/addresses/{value}/internal-transactions", _BLOCKSCOUT_HOST, fetch
    )
    items: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in data.get("items") or []:
            if not isinstance(item, dict):
                continue
            sender = item.get("from") or {}
            recipient = item.get("to") or {}
            items.append({
                "from": sender.get("hash") if isinstance(sender, dict) else sender,
                "to": recipient.get("hash") if isinstance(recipient, dict) else recipient,
                "value_wei": item.get("value"),
                "block_number": item.get("block_number"),
                "timestamp": item.get("timestamp"),
                "type": item.get("type"),
                "transaction_hash": item.get("transaction_hash"),
                "success": item.get("success"),
            })
    return {"address": value, "internal_transactions": items,
            "internal_tx_count": len(items),
            "source": f"https://eth.blockscout.com/address/{value}"}


def crypto_eth_address_first_tx(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Primeira transação conhecida de um endereço ETH (Blockscout, sem chave).

    O Blockscout lista da mais recente para a mais antiga; esta função
    pagina (teto de 10 páginas) até à última página e devolve o item mais
    antigo. Sem transações, devolve ``found`` falso.
    """
    value = _require_eth_address(address)
    fetch = _resolve_fetcher(fetcher)
    url = f"{_BLOCKSCOUT}/addresses/{value}/transactions?page_size=25"
    last_items: list[dict[str, Any]] = []
    for _ in range(10):
        data = _request_json(url, _BLOCKSCOUT_HOST, fetch)
        if data is None or not isinstance(data, dict):
            break
        items = [item for item in data.get("items") or [] if isinstance(item, dict)]
        if not items:
            break
        last_items = items
        nxt = data.get("next_page_params")
        if not isinstance(nxt, dict) or not nxt:
            break
        params = "&".join(
            f"{key}={quote(str(item))}" for key, item in nxt.items() if item is not None
        )
        url = f"{_BLOCKSCOUT}/addresses/{value}/transactions?page_size=25&{params}"
    if not last_items:
        return {"address": value, "found": False}
    first = _eth_tx_simplify(last_items[-1])
    first["found"] = True
    first["source"] = f"https://eth.blockscout.com/tx/{first['hash']}"
    first["address"] = value
    return first


# ---------------------------------------------------------------------------
# Solana, Tron, BNB Chain, Polygon, Litecoin, Dogecoin, XRPL, Cardano
# ---------------------------------------------------------------------------


def _rpc_post(url: str, hosts: tuple[str, ...], fetcher: Callable[..., FetchResult], payload: dict[str, Any]) -> Any | None:
    """POST JSON-RPC e devolve o campo ``result`` (None para erro/404)."""
    body = json.dumps(payload).encode("utf-8")
    data = _request_json(url, hosts, fetcher, method="POST", body=body)
    if data is None or not isinstance(data, dict):
        return None
    if "error" in data and data["error"] is not None:
        raise NetworkError(f"a fonte respondeu erro JSON-RPC: {data['error']}")
    return data.get("result")


def crypto_solana_address_valid(address: str) -> dict[str, Any]:
    """Valida endereço Solana por Base58 e comprimento (offline).

    Um endereço Solana válido decodifica para 32 bytes. Não levanta
    exceção para endereço malformado; só para entrada que não é texto.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "length": len(value)}
    if not 32 <= len(value) <= 44:
        return result
    try:
        decoded = _base58_decode(value)
    except ValidationError:
        return result
    if len(decoded) != 32:
        return result
    result["valid"] = True
    return result


def crypto_solana_address_info(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saldo e estatísticas de um endereço Solana (API pública Solana).

    Usa JSON-RPC público (``getBalance`` e ``getSignaturesForAddress``).
    """
    value = _require_text(address, "address")
    if not crypto_solana_address_valid(value)["valid"]:
        raise ValidationError("endereço Solana inválido")
    fetch = _resolve_fetcher(fetcher)
    balance = _rpc_post(
        _SOLANA_URL, _SOLANA_HOST, fetch,
        {"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [value]},
    )
    signatures = _rpc_post(
        _SOLANA_URL, _SOLANA_HOST, fetch,
        {"jsonrpc": "2.0", "id": 2, "method": "getSignaturesForAddress",
         "params": [value, {"limit": 10}]},
    )
    lamports = None
    if isinstance(balance, dict):
        lamports = balance.get("value")
    recent: list[dict[str, Any]] = []
    if isinstance(signatures, list):
        for item in signatures:
            if isinstance(item, dict):
                recent.append({
                    "signature": item.get("signature"),
                    "slot": item.get("slot"),
                    "block_time": item.get("blockTime"),
                    "err": item.get("err"),
                })
    return {
        "address": value,
        "found": True,
        "balance_lamports": lamports,
        "balance_sol": (lamports / 10**9) if isinstance(lamports, (int, float)) else None,
        "recent_signatures": recent,
        "signature_count": len(recent),
        "source": f"https://explorer.solana.com/address/{value}",
    }


def crypto_solana_tx_info(
    signature: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhes de uma transação Solana (API pública Solana).

    A assinatura é Base58 de 64 bytes. Sem transação correspondente,
    devolve ``found`` falso.
    """
    value = _require_text(signature, "signature")
    try:
        decoded = _base58_decode(value)
    except ValidationError as exc:
        raise ValidationError("assinatura Solana inválida (Base58)") from exc
    if len(decoded) != 64:
        raise ValidationError("assinatura Solana deve decodificar para 64 bytes")
    fetch = _resolve_fetcher(fetcher)
    result = _rpc_post(
        _SOLANA_URL, _SOLANA_HOST, fetch,
        {"jsonrpc": "2.0", "id": 1, "method": "getTransaction",
         "params": [value, {"encoding": "json", "maxSupportedTransactionVersion": 0}]},
    )
    if result is None:
        return {"signature": value, "found": False}
    meta = result.get("meta") or {}
    return {
        "signature": value,
        "found": True,
        "slot": result.get("slot"),
        "block_time": result.get("blockTime"),
        "fee_lamports": meta.get("fee"),
        "success": meta.get("err") is None,
        "error": meta.get("err"),
        "source": f"https://explorer.solana.com/tx/{value}",
    }


def crypto_tron_address_valid(address: str) -> dict[str, Any]:
    """Valida endereço Tron por prefixo e checksum (offline).

    Um endereço Tron começa por ``T`` e é Base58Check com byte de versão
    ``0x41``. Não levanta exceção para endereço malformado.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "format": None}
    if not value.startswith("T"):
        return result
    try:
        payload = _base58check_decode(value)
    except ValidationError:
        return result
    if len(payload) != 21 or payload[0] != 0x41:
        return result
    result.update(valid=True, format="base58check")
    return result


def crypto_tron_address_info(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saldo e transações de um endereço Tron (TronGrid pública, sem chave)."""
    value = _require_text(address, "address")
    if not crypto_tron_address_valid(value)["valid"]:
        raise ValidationError("endereço Tron inválido")
    fetch = _resolve_fetcher(fetcher)
    account = _request_json(f"{_TRONGRID}/accounts/{value}", _TRONGRID_HOST, fetch)
    txs_data = _request_json(
        f"{_TRONGRID}/accounts/{value}/transactions?limit=20&only_confirmed=true",
        _TRONGRID_HOST, fetch,
    )
    info: dict[str, Any] = {}
    if isinstance(account, dict):
        entries = account.get("data") or []
        if entries and isinstance(entries[0], dict):
            info = entries[0]
    balance_sun = info.get("balance")
    transactions: list[dict[str, Any]] = []
    if isinstance(txs_data, dict):
        for item in txs_data.get("data") or []:
            if isinstance(item, dict):
                transactions.append({
                    "tx_id": item.get("txID"),
                    "block_number": item.get("blockNumber"),
                    "block_timestamp": item.get("block_timestamp"),
                    "raw_data": item.get("raw_data"),
                })
    if not info and not transactions:
        return {"address": value, "found": False}
    return {
        "address": value,
        "found": True,
        "balance_sun": balance_sun,
        "balance_trx": (balance_sun / 10**6) if isinstance(balance_sun, (int, float)) else None,
        "create_time": info.get("create_time"),
        "transactions": transactions,
        "tx_count": len(transactions),
        "source": f"https://tronscan.org/#/address/{value}",
    }


def _evm_scan_info(base: str, hosts: tuple[str, ...], address: str, coin: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Saldo e transações via API pública de explorador EVM (BscScan/PolygonScan)."""
    balance_data = _request_json(
        f"{base}?module=account&action=balance&address={address}&tag=latest",
        hosts, fetcher, not_found=(),
    )
    tx_data = _request_json(
        f"{base}?module=account&action=txlist&address={address}&startblock=0"
        f"&endblock=99999999&page=1&offset=10&sort=desc",
        hosts, fetcher, not_found=(),
    )
    balance_wei = None
    if isinstance(balance_data, dict):
        balance_wei = _num(balance_data.get("result"))
    transactions: list[dict[str, Any]] = []
    if isinstance(tx_data, dict) and isinstance(tx_data.get("result"), list):
        for item in tx_data["result"]:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "hash": item.get("hash"),
                "from": item.get("from"),
                "to": item.get("to"),
                "value_wei": item.get("value"),
                "block_number": item.get("blockNumber"),
                "timestamp": item.get("timeStamp"),
                "is_error": item.get("isError"),
            })
    return {
        "address": address,
        "coin": coin,
        "found": balance_wei is not None or bool(transactions),
        "balance_wei": balance_wei,
        "balance": (balance_wei / 10**18) if isinstance(balance_wei, (int, float)) else None,
        "transactions": transactions,
        "tx_count": len(transactions),
        "source": f"https://bscscan.com/address/{address}" if coin == "bnb" else f"https://polygonscan.com/address/{address}",
    }


def crypto_bnb_address_info(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saldo e transações de um endereço na BNB Chain (BscScan pública, sem chave)."""
    value = _require_eth_address(address)
    return _evm_scan_info(_BSCSCAN, _BSCSCAN_HOST, value, "bnb", _resolve_fetcher(fetcher))


def crypto_polygon_address_info(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saldo e transações de um endereço na Polygon (PolygonScan pública, sem chave)."""
    value = _require_eth_address(address)
    return _evm_scan_info(_POLYGONSCAN, _POLYGONSCAN_HOST, value, "polygon", _resolve_fetcher(fetcher))


def _blockchair_address_info(coin: str, address: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Saldo e transações via Blockchair (API pública, sem chave)."""
    data = _request_json(f"{_BLOCKCHAIR}/{coin}/dashboards/address/{address}", _BLOCKCHAIR_HOST, fetcher)
    if data is None or not isinstance(data, dict):
        return {"address": address, "coin": coin, "found": False}
    entry = (data.get("data") or {}).get(address) or {}
    info = entry.get("address") or {}
    hashes = entry.get("transactions") or []
    return {
        "address": address,
        "coin": coin,
        "found": bool(info),
        "balance": info.get("balance"),
        "balance_usd": info.get("balance_usd"),
        "received": info.get("received"),
        "spent": info.get("spent"),
        "transaction_count": info.get("transaction_count"),
        "unconfirmed_transaction_count": info.get("unconfirmed_transaction_count"),
        "transactions": list(hashes) if isinstance(hashes, list) else [],
        "source": f"https://blockchair.com/{coin}/address/{address}",
    }


def crypto_litecoin_address_info(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saldo e transações de um endereço Litecoin (Blockchair pública, sem chave)."""
    value = _require_text(address, "address")
    checked = _ltc_doge_valid(value)
    if not checked["valid"] or checked["coin"] != "litecoin":
        raise ValidationError("endereço Litecoin inválido")
    return _blockchair_address_info("litecoin", value, _resolve_fetcher(fetcher))


def crypto_dogecoin_address_info(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saldo e transações de um endereço Dogecoin (Blockchair pública, sem chave)."""
    value = _require_text(address, "address")
    checked = _ltc_doge_valid(value)
    if not checked["valid"] or checked["coin"] != "dogecoin":
        raise ValidationError("endereço Dogecoin inválido")
    return _blockchair_address_info("dogecoin", value, _resolve_fetcher(fetcher))


def _ripple_base58check_decode(value: str) -> bytes:
    """Decodifica Base58Check com o alfabeto do XRP Ledger (checksum duplo SHA-256)."""
    if not value or any(char not in _RIPPLE_B58_MAP for char in value):
        raise ValidationError("cadeia Base58 do Ripple inválida")
    number = 0
    for char in value:
        number = number * 58 + _RIPPLE_B58_MAP[char]
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(value) - len(value.lstrip("r"))
    decoded = b"\x00" * leading + raw
    if len(decoded) < 5:
        raise ValidationError("endereço Base58Check curto demais")
    payload, checksum = decoded[:-4], decoded[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise ValidationError("checksum Base58Check inválido")
    return payload


def crypto_ripple_address_valid(address: str) -> dict[str, Any]:
    """Valida endereço Ripple por Base58 e checksum (offline).

    Um endereço XRP começa por ``r`` e é Base58Check com byte de versão
    ``0x00`` no alfabeto próprio do XRP Ledger. Não levanta exceção para
    endereço malformado.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "format": None}
    if not value.startswith("r"):
        return result
    try:
        payload = _ripple_base58check_decode(value)
    except ValidationError:
        return result
    if len(payload) != 21 or payload[0] != 0x00:
        return result
    result.update(valid=True, format="base58check")
    return result


def crypto_ripple_address_info(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saldo e transações de um endereço Ripple (API pública XRPL).

    Usa JSON-RPC público (``account_info`` e ``account_tx``).
    """
    value = _require_text(address, "address")
    if not crypto_ripple_address_valid(value)["valid"]:
        raise ValidationError("endereço Ripple inválido")
    fetch = _resolve_fetcher(fetcher)
    info = _rpc_post(
        _XRPL_URL, _XRPL_HOST, fetch,
        {"method": "account_info",
         "params": [{"account": value, "ledger_index": "validated"}]},
    )
    txs = _rpc_post(
        _XRPL_URL, _XRPL_HOST, fetch,
        {"method": "account_tx",
         "params": [{"account": value, "limit": 10, "ledger_index": "validated"}]},
    )
    account_data: dict[str, Any] = {}
    if isinstance(info, dict):
        account_data = info.get("account_data") or {}
    balance_drops = _num(account_data.get("Balance"))
    transactions: list[dict[str, Any]] = []
    if isinstance(txs, dict):
        for item in txs.get("transactions") or []:
            if not isinstance(item, dict):
                continue
            tx = item.get("tx") or {}
            tx_json = item.get("tx_json") or tx
            raw_date = tx_json.get("date")
            iso = None
            if isinstance(raw_date, (int, float)):
                iso = _iso(raw_date + 946684800)  # época Ripple: 2000-01-01
            transactions.append({
                "hash": tx_json.get("hash"),
                "account": tx_json.get("Account"),
                "destination": tx_json.get("Destination"),
                "amount": tx_json.get("Amount"),
                "transaction_type": tx_json.get("TransactionType"),
                "date": iso,
                "ledger_index": item.get("ledger_index"),
            })
    if not account_data and not transactions:
        return {"address": value, "found": False}
    return {
        "address": value,
        "found": True,
        "balance_drops": balance_drops,
        "balance_xrp": (balance_drops / 10**6) if isinstance(balance_drops, (int, float)) else None,
        "account_flags": account_data.get("Flags"),
        "transactions": transactions,
        "tx_count": len(transactions),
        "source": f"https://xrpscan.com/account/{value}",
    }


def crypto_cardano_address_valid(address: str) -> dict[str, Any]:
    """Valida endereço Cardano por Bech32 (offline).

    Aceita endereços Shelley ``addr1...`` (mainnet) e ``addr_test1...``
    (testnet). O payload decodificado tem 29 ou 58 bytes. Não levanta
    exceção para endereço malformado.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "format": None, "network": None}
    decoded = _bech32_payload(value)
    if decoded is None:
        return result
    hrp, payload = decoded
    if hrp not in ("addr", "addr_test") or len(payload) not in (29, 58):
        return result
    result.update(valid=True, format="bech32",
                  network="mainnet" if hrp == "addr" else "testnet")
    return result


def crypto_cardano_address_info(
    address: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Saldo e transações de um endereço Cardano (Koios pública, sem chave)."""
    value = _require_text(address, "address")
    if not crypto_cardano_address_valid(value)["valid"]:
        raise ValidationError("endereço Cardano inválido")
    fetch = _resolve_fetcher(fetcher)
    info = _request_json(f"{_KOIOS}/address_info?_address={quote(value, safe='')}", _KOIOS_HOST, fetch)
    txs = _request_json(
        f"{_KOIOS}/address_txs?_address={quote(value, safe='')}&_limit=10",
        _KOIOS_HOST, fetch,
    )
    entry: dict[str, Any] = {}
    if isinstance(info, list) and info and isinstance(info[0], dict):
        entry = info[0]
    hashes: list[str] = []
    if isinstance(txs, list):
        hashes = [item.get("tx_hash") for item in txs if isinstance(item, dict) and item.get("tx_hash")]
    if not entry and not hashes:
        return {"address": value, "found": False}
    balance_lovelace = _num(entry.get("balance"))
    return {
        "address": value,
        "found": True,
        "balance_lovelace": balance_lovelace,
        "balance_ada": (balance_lovelace / 10**6) if isinstance(balance_lovelace, (int, float)) else None,
        "tx_count": entry.get("tx_count"),
        "transactions": hashes,
        "source": f"https://cardanoscan.io/address/{value}",
    }


# ---------------------------------------------------------------------------
# Monero, Zcash, Bitcoin Cash e análise offline/local
# ---------------------------------------------------------------------------


def crypto_xmr_address_format_classify(address: str) -> dict[str, Any]:
    """Classifica formato de endereço Monero entre padrão, integrado e subendereço.

    Decodifica o Base58 em blocos e valida o checksum Keccak-256. O
    formato vem do byte de prefixo: ``0x12`` padrão, ``0x13`` integrado
    (com payment id) e ``0x2A`` subendereço. Não levanta exceção para
    endereço malformado; só para entrada que não é texto.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "format": None, "has_payment_id": False}
    try:
        decoded = _xmr_base58_decode(value)
    except ValidationError:
        return result
    if len(decoded) not in (69, 77):
        return result
    payload, checksum = decoded[:-4], decoded[-4:]
    if keccak_256(payload)[:4] != checksum:
        return result
    prefix = payload[0]
    if prefix not in _XMR_PREFIXES:
        return result
    if len(decoded) != (77 if prefix == 0x13 else 69):
        return result
    result.update(valid=True, format=_XMR_PREFIXES[prefix],
                  has_payment_id=prefix == 0x13)
    return result


def crypto_zcash_address_valid(address: str) -> dict[str, Any]:
    """Valida endereço Zcash transparente e blindado (offline).

    Transparente: ``t1``/``t3`` (Base58Check com versão de 2 bytes).
    Blindado (Sapling): ``zs1`` (Bech32 com payload de 43 bytes). Não
    levanta exceção para endereço malformado.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "format": None}
    if value.startswith(("t1", "t3")):
        try:
            payload = _base58check_decode(value)
        except ValidationError:
            return result
        if len(payload) != 22:
            return result
        versions = {b"\x1c\xb8": "transparent-p2pkh", b"\x1c\xbd": "transparent-p2sh"}
        fmt = versions.get(payload[:2])
        if fmt is None:
            return result
        result.update(valid=True, format=fmt)
        return result
    if value.startswith("zs1"):
        decoded = _bech32_payload(value)
        if decoded is None:
            return result
        hrp, payload = decoded
        if hrp != "zs" or len(payload) != 43:
            return result
        result.update(valid=True, format="sapling")
        return result
    return result


def crypto_bitcoin_cash_address_valid(address: str) -> dict[str, Any]:
    """Valida endereço Bitcoin Cash nos formatos legacy e cashaddr (offline).

    Legacy é Base58Check igual ao do Bitcoin (``p2pkh``/``p2sh``).
    CashAddr (``bitcoincash:...`` ou sem prefixo) usa o alfabeto Bech32
    com checksum de 8 caracteres. Não levanta exceção para malformado.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "format": None}
    if ":" in value or value.lower().startswith(("q", "p")) and all(
        char in _BECH32_ALPHABET for char in value.lower()
    ) and len(value) >= 34:
        decoded = _cashaddr_decode(value)
        if decoded is not None:
            prefix, version, _payload = decoded
            kind = "p2pkh" if (version >> 3) == 0 else ("p2sh" if (version >> 3) == 1 else "outro")
            result.update(valid=True, format=f"cashaddr-{kind}",
                          network="mainnet" if prefix == "bitcoincash" else "testnet")
            return result
    btc = _btc_valid(value)
    if btc["valid"] and btc["format"] in ("p2pkh", "p2sh"):
        result.update(valid=True, format=f"legacy-{btc['format']}")
        return result
    return result


def _normalize_local_entries(local_list: Any, *, name: str) -> list[dict[str, Any]]:
    """Normaliza uma lista local: strings viram ``{address}``; dicts passam."""
    if not isinstance(local_list, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista")
    if len(local_list) > _MAX_ITEMS:
        raise ValidationError(f"{name} excede {_MAX_ITEMS} entradas")
    entries: list[dict[str, Any]] = []
    for item in local_list:
        if isinstance(item, str):
            entries.append({"address": item})
        elif isinstance(item, dict):
            entries.append(item)
        else:
            raise ValidationError(f"{name} deve conter strings ou dicionários")
    return entries


def _addresses_equal(left: str, right: str) -> bool:
    """Compara endereços: exata, ou sem case para endereços 0x."""
    if left == right:
        return True
    if left.lower().startswith("0x") and right.lower().startswith("0x"):
        return left.lower() == right.lower()
    return False


def crypto_address_reuse_detect(address: str, sources: list[Any]) -> dict[str, Any]:
    """Detecta reuso do mesmo endereço em várias fontes públicas (offline).

    ``sources`` é uma lista de strings (texto onde procurar) ou de dicts
    com ``source`` e ``content`` (texto) ou ``addresses`` (lista). Conta
    as ocorrências por fonte. Não faz nenhuma requisição.
    """
    value = _require_text(address, "address")
    if not isinstance(sources, (list, tuple)):
        raise ValidationError("sources deve ser uma lista")
    if len(sources) > _MAX_ITEMS:
        raise ValidationError("sources excede 1000 fontes")
    found_sources: list[dict[str, Any]] = []
    total = 0
    for index, item in enumerate(sources):
        if isinstance(item, str):
            source, content, addresses = f"fonte_{index + 1}", item, None
        elif isinstance(item, dict):
            source = str(item.get("source") or f"fonte_{index + 1}")
            content = item.get("content")
            addresses = item.get("addresses")
        else:
            raise ValidationError("cada fonte deve ser string ou dicionário")
        matches = 0
        if isinstance(addresses, (list, tuple)):
            matches = sum(1 for entry in addresses if isinstance(entry, str) and _addresses_equal(entry, value))
        elif isinstance(content, str):
            matches = content.count(value)
        if matches:
            found_sources.append({"source": source, "matches": matches})
            total += matches
    return {
        "address": value,
        "found": bool(found_sources),
        "source_count": len(found_sources),
        "total_matches": total,
        "sources": found_sources,
    }


def crypto_address_mention_search_urls(address: str) -> dict[str, str]:
    """Monta URLs de busca pública de um endereço cripto.

    Só monta as URLs — não faz nenhuma requisição. Cobre exploradores
    (mempool.space, Blockchair) e buscadores genéricos.
    """
    value = _require_text(address, "address")
    if len(value) > 128:
        raise ValidationError("address excede 128 caracteres")
    encoded = quote(value, safe="")
    return {
        "mempool_space": f"https://mempool.space/address/{encoded}",
        "blockchair": f"https://blockchair.com/search?q={encoded}",
        "google": f"https://www.google.com/search?q=%22{encoded}%22",
        "bing": f"https://www.bing.com/search?q=%22{encoded}%22",
        "duckduckgo": f"https://duckduckgo.com/?q=%22{encoded}%22",
    }


def crypto_ransomware_address_match_local(
    address: str,
    local_list: list[Any],
) -> dict[str, Any]:
    """Casa endereço com lista local de endereços de ransomware.

    A lista é fornecida pelo operador (strings ou dicts com ``address``,
    ``family`` e ``source``). Não baixa nem embute nenhuma lista externa.
    """
    value = _require_text(address, "address")
    entries = _normalize_local_entries(local_list, name="local_list")
    for entry in entries:
        candidate = entry.get("address")
        if isinstance(candidate, str) and _addresses_equal(candidate.strip(), value):
            return {
                "address": value,
                "matched": True,
                "family": entry.get("family"),
                "source": entry.get("source"),
                "entry": entry,
            }
    return {"address": value, "matched": False, "family": None, "source": None}


def crypto_sanctioned_address_match_local(
    address: str,
    local_list: list[Any],
) -> dict[str, Any]:
    """Casa endereço com lista local de endereços sancionados.

    A lista é fornecida pelo operador (strings ou dicts com ``address``,
    ``program``/``list`` e ``source``, ex. OFAC). Não baixa nem embute
    nenhuma lista externa.
    """
    value = _require_text(address, "address")
    entries = _normalize_local_entries(local_list, name="local_list")
    for entry in entries:
        candidate = entry.get("address")
        if isinstance(candidate, str) and _addresses_equal(candidate.strip(), value):
            return {
                "address": value,
                "matched": True,
                "program": entry.get("program") or entry.get("list"),
                "source": entry.get("source"),
                "entry": entry,
            }
    return {"address": value, "matched": False, "program": None, "source": None}


def crypto_exchange_deposit_pattern(
    address: str,
    transactions: list[dict[str, Any]] | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detecta padrão de endereço de depósito de exchange conhecida.

    Analisa transações já obtidas (ou a primeira página do mempool.space
    para endereços BTC): muitos remetentes distintos com depósitos
    pequenos seguidos de uma consolidação (uma saída grande) é o padrão
    típico de endereço de depósito. Sem transações, devolve ``sem_dados``.
    """
    value = _require_text(address, "address")
    fetch = _resolve_fetcher(fetcher)
    if transactions is None:
        if _btc_valid(value)["valid"]:
            txs = _btc_txs(value, fetch)
        else:
            return {"address": value, "pattern": "sem_dados",
                    "signals": [], "note": "Forneça transactions para analisar o padrão."}
    else:
        txs = [_simplify_btc_tx(tx) for tx in _validate_tx_list(transactions)]
    senders: set[str] = set()
    deposits = 0
    deposit_total = 0
    sweeps: list[dict[str, Any]] = []
    for tx in txs:
        received_here = [
            out for out in tx["outputs"]
            if out["address"] == value and isinstance(out["value_sats"], int)
        ]
        if received_here:
            deposits += len(received_here)
            deposit_total += sum(out["value_sats"] for out in received_here)
            for vin in tx["inputs"]:
                if vin["address"]:
                    senders.add(vin["address"])
        if any(vin["address"] == value for vin in tx["inputs"]):
            outs = [out for out in tx["outputs"] if out["address"] != value]
            if len(outs) == 1 and isinstance(outs[0]["value_sats"], int):
                sweeps.append({"txid": tx["txid"], "value_sats": outs[0]["value_sats"]})
    signals: list[str] = []
    if len(senders) >= 5:
        signals.append("muitos_remetentes_distintos")
    if deposits >= 5:
        signals.append("muitos_depositos")
    if sweeps:
        signals.append("consolidacao_unica_saida")
    if len(signals) >= 2:
        pattern = "depositos_fragmentados_com_consolidacao"
    elif signals:
        pattern = "possivel_deposito"
    else:
        pattern = "sem_padrao"
    return {
        "address": value,
        "pattern": pattern,
        "signals": signals,
        "distinct_senders": len(senders),
        "deposit_count": deposits,
        "deposit_total_sats": deposit_total,
        "sweeps": sweeps,
        "tx_count": len(txs),
    }


def crypto_known_service_label_match(
    address: str,
    labels: dict[str, str] | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Casa endereço com rótulos públicos de serviços conhecidos.

    Usa uma tabela mínima embutida de rótulos públicos (ex. bloco
    génesis) e aceita rótulos do operador (dict endereço->rótulo ou
    lista de dicts com ``address`` e ``label``).
    """
    value = _require_text(address, "address")
    table: dict[str, str] = dict(_KNOWN_SERVICE_LABELS)
    if labels is not None:
        if isinstance(labels, dict):
            for key, label in labels.items():
                if isinstance(key, str) and isinstance(label, str):
                    table[key] = label
        elif isinstance(labels, (list, tuple)):
            for entry in labels:
                if isinstance(entry, dict) and isinstance(entry.get("address"), str) and isinstance(entry.get("label"), str):
                    table[entry["address"]] = entry["label"]
        else:
            raise ValidationError("labels deve ser dict ou lista de dicionários")
    for candidate, label in table.items():
        if _addresses_equal(candidate, value):
            return {"address": value, "matched": True, "label": label, "source": "rótulo público"}
    return {"address": value, "matched": False, "label": None}


def crypto_price_history_public(
    coin: str,
    date: str | date | datetime,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Preço histórico público de uma criptomoeda por data (CoinGecko, sem chave).

    ``coin`` pode ser o símbolo (``btc``) ou o id do CoinGecko
    (``bitcoin``). ``date`` pode ser ``YYYY-MM-DD``, ``date`` ou
    ``datetime``. Devolve o preço em USD nesse dia.
    """
    coin_key = _require_text(coin, "coin").lower()
    coin_id = _COIN_IDS.get(coin_key)
    if coin_id is None:
        raise ValidationError(f"moeda desconhecida: {coin_key}")
    if isinstance(date, datetime):
        day = date.date()
    elif isinstance(date, str):
        try:
            day = datetime.strptime(date.strip(), "%Y-%m-%d").date()
        except ValueError as exc:
            raise ValidationError("date deve ser YYYY-MM-DD") from exc
    elif isinstance(date, (date,)):
        day = date
    else:
        raise ValidationError("date deve ser YYYY-MM-DD, date ou datetime")
    formatted = day.strftime("%d-%m-%Y")
    fetch = _resolve_fetcher(fetcher)
    data = _request_json(
        f"{_COINGECKO}/coins/{coin_id}/history?date={formatted}",
        _COINGECKO_HOST, fetch,
    )
    if data is None or not isinstance(data, dict):
        return {"coin": coin_key, "coin_id": coin_id, "date": day.isoformat(), "found": False}
    market = data.get("market_data") or {}
    prices = market.get("current_price") or {}
    price_usd = prices.get("usd")
    return {
        "coin": coin_key,
        "coin_id": coin_id,
        "date": day.isoformat(),
        "found": price_usd is not None,
        "price_usd": price_usd,
        "market_cap_usd": (market.get("market_cap") or {}).get("usd"),
        "source": f"https://www.coingecko.com/en/coins/{coin_id}",
    }


def crypto_tx_value_usd_estimate(
    amount: int | float,
    coin: str = "bitcoin",
    date: str | date | datetime | None = None,
    price_usd: int | float | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estima valor em dólar de uma transação por preço histórico.

    ``amount`` é o valor em unidades da moeda. Passe ``price_usd``
    diretamente ou ``date`` para buscar o preço histórico público
    (CoinGecko). Sem nenhum dos dois, levanta ``ValidationError``.
    """
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount < 0:
        raise ValidationError("amount deve ser um número não negativo")
    if price_usd is not None:
        if isinstance(price_usd, bool) or not isinstance(price_usd, (int, float)) or price_usd < 0:
            raise ValidationError("price_usd deve ser um número não negativo")
        price = float(price_usd)
        day = _parse_time(date).date().isoformat() if date is not None else None
        source = "preço informado pelo operador"
    else:
        if date is None:
            raise ValidationError("informe price_usd ou date para estimar o valor")
        history = crypto_price_history_public(coin, date, fetcher=fetcher)
        if not history.get("found"):
            return {"coin": str(coin).lower(), "amount": amount, "found": False}
        price = float(history["price_usd"])
        day = history["date"]
        source = "CoinGecko (preço histórico público)"
    return {
        "coin": str(coin).lower(),
        "amount": amount,
        "date": day,
        "price_usd": price,
        "value_usd": round(amount * price, 2),
        "found": True,
        "source": source,
    }


def crypto_vanity_address_pattern_detect(address: str) -> dict[str, Any]:
    """Detecta padrão vanity legível num endereço cripto (offline).

    Procura palavras comuns embutidas no endereço (ex. ``satoshi``,
    ``love``) e sequências do mesmo carácter com 4 ou mais repetições.
    Devolve os trechos encontrados e um score simples.
    """
    value = _require_text(address, "address")
    lowered = value.lower()
    matches: list[dict[str, Any]] = []
    for word in _VANITY_WORDS:
        start = 0
        while True:
            pos = lowered.find(word, start)
            if pos < 0:
                break
            matches.append({"word": word, "position": pos})
            start = pos + 1
    runs: list[dict[str, Any]] = []
    run_char = ""
    run_len = 1
    for char in lowered[1:]:
        if char == run_char:
            run_len += 1
        else:
            if run_len >= 4:
                runs.append({"char": run_char, "length": run_len})
            run_char, run_len = char, 1
    if run_len >= 4:
        runs.append({"char": run_char, "length": run_len})
    score = len(matches) + len(runs)
    return {
        "address": value,
        "vanity": bool(matches or runs),
        "matches": matches,
        "repeated_runs": runs,
        "score": score,
    }


def crypto_multisig_address_detect(address: str) -> dict[str, Any]:
    """Detecta sinais de endereço multisig por formato de script (offline).

    Um endereço P2SH (Bitcoin/Litecoin/Dogecoin começado por ``3``/``M``/
    ``A``...) pode ser multisig ou outro script — o formato sozinho não
    prova multisig. Endereços P2PKH e Bech32 não são multisig por formato.
    """
    value = _require_text(address, "address")
    btc = _btc_valid(value)
    if btc["valid"]:
        if btc["format"] in ("p2sh", "p2sh-testnet"):
            return {"address": value, "is_multisig_candidate": True, "format": btc["format"],
                    "reason": "P2SH pode abrigar multisig (ou outro script); o formato não prova multisig."}
        return {"address": value, "is_multisig_candidate": False, "format": btc["format"],
                "reason": "Formato de assinatura única (P2PKH/Bech32)."}
    alt = _ltc_doge_valid(value)
    if alt["valid"]:
        if alt["format"] == "p2sh":
            return {"address": value, "is_multisig_candidate": True, "format": alt["format"],
                    "reason": "P2SH pode abrigar multisig (ou outro script); o formato não prova multisig."}
        return {"address": value, "is_multisig_candidate": False, "format": alt["format"],
                "reason": "Formato de assinatura única."}
    if _eth_valid(value):
        return {"address": value, "is_multisig_candidate": False, "format": "eip55",
                "reason": "Endereço Ethereum: multisig depende do contrato, não do formato."}
    return {"address": value, "is_multisig_candidate": False, "format": None,
            "reason": "Formato de endereço não reconhecido."}


def crypto_bech32_decode_fields(address: str) -> dict[str, Any]:
    """Decodifica campos de um endereço Bech32 (offline, BIP-173).

    Devolve ``hrp``, versão de testemunha, programa em hex e o seu
    tamanho. Levanta ``ValidationError`` quando o checksum ou o formato
    são inválidos.
    """
    value = _require_text(address, "address")
    decoded = _bech32_decode(value)
    if decoded is None:
        raise ValidationError("endereço Bech32 inválido (checksum ou formato)")
    hrp, version, program = decoded
    return {
        "address": value,
        "hrp": hrp,
        "witness_version": version,
        "program_hex": program.hex(),
        "program_length": len(program),
        "valid": True,
    }


def crypto_base58check_decode_fields(address: str) -> dict[str, Any]:
    """Decodifica versão e payload de um endereço Base58Check (offline).

    Devolve o byte de versão, o payload em hex e o tamanho. Levanta
    ``ValidationError`` quando o alfabeto ou o checksum são inválidos.
    """
    value = _require_text(address, "address")
    payload = _base58check_decode(value)
    return {
        "address": value,
        "version": payload[0],
        "version_hex": f"{payload[0]:02x}",
        "payload_hex": payload[1:].hex(),
        "payload_length": len(payload) - 1,
        "checksum_valid": True,
        "valid": True,
    }


def crypto_tx_graph_cluster_label(
    transactions: list[dict[str, Any]],
    labels: dict[str, str] | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Rotula clusters do grafo de transações com fontes públicas (offline).

    Agrupa endereços pela heurística de co-gasto (entradas da mesma
    transação pertencem ao mesmo cluster) com union-find. Cada cluster
    recebe o rótulo mais frequente entre os seus membros, a partir dos
    rótulos do operador (dict endereço->rótulo ou lista de dicts).
    """
    txs = _validate_tx_list(transactions)
    table: dict[str, str] = {}
    if labels is not None:
        if isinstance(labels, dict):
            table = {str(key): str(item) for key, item in labels.items()}
        elif isinstance(labels, (list, tuple)):
            for entry in labels:
                if isinstance(entry, dict) and isinstance(entry.get("address"), str) and isinstance(entry.get("label"), str):
                    table[entry["address"]] = entry["label"]
        else:
            raise ValidationError("labels deve ser dict ou lista de dicionários")
    parent: dict[str, str] = {}

    def find(node: str) -> str:
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(left: str, right: str) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[root_right] = root_left

    tx_count: dict[str, int] = {}
    for raw in txs:
        tx = _simplify_btc_tx(raw)
        senders = [vin["address"] for vin in tx["inputs"] if vin["address"]]
        for sender in senders:
            tx_count[sender] = tx_count.get(sender, 0) + 1
            find(sender)
        for first, second in zip(senders, senders[1:]):
            union(first, second)
        for out in tx["outputs"]:
            if out["address"]:
                find(out["address"])
    groups: dict[str, list[str]] = {}
    for node in parent:
        groups.setdefault(find(node), []).append(node)
    clusters: list[dict[str, Any]] = []
    for root, members in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0])):
        members = sorted(members)
        label_counts: dict[str, int] = {}
        for member in members:
            if member in table:
                label_counts[table[member]] = label_counts.get(table[member], 0) + 1
        label = max(label_counts, key=label_counts.get) if label_counts else None
        clusters.append({
            "id": root,
            "addresses": members,
            "size": len(members),
            "label": label,
            "tx_count": sum(tx_count.get(member, 0) for member in members),
        })
    return {
        "clusters": clusters,
        "cluster_count": len(clusters),
        "address_count": len(parent),
        "tx_count": len(txs),
    }
