"""Conectores OSINT de cripto e blockchain (área 13 da expansão OSINT).

Cobre exploradores por cadeia (Etherscan V2, Polygonscan, Solscan,
Tronscan, Blockstream, Blockchain.com, Routescan, TONAPI, OKLink,
WhatsOnChain e Subscan), a lista de sanções da Chainalysis e RPCs
multi-chain (Helius, Alchemy, Ankr e Tatum).

Limitação LGPD: endereços e transações de blockchain são dados públicos
por desenho — qualquer pessoa pode consultar o livro-razão público. Mesmo
assim, um endereço pode estar associado a uma pessoa: nunca vincule um
endereço a uma pessoa identificada sem fonte pública que faça essa
ligação, não cruze com dados restritos e use apenas para investigação
lícita, com finalidade legítima. Nenhuma função aqui acessa carteiras,
chaves privadas ou serviços autenticados; chaves de API, quando
necessárias, vêm de variáveis de ambiente.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (endereço malformado, txid fora do
formato, limite fora do intervalo) levanta ``ValidationError``.

O checksum EIP-55 usa Keccak-256 original, implementado em Python puro
neste módulo (``hashlib.sha3_256`` é SHA-3/FIPS-202, que difere do Keccak
original usado pelo Ethereum).
"""

from __future__ import annotations

import base64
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
    # Etherscan V2
    "etherscan_balance",
    "etherscan_transactions",
    "etherscan_token_transfers",
    "etherscan_contract_source",
    # Polygonscan
    "polygonscan_balance",
    "polygonscan_transactions",
    "polygonscan_token_transfers",
    # Solscan
    "solscan_account",
    "solscan_transactions",
    "solscan_token_accounts",
    # Tronscan
    "tronscan_account",
    "tronscan_transactions",
    "tronscan_token_balances",
    # Blockstream.info
    "blockstream_address",
    "blockstream_transaction",
    "blockstream_block",
    # Blockchain.com
    "blockchaincom_address",
    "blockchaincom_transaction",
    "blockchaincom_block",
    # Routescan
    "routescan_balance",
    "routescan_transactions",
    # TONAPI
    "tonapi_account",
    "tonapi_transactions",
    "tonapi_nfts",
    # Chainalysis
    "chainalysis_sanctions_check",
    # OKLink
    "oklink_address",
    "oklink_transactions",
    # WhatsOnChain
    "whatsonchain_address",
    "whatsonchain_transaction",
    # Subscan
    "subscan_account",
    "subscan_transfers",
    # Helius
    "helius_balances",
    "helius_transactions",
    # Alchemy
    "alchemy_balance",
    "alchemy_token_balances",
    # Ankr
    "ankr_balance",
    "ankr_block_number",
    # Tatum
    "tatum_balance",
    "tatum_transactions",
]

SOURCES: dict[str, dict[str, Any]] = {
    "etherscan": {
        "name": "Etherscan V2",
        "url": "https://etherscan.io",
        "needs_key": True,
        "free_tier": "100k req/dia",
        "functions": [
            "etherscan_balance",
            "etherscan_transactions",
            "etherscan_token_transfers",
            "etherscan_contract_source",
        ],
    },
    "polygonscan": {
        "name": "Polygonscan",
        "url": "https://polygonscan.com",
        "needs_key": True,
        "free_tier": "100k req/dia",
        "functions": [
            "polygonscan_balance",
            "polygonscan_transactions",
            "polygonscan_token_transfers",
        ],
    },
    "solscan": {
        "name": "Solscan",
        "url": "https://solscan.io",
        "needs_key": True,
        "free_tier": "chave grátis (tier 1)",
        "functions": [
            "solscan_account",
            "solscan_transactions",
            "solscan_token_accounts",
        ],
    },
    "tronscan": {
        "name": "Tronscan",
        "url": "https://tronscan.org",
        "needs_key": True,
        "free_tier": "chave grátis (obrigatória desde 2025)",
        "functions": [
            "tronscan_account",
            "tronscan_transactions",
            "tronscan_token_balances",
        ],
    },
    "blockstream": {
        "name": "Blockstream.info",
        "url": "https://blockstream.info",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": [
            "blockstream_address",
            "blockstream_transaction",
            "blockstream_block",
        ],
    },
    "blockchaincom": {
        "name": "Blockchain.com",
        "url": "https://blockchain.com",
        "needs_key": False,
        "free_tier": "1 req/10s, sem chave",
        "functions": [
            "blockchaincom_address",
            "blockchaincom_transaction",
            "blockchaincom_block",
        ],
    },
    "routescan": {
        "name": "Routescan",
        "url": "https://routescan.io",
        "needs_key": False,
        "free_tier": "2 req/s, sem chave",
        "functions": ["routescan_balance", "routescan_transactions"],
    },
    "tonapi": {
        "name": "TONAPI",
        "url": "https://tonapi.io",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["tonapi_account", "tonapi_transactions", "tonapi_nfts"],
    },
    "chainalysis": {
        "name": "Chainalysis Sanctions API",
        "url": "https://api.chainalysis.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["chainalysis_sanctions_check"],
    },
    "oklink": {
        "name": "OKLink",
        "url": "https://www.oklink.com",
        "needs_key": True,
        "free_tier": "5k req/dia (conta grátis)",
        "functions": ["oklink_address", "oklink_transactions"],
    },
    "whatsonchain": {
        "name": "WhatsOnChain",
        "url": "https://whatsonchain.com",
        "needs_key": False,
        "free_tier": "3 req/s, sem chave",
        "functions": ["whatsonchain_address", "whatsonchain_transaction"],
    },
    "subscan": {
        "name": "Subscan",
        "url": "https://subscan.io",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["subscan_account", "subscan_transfers"],
    },
    "helius": {
        "name": "Helius",
        "url": "https://helius.dev",
        "needs_key": True,
        "free_tier": "free tier com chave grátis",
        "functions": ["helius_balances", "helius_transactions"],
    },
    "alchemy": {
        "name": "Alchemy",
        "url": "https://alchemy.com",
        "needs_key": True,
        "free_tier": "30M CU/mês",
        "functions": ["alchemy_balance", "alchemy_token_balances"],
    },
    "ankr": {
        "name": "Ankr",
        "url": "https://ankr.com",
        "needs_key": False,
        "free_tier": "200M créditos/mês (chave opcional)",
        "functions": ["ankr_balance", "ankr_block_number"],
    },
    "tatum": {
        "name": "Tatum",
        "url": "https://tatum.io",
        "needs_key": True,
        "free_tier": "100k créditos",
        "functions": ["tatum_balance", "tatum_transactions"],
    },
}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_ETHERSCAN_API = "https://api.etherscan.io/v2/api"
_ETHERSCAN_HOST = ("api.etherscan.io",)
_POLYGONSCAN_API = "https://api.polygonscan.com/api"
_POLYGONSCAN_HOST = ("api.polygonscan.com",)
_SOLSCAN_API = "https://public-api.solscan.io"
_SOLSCAN_HOST = ("public-api.solscan.io",)
_TRONSCAN_API = "https://apilist.tronscanapi.com/api"
_TRONSCAN_HOST = ("apilist.tronscanapi.com",)
_BLOCKSTREAM_API = "https://blockstream.info/api"
_BLOCKSTREAM_HOST = ("blockstream.info",)
_BLOCKCHAINCOM_API = "https://blockchain.info"
_BLOCKCHAINCOM_HOST = ("blockchain.info",)
_ROUTESCAN_API = "https://api.routescan.io/v2/network/mainnet/evm"
_ROUTESCAN_HOST = ("api.routescan.io",)
_TONAPI_API = "https://tonapi.io/v2"
_TONAPI_HOST = ("tonapi.io",)
_CHAINALYSIS_API = "https://api.chainalysis.com/api/risk/v2/entities"
_CHAINALYSIS_HOST = ("api.chainalysis.com",)
_OKLINK_API = "https://www.oklink.com/api/v5/explorer"
_OKLINK_HOST = ("www.oklink.com",)
_WHATSONCHAIN_API = "https://api.whatsonchain.com/v1/bsv/main"
_WHATSONCHAIN_HOST = ("api.whatsonchain.com",)
_HELIUS_API = "https://api.helius.xyz/v0"
_HELIUS_HOST = ("api.helius.xyz",)
_TATUM_API = "https://api.tatum.io/v3"
_TATUM_HOST = ("api.tatum.io",)

# chain_id EVM -> nome curto (Etherscan V2 usa chainid numérico).
_ETH_CHAIN_IDS = {"ethereum": 1, "polygon": 137, "arbitrum": 42161,
                  "optimism": 10, "base": 8453, "bsc": 56, "avalanche": 43114}
# Routescan: nome -> chain_id EVM.
_ROUTESCAN_CHAINS = {"avalanche": 43114, "fantom": 250, "celo": 42220}
# OKLink: nome -> chainShortName.
_OKLINK_CHAINS = {"ethereum": "ETH", "polygon": "POLYGON", "bsc": "BSC",
                  "bitcoin": "BTC", "avalanche": "AVAX", "arbitrum": "ARBITRUM_ONE",
                  "optimism": "OPTIMISM", "tron": "TRX", "solana": "SOL"}
# Subscan: rede -> host da API.
_SUBSCAN_HOSTS = {
    "polkadot": "polkadot.api.subscan.io",
    "kusama": "kusama.api.subscan.io",
}
# Alchemy: rede -> host RPC.
_ALCHEMY_HOSTS = {
    "eth-mainnet": "eth-mainnet.g.alchemy.com",
    "polygon-mainnet": "polygon-mainnet.g.alchemy.com",
    "arbitrum-mainnet": "arb-mainnet.g.alchemy.com",
    "optimism-mainnet": "opt-mainnet.g.alchemy.com",
    "base-mainnet": "base-mainnet.g.alchemy.com",
}
# Ankr: rede -> slug do endpoint público.
_ANKR_NETWORKS = {"eth", "polygon", "bsc", "arbitrum", "avalanche",
                  "fantom", "optimism", "base"}
# Tatum: cadeia -> caminho do saldo e das transações.
_TATUM_BALANCE_PATH = {
    "ethereum": "/ethereum/account/balance/{address}",
    "polygon": "/polygon/account/balance/{address}",
    "bsc": "/bsc/account/balance/{address}",
    "bitcoin": "/bitcoin/address/info/{address}",
    "tron": "/tron/account/{address}",
}
_TATUM_TX_PATH = {
    "ethereum": "/ethereum/account/transaction/{address}",
    "polygon": "/polygon/account/transaction/{address}",
    "bsc": "/bsc/account/transaction/{address}",
}

_TXID_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_EVM_ADDRESS_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {char: index for index, char in enumerate(_B58_ALPHABET)}
_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {char: index for index, char in enumerate(_BECH32_ALPHABET)}
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_TON_RAW_RE = re.compile(r"\A(?:0:)?[0-9a-fA-F]{64}\Z")
_TON_FRIENDLY_RE = re.compile(r"\A[0-9A-Za-z_\-]{48}\Z")

# ---------------------------------------------------------------------------
# Keccak-256 puro (Keccak-f[1600]) — usado pelo EIP-55
# ---------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_R = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rol64(value: int, shift: int) -> int:
    """Rotação à esquerda de 64 bits."""
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> list[int]:
    """Uma permutação Keccak-f[1600] (24 rodadas) sobre 25 lanes."""
    for round_constant in _KECCAK_RC:
        column = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        delta = [column[(x + 4) % 5] ^ _rol64(column[(x + 1) % 5], 1) for x in range(5)]
        state = [state[i] ^ delta[i % 5] for i in range(25)]
        moved = [0] * 25
        for x in range(5):
            for y in range(5):
                moved[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(
                    state[x + 5 * y], _KECCAK_R[x][y]
                )
        new_state = [0] * 25
        for x in range(5):
            for y in range(5):
                new_state[x + 5 * y] = (
                    moved[x + 5 * y]
                    ^ ((~moved[(x + 1) % 5 + 5 * y] & _MASK64)
                       & moved[(x + 2) % 5 + 5 * y])
                ) & _MASK64
        state = new_state
        state[0] ^= round_constant
    return state


def _keccak_256(data: bytes) -> bytes:
    """Hash Keccak-256 (original, pré-FIPS-202) de ``data``."""
    rate = 136  # 1088 bits
    state = [0] * 25
    body = bytes(data)
    for offset in range(0, len(body) - len(body) % rate, rate):
        block = body[offset:offset + rate]
        for index in range(rate // 8):
            state[index] ^= int.from_bytes(block[index * 8:(index + 1) * 8], "little")
        state = _keccak_f1600(state)
    tail = body[len(body) - len(body) % rate:]
    padded = bytearray(tail) + b"\x00" * (rate - len(tail))
    padded[len(tail)] = 0x01
    padded[-1] |= 0x80
    for index in range(rate // 8):
        state[index] ^= int.from_bytes(padded[index * 8:(index + 1) * 8], "little")
    state = _keccak_f1600(state)
    out = bytearray()
    for lane in state[:4]:
        out += lane.to_bytes(8, "little")
    return bytes(out)


# ---------------------------------------------------------------------------
# Decodificadores de endereço (Base58Check, Bech32)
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


def _bech32_polymod(values: list[int]) -> int:
    """Polimodo Bech32 (BIP-173)."""
    check = 1
    for value in values:
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(_BECH32_GEN):
            if (top >> index) & 1:
                check ^= generator
    return check


def _bech32_decode(value: str) -> tuple[str, int, bytes] | None:
    """Decodifica Bech32; ``None`` para formato ou checksum inválido.

    Retorna ``(hrp, versão, programa)``. Aceita tudo minúsculo ou tudo
    maiúsculo (caso misto é inválido no Bech32).
    """
    if value != value.lower() and value != value.upper():
        return None
    lowered = value.lower()
    if len(lowered) < 8 or len(lowered) > 90:
        return None
    separator = lowered.rfind("1")
    if separator < 1 or separator + 7 > len(lowered):
        return None
    hrp = lowered[:separator]
    data_part = lowered[separator + 1:]
    data = []
    for char in data_part:
        if char not in _BECH32_MAP:
            return None
        data.append(_BECH32_MAP[char])
    hrp_values = [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]
    if _bech32_polymod(hrp_values + data) != 1:
        return None
    if not data or data[0] > 16:
        return None
    version = data[0]
    # Converte de 5 para 8 bits (sem padding).
    bits = 0
    bit_count = 0
    program = bytearray()
    for value5 in data[1:-6]:
        bits = (bits << 5) | value5
        bit_count += 5
        while bit_count >= 8:
            bit_count -= 8
            program.append((bits >> bit_count) & 0xFF)
    if bit_count >= 5 or ((bits << (8 - bit_count)) & 0xFF):
        return None
    return hrp, version, bytes(program)


def _crc16_ccitt(data: bytes) -> int:
    """CRC-16/CCITT (polinômio 0x1021, início 0) — checksum do endereço TON."""
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


# ---------------------------------------------------------------------------
# Validadores de endereço (tolerantes; avisam quando o checksum falha)
# ---------------------------------------------------------------------------

def _evm_validate(address: str) -> dict[str, Any]:
    """Valida endereço EVM (``0x`` + 40 hex). Retorna ``valid``/``checksummed``.

    Endereço todo em minúsculas ou maiúsculas é válido sem checksum. Com
    caixa mista, o checksum EIP-55 é conferido; se falhar, o endereço
    continua aceito (o formato é válido), com ``checksummed`` falso e um
    aviso — nunca se rejeita um endereço válido por checksum estrito.
    """
    result: dict[str, Any] = {"valid": False, "checksummed": False, "warning": None}
    if not _EVM_ADDRESS_RE.match(address):
        return result
    result["valid"] = True
    body = address[2:]
    if body == body.lower() or body == body.upper():
        result["checksummed"] = True
        return result
    digest = _keccak_256(body.lower().encode("ascii")).hex()
    expected = "".join(
        char.upper() if int(digest[i], 16) >= 8 else char.lower()
        for i, char in enumerate(body)
    )
    if expected == body:
        result["checksummed"] = True
    else:
        result["warning"] = "checksum EIP-55 inválido; endereço aceito sem verificação de caixa"
    return result


def _btc_validate(address: str) -> dict[str, Any]:
    """Valida endereço Bitcoin (Base58Check ou Bech32)."""
    result: dict[str, Any] = {"valid": False, "format": None, "warning": None}
    if address.lower().startswith(("bc1", "tb1")):
        decoded = _bech32_decode(address)
        if decoded is None:
            return result
        hrp, version, program = decoded
        if hrp not in ("bc", "tb"):
            return result
        if version == 0 and len(program) in (20, 32):
            result.update(valid=True, format="p2wpkh" if len(program) == 20 else "p2wsh")
        elif version == 1 and len(program) == 32:
            result.update(valid=True, format="p2tr")
        return result
    payload = _base58check_decode(address)
    if payload is None or len(payload) != 21:
        return result
    versions = {0x00: "p2pkh", 0x05: "p2sh", 0x6F: "p2pkh-testnet", 0xC4: "p2sh-testnet"}
    if payload[0] in versions:
        result.update(valid=True, format=versions[payload[0]])
    return result


def _tron_validate(address: str) -> dict[str, Any]:
    """Valida endereço TRON (Base58Check, versão 0x41, começa com ``T``)."""
    result: dict[str, Any] = {"valid": False, "format": None, "warning": None}
    if not address.startswith("T") or len(address) != 34:
        return result
    payload = _base58check_decode(address)
    if payload is None or len(payload) != 21 or payload[0] != 0x41:
        return result
    result.update(valid=True, format="base58check")
    return result


def _solana_validate(address: str) -> dict[str, Any]:
    """Valida endereço Solana (Base58 que decodifica para 32 bytes)."""
    result: dict[str, Any] = {"valid": False, "format": None, "warning": None}
    if not 32 <= len(address) <= 44:
        return result
    decoded = _base58_decode(address)
    if decoded is None or len(decoded) != 32:
        return result
    result.update(valid=True, format="base58")
    return result


def _ton_validate(address: str) -> dict[str, Any]:
    """Valida endereço TON (cru ``0:hex`` ou amigável base64url de 48 chars)."""
    result: dict[str, Any] = {"valid": False, "format": None, "warning": None}
    if _TON_RAW_RE.match(address):
        result.update(valid=True, format="raw")
        return result
    if _TON_FRIENDLY_RE.match(address):
        try:
            raw = base64.urlsafe_b64decode(address)
        except Exception:
            return result
        if len(raw) != 36:
            return result
        stored = int.from_bytes(raw[34:], "big")
        if _crc16_ccitt(raw[:34]) != stored:
            result.update(valid=True, format="friendly",
                          warning="CRC-16 do endereço TON inválido; endereço aceito sem verificação")
        else:
            result.update(valid=True, format="friendly")
        return result
    return result


def _substrate_validate(address: str) -> dict[str, Any]:
    """Valida endereço Substrate/SS58 (Polkadot/Kusama) com checksum Blake2b."""
    result: dict[str, Any] = {"valid": False, "format": None, "warning": None}
    if not 46 <= len(address) <= 49:
        return result
    decoded = _base58_decode(address)
    if decoded is None:
        return result
    # Formato simples: prefixo de 1 byte + 32 bytes de chave + 2 de checksum.
    if len(decoded) == 35 and decoded[0] in (0, 2, 42):
        payload, checksum = decoded[:-2], decoded[-2:]
        expected = hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]
        if checksum != expected:
            return result
        names = {0: "polkadot", 2: "kusama", 42: "generic"}
        result.update(valid=True, format=f"ss58-{names[decoded[0]]}")
        return result
    # Prefixo de 2 bytes (redes com prefixo >= 64) + 32 de chave + 2 de checksum.
    if len(decoded) == 36 and decoded[0] & 0x40:
        payload, checksum = decoded[:-2], decoded[-2:]
        expected = hashlib.blake2b(b"SS58PRE" + payload, digest_size=64).digest()[:2]
        if checksum != expected:
            return result
        prefix = ((decoded[0] & 0x3F) << 2) | (decoded[1] >> 6) | ((decoded[1] & 0x3F) << 8)
        result.update(valid=True, format=f"ss58-{prefix}")
        return result
    return result


def _bsv_validate(address: str) -> dict[str, Any]:
    """Valida endereço Bitcoin SV (Base58Check legado)."""
    result: dict[str, Any] = {"valid": False, "format": None, "warning": None}
    payload = _base58check_decode(address)
    if payload is None or len(payload) != 21 or payload[0] != 0x00:
        return result
    result.update(valid=True, format="p2pkh")
    return result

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


def _require_txid(txid: Any) -> str:
    """Exige txid de 64 hex; levanta ``ValidationError`` caso contrário."""
    value = _require_text(txid, "txid")
    if not _TXID_RE.match(value):
        raise ValidationError("txid deve ter 64 caracteres hexadecimais")
    return value.lower()


def _require_address(value: Any, validator: Callable[[str], dict[str, Any]],
                     label: str) -> tuple[str, dict[str, Any]]:
    """Valida endereço com ``validator``; levanta ``ValidationError`` se inválido."""
    address = _require_text(value, "address")
    check = validator(address)
    if not check["valid"]:
        raise ValidationError(f"endereço {label} inválido: {address}")
    return address, check


def _require_chain(value: Any, mapping: dict[str, Any], label: str) -> str:
    """Normaliza nome de rede; levanta ``ValidationError`` se desconhecida."""
    name = _require_text(value, "chain").lower()
    if name not in mapping:
        raise ValidationError(
            f"rede {label} desconhecida: {name} (opções: {', '.join(sorted(mapping))})"
        )
    return name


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


def _fetch_text(
    source: str,
    url: str,
    hosts: tuple[str, ...],
) -> tuple[str | None, dict[str, Any] | None]:
    """GET de texto simples via FETCH; erro remoto vira dict, nunca exceção.

    Para endpoints que devolvem texto puro (não JSON), como a altura de
    bloco do Blockstream. Retorna ``(texto, None)`` ou ``(None, erro)``;
    HTTP 404 devolve o marcador ``_not_found`` como :func:`_fetch_json`.
    """
    try:
        result = FETCH(
            url,
            method="GET",
            headers={"Accept": "text/plain"},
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
        return result.body.decode("utf-8").strip(), None
    except UnicodeDecodeError:
        return None, _fail(source, f"{source} retornou texto inválido", rate=rate)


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
    return None


def _wei_to_eth(wei: Any) -> float | None:
    """Converte wei (int ou string decimal/hex) para ETH."""
    amount = _as_int(wei)
    return amount / 10**18 if amount is not None else None


def _sats_to_btc(sats: Any) -> float | None:
    """Converte satoshis para BTC."""
    amount = _as_int(sats)
    return amount / 100_000_000 if amount is not None else None


def _etherscan_result(data: Any) -> tuple[Any | None, str | None]:
    """Extrai ``result`` da resposta padrão Etherscan/Polygonscan/Routescan."""
    if not isinstance(data, dict):
        return None, "resposta inesperada do explorador"
    if data.get("status") == "0":
        message = data.get("message") or "erro do explorador"
        result = data.get("result")
        if isinstance(result, str) and "rate limit" in result.lower():
            return None, "rate limit do explorador atingido"
        return None, f"explorador respondeu: {message}" + (
            f" ({result})" if isinstance(result, str) and result else ""
        )
    return data.get("result"), None

# ---------------------------------------------------------------------------
# Etherscan V2 (Ethereum e demais cadeias EVM via chainid)
# ---------------------------------------------------------------------------

def _etherscan_query(chain: str | int, module: str, action: str,
                     params: dict[str, str]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API V2 do Etherscan; retorna (result, erro)."""
    if isinstance(chain, str):
        chain_id = _ETH_CHAIN_IDS.get(chain.lower())
        if chain_id is None:
            raise ValidationError(
                f"rede Etherscan desconhecida: {chain} "
                f"(opções: {', '.join(sorted(_ETH_CHAIN_IDS))} ou chain_id numérico)"
            )
    else:
        chain_id = chain
    key = _api_key("ETHERSCAN_API_KEY")
    if key is None:
        return None, _missing_key("etherscan", "ETHERSCAN_API_KEY")
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    url = (f"{_ETHERSCAN_API}?chainid={chain_id}&module={module}"
           f"&action={action}&{query}&apikey={quote(key)}")
    data, err = _fetch_json("etherscan", url, _ETHERSCAN_HOST)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("etherscan", "recurso não encontrado no Etherscan (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    result, problem = _etherscan_result(data)
    if problem is not None:
        return None, _fail("etherscan", problem)
    return result, None


def etherscan_balance(address: str, chain: str | int = "ethereum") -> dict[str, Any]:
    """Saldo de um endereço EVM (Etherscan V2, 100k req/dia, chave grátis).

    ``chain`` aceita nome (``ethereum``, ``polygon``, ``arbitrum``,
    ``optimism``, ``base``, ``bsc``, ``avalanche``) ou chain_id numérico.
    Retorna saldo em wei e ETH. Levanta ``ValidationError`` para endereço
    EVM inválido.
    """
    value, check = _require_address(address, _evm_validate, "Ethereum")
    result, err = _etherscan_query(
        chain, "account", "balance", {"address": value, "tag": "latest"}
    )
    if err is not None:
        return err
    balance_wei = _as_int(result)
    out = _ok("etherscan", address=value, chain=str(chain),
              balance_wei=balance_wei, balance_eth=_wei_to_eth(balance_wei))
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def etherscan_transactions(address: str, chain: str | int = "ethereum",
                           limit: int = 10) -> dict[str, Any]:
    """Transações normais de um endereço EVM (Etherscan V2).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _evm_validate, "Ethereum")
    limit = _require_limit(limit)
    result, err = _etherscan_query(
        chain, "account", "txlist",
        {"address": value, "startblock": "0", "endblock": "99999999",
         "page": "1", "offset": str(limit), "sort": "desc"},
    )
    if err is not None:
        return err
    transactions = []
    if isinstance(result, list):
        for item in result:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "hash": item.get("hash"),
                "from": item.get("from"),
                "to": item.get("to"),
                "value_wei": item.get("value"),
                "value_eth": _wei_to_eth(item.get("value")),
                "block_number": _as_int(item.get("blockNumber")),
                "timestamp": _as_int(item.get("timeStamp")),
                "is_error": item.get("isError"),
                "gas_used": _as_int(item.get("gasUsed")),
            })
    out = _ok("etherscan", address=value, chain=str(chain), transactions=transactions)
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def etherscan_token_transfers(address: str, chain: str | int = "ethereum",
                              limit: int = 10) -> dict[str, Any]:
    """Transferências de tokens ERC-20/721 de um endereço EVM (Etherscan V2).

    Retorna até ``limit`` transferências (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _evm_validate, "Ethereum")
    limit = _require_limit(limit)
    result, err = _etherscan_query(
        chain, "account", "tokentx",
        {"address": value, "startblock": "0", "endblock": "99999999",
         "page": "1", "offset": str(limit), "sort": "desc"},
    )
    if err is not None:
        return err
    transfers = []
    if isinstance(result, list):
        for item in result:
            if not isinstance(item, dict):
                continue
            transfers.append({
                "hash": item.get("hash"),
                "from": item.get("from"),
                "to": item.get("to"),
                "token_name": item.get("tokenName"),
                "token_symbol": item.get("tokenSymbol"),
                "token_decimals": _as_int(item.get("tokenDecimal")),
                "value": item.get("value"),
                "contract_address": item.get("contractAddress"),
                "block_number": _as_int(item.get("blockNumber")),
                "timestamp": _as_int(item.get("timeStamp")),
            })
    out = _ok("etherscan", address=value, chain=str(chain), transfers=transfers)
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def etherscan_contract_source(address: str, chain: str | int = "ethereum") -> dict[str, Any]:
    """Código-fonte verificado de um contrato EVM (Etherscan V2).

    Retorna nome do contrato, compilador, se o código foi verificado e o
    endereço do criador quando disponível. Endereço sem contrato retorna
    ``is_contract`` falso. Levanta ``ValidationError`` para endereço inválido.
    """
    value, check = _require_address(address, _evm_validate, "Ethereum")
    result, err = _etherscan_query(
        chain, "contract", "getsourcecode", {"address": value}
    )
    if err is not None:
        return err
    info = result[0] if isinstance(result, list) and result and isinstance(result[0], dict) else {}
    out = _ok(
        "etherscan", address=value, chain=str(chain),
        is_contract=bool(info.get("SourceCode")),
        contract_name=info.get("ContractName") or None,
        compiler_version=info.get("CompilerVersion") or None,
        optimization_used=info.get("OptimizationUsed"),
        source_code=info.get("SourceCode") or None,
        abi=info.get("ABI") or None,
    )
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


# ---------------------------------------------------------------------------
# Polygonscan (Polygon PoS)
# ---------------------------------------------------------------------------

def _polygonscan_query(module: str, action: str,
                       params: dict[str, str]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API do Polygonscan; retorna (result, erro)."""
    key = _api_key("POLYGONSCAN_API_KEY")
    if key is None:
        return None, _missing_key("polygonscan", "POLYGONSCAN_API_KEY")
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    url = f"{_POLYGONSCAN_API}?module={module}&action={action}&{query}&apikey={quote(key)}"
    data, err = _fetch_json("polygonscan", url, _POLYGONSCAN_HOST)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("polygonscan", "recurso não encontrado no Polygonscan (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    result, problem = _etherscan_result(data)
    if problem is not None:
        return None, _fail("polygonscan", problem)
    return result, None


def polygonscan_balance(address: str) -> dict[str, Any]:
    """Saldo de um endereço Polygon (Polygonscan, 100k req/dia, chave grátis).

    Retorna saldo em wei e MATIC. Levanta ``ValidationError`` para endereço
    EVM inválido.
    """
    value, check = _require_address(address, _evm_validate, "Polygon")
    result, err = _polygonscan_query("account", "balance", {"address": value, "tag": "latest"})
    if err is not None:
        return err
    balance_wei = _as_int(result)
    out = _ok("polygonscan", address=value, balance_wei=balance_wei,
              balance_matic=_wei_to_eth(balance_wei))
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def polygonscan_transactions(address: str, limit: int = 10) -> dict[str, Any]:
    """Transações normais de um endereço Polygon (Polygonscan).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _evm_validate, "Polygon")
    limit = _require_limit(limit)
    result, err = _polygonscan_query(
        "account", "txlist",
        {"address": value, "startblock": "0", "endblock": "99999999",
         "page": "1", "offset": str(limit), "sort": "desc"},
    )
    if err is not None:
        return err
    transactions = []
    if isinstance(result, list):
        for item in result:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "hash": item.get("hash"),
                "from": item.get("from"),
                "to": item.get("to"),
                "value_wei": item.get("value"),
                "value_matic": _wei_to_eth(item.get("value")),
                "block_number": _as_int(item.get("blockNumber")),
                "timestamp": _as_int(item.get("timeStamp")),
                "is_error": item.get("isError"),
            })
    out = _ok("polygonscan", address=value, transactions=transactions)
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def polygonscan_token_transfers(address: str, limit: int = 10) -> dict[str, Any]:
    """Transferências de tokens de um endereço Polygon (Polygonscan).

    Retorna até ``limit`` transferências (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _evm_validate, "Polygon")
    limit = _require_limit(limit)
    result, err = _polygonscan_query(
        "account", "tokentx",
        {"address": value, "startblock": "0", "endblock": "99999999",
         "page": "1", "offset": str(limit), "sort": "desc"},
    )
    if err is not None:
        return err
    transfers = []
    if isinstance(result, list):
        for item in result:
            if not isinstance(item, dict):
                continue
            transfers.append({
                "hash": item.get("hash"),
                "from": item.get("from"),
                "to": item.get("to"),
                "token_name": item.get("tokenName"),
                "token_symbol": item.get("tokenSymbol"),
                "token_decimals": _as_int(item.get("tokenDecimal")),
                "value": item.get("value"),
                "contract_address": item.get("contractAddress"),
                "block_number": _as_int(item.get("blockNumber")),
                "timestamp": _as_int(item.get("timeStamp")),
            })
    out = _ok("polygonscan", address=value, transfers=transfers)
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


# ---------------------------------------------------------------------------
# Solscan (Solana)
# ---------------------------------------------------------------------------

def _solscan_headers() -> dict[str, str] | None:
    """Cabeçalho de autenticação do Solscan; ``None`` quando sem chave."""
    key = _api_key("SOLSCAN_API_KEY")
    if key is None:
        return None
    return {"token": key}


def solscan_account(address: str) -> dict[str, Any]:
    """Conta Solana: saldo, dono do programa e tipo (Solscan, chave grátis).

    Retorna saldo em lamports e SOL. Levanta ``ValidationError`` para
    endereço Solana inválido.
    """
    value, check = _require_address(address, _solana_validate, "Solana")
    headers = _solscan_headers()
    if headers is None:
        return _missing_key("solscan", "SOLSCAN_API_KEY")
    data, err = _fetch_json("solscan", f"{_SOLSCAN_API}/account/{value}",
                            _SOLSCAN_HOST, headers=headers)
    if err is not None:
        if err.get("_not_found"):
            return _ok("solscan", address=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("solscan", "resposta inesperada do Solscan")
    lamports = _as_int(data.get("lamports"))
    return _ok("solscan", address=value, found=True, lamports=lamports,
               balance_sol=lamports / 1_000_000_000 if lamports is not None else None,
               owner_program=data.get("ownerProgram"),
               account_type=data.get("type"),
               executable=data.get("executable"),
               rent_epoch=data.get("rentEpoch"))


def solscan_transactions(address: str, limit: int = 10) -> dict[str, Any]:
    """Transações de uma conta Solana (Solscan, chave grátis).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _solana_validate, "Solana")
    limit = _require_limit(limit)
    headers = _solscan_headers()
    if headers is None:
        return _missing_key("solscan", "SOLSCAN_API_KEY")
    data, err = _fetch_json(
        "solscan", f"{_SOLSCAN_API}/account/transactions/{value}?limit={limit}",
        _SOLSCAN_HOST, headers=headers,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("solscan", address=value, transactions=[])
        return err
    transactions = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "signature": item.get("txHash"),
                "status": item.get("status"),
                "block_time": item.get("blockTime"),
                "slot": item.get("slot"),
                "fee_lamports": item.get("fee"),
                "signers": item.get("signer"),
            })
    return _ok("solscan", address=value, transactions=transactions)


def solscan_token_accounts(address: str) -> dict[str, Any]:
    """Contas de token (SPL) de uma conta Solana (Solscan, chave grátis).

    Retorna token, saldo e decimais de cada conta de token. Levanta
    ``ValidationError`` para endereço Solana inválido.
    """
    value, check = _require_address(address, _solana_validate, "Solana")
    headers = _solscan_headers()
    if headers is None:
        return _missing_key("solscan", "SOLSCAN_API_KEY")
    data, err = _fetch_json("solscan", f"{_SOLSCAN_API}/account/tokens/{value}",
                            _SOLSCAN_HOST, headers=headers)
    if err is not None:
        if err.get("_not_found"):
            return _ok("solscan", address=value, tokens=[])
        return err
    tokens = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            token_amount = item.get("tokenAmount") or {}
            tokens.append({
                "token_address": item.get("tokenAddress"),
                "token_account": item.get("tokenAccount"),
                "amount": token_amount.get("amount"),
                "decimals": token_amount.get("decimals"),
                "ui_amount": token_amount.get("uiAmount"),
            })
    return _ok("solscan", address=value, tokens=tokens)


# ---------------------------------------------------------------------------
# Tronscan (TRON)
# ---------------------------------------------------------------------------

def tronscan_account(address: str) -> dict[str, Any]:
    """Conta TRON: saldo, energia e largura de banda (Tronscan, chave obrigatória).

    Retorna saldo em SUN e TRX. Levanta ``ValidationError`` para endereço
    TRON inválido.
    """
    value, check = _require_address(address, _tron_validate, "TRON")
    key = _api_key("TRONSCAN_API_KEY")
    if key is None:
        return _missing_key("tronscan", "TRONSCAN_API_KEY")
    data, err = _fetch_json(
        "tronscan", f"{_TRONSCAN_API}/account?address={quote(value)}",
        _TRONSCAN_HOST, headers={"TRON-PRO-API-KEY": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("tronscan", address=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("tronscan", "resposta inesperada do Tronscan")
    balance_sun = _as_int(data.get("balance"))
    return _ok("tronscan", address=value, found=True,
               balance_sun=balance_sun,
               balance_trx=balance_sun / 1_000_000 if balance_sun is not None else None,
               account_name=data.get("accountName"),
               energy=data.get("energy"),
               bandwidth=data.get("bandwidth"),
               create_time=data.get("createTime"))


def tronscan_transactions(address: str, limit: int = 10) -> dict[str, Any]:
    """Transações de uma conta TRON (Tronscan, chave obrigatória).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _tron_validate, "TRON")
    limit = _require_limit(limit)
    key = _api_key("TRONSCAN_API_KEY")
    if key is None:
        return _missing_key("tronscan", "TRONSCAN_API_KEY")
    data, err = _fetch_json(
        "tronscan",
        f"{_TRONSCAN_API}/transaction?sort=-timestamp&count=true&limit={limit}"
        f"&start=0&address={quote(value)}",
        _TRONSCAN_HOST, headers={"TRON-PRO-API-KEY": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("tronscan", address=value, transactions=[])
        return err
    transactions = []
    if isinstance(data, dict):
        for item in data.get("data") or []:
            if not isinstance(item, dict):
                continue
            contract = item.get("contractData") or {}
            transactions.append({
                "txid": item.get("hash"),
                "owner_address": item.get("ownerAddress"),
                "to_address": item.get("toAddress"),
                "contract_type": item.get("contractType"),
                "amount_sun": contract.get("amount"),
                "timestamp": item.get("timestamp"),
                "confirmed": item.get("confirmed"),
            })
    return _ok("tronscan", address=value, transactions=transactions)


def tronscan_token_balances(address: str, limit: int = 20) -> dict[str, Any]:
    """Saldos de tokens TRC-10/TRC-20 de uma conta TRON (Tronscan).

    Retorna até ``limit`` tokens (1..100). Levanta ``ValidationError``
    para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _tron_validate, "TRON")
    limit = _require_limit(limit)
    key = _api_key("TRONSCAN_API_KEY")
    if key is None:
        return _missing_key("tronscan", "TRONSCAN_API_KEY")
    data, err = _fetch_json(
        "tronscan",
        f"{_TRONSCAN_API}/account/tokens?address={quote(value)}&start=0&limit={limit}",
        _TRONSCAN_HOST, headers={"TRON-PRO-API-KEY": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("tronscan", address=value, tokens=[])
        return err
    tokens = []
    if isinstance(data, dict):
        for item in data.get("data") or []:
            if not isinstance(item, dict):
                continue
            tokens.append({
                "token_id": item.get("tokenId"),
                "token_name": item.get("tokenName"),
                "token_abbr": item.get("tokenAbbr"),
                "balance": item.get("balance"),
                "token_decimal": item.get("tokenDecimal"),
                "token_type": item.get("tokenType"),
            })
    return _ok("tronscan", address=value, tokens=tokens)

# ---------------------------------------------------------------------------
# Blockstream.info (Bitcoin, sem chave)
# ---------------------------------------------------------------------------

def blockstream_address(address: str) -> dict[str, Any]:
    """Saldo e estatísticas de um endereço Bitcoin (Blockstream, sem chave).

    Retorna saldo em satoshis e BTC, total recebido/enviado e contagem de
    transações. Levanta ``ValidationError`` para endereço Bitcoin inválido.
    """
    value, check = _require_address(address, _btc_validate, "Bitcoin")
    data, err = _fetch_json("blockstream", f"{_BLOCKSTREAM_API}/address/{value}",
                            _BLOCKSTREAM_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("blockstream", address=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("blockstream", "resposta inesperada do Blockstream")
    chain = data.get("chain_stats") or {}
    mempool = data.get("mempool_stats") or {}
    funded = _as_int(chain.get("funded_txo_sum")) or 0
    spent = _as_int(chain.get("spent_txo_sum")) or 0
    balance = funded - spent
    return _ok("blockstream", address=value, found=True,
               balance_sats=balance, balance_btc=_sats_to_btc(balance),
               total_received_sats=funded, total_received_btc=_sats_to_btc(funded),
               total_sent_sats=spent, total_sent_btc=_sats_to_btc(spent),
               tx_count=chain.get("tx_count"),
               mempool_tx_count=mempool.get("tx_count"))


def blockstream_transaction(txid: str) -> dict[str, Any]:
    """Detalhes de uma transação Bitcoin (Blockstream, sem chave).

    Levanta ``ValidationError`` para txid fora do formato (64 hex).
    """
    value = _require_txid(txid)
    data, err = _fetch_json("blockstream", f"{_BLOCKSTREAM_API}/tx/{value}",
                            _BLOCKSTREAM_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("blockstream", txid=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("blockstream", "resposta inesperada do Blockstream")
    status = data.get("status") or {}
    inputs = [{
        "address": (vin.get("prevout") or {}).get("scriptpubkey_address"),
        "value_sats": (vin.get("prevout") or {}).get("value"),
        "txid": vin.get("txid"),
    } for vin in data.get("vin") or [] if isinstance(vin, dict)]
    outputs = [{
        "address": vout.get("scriptpubkey_address"),
        "value_sats": vout.get("value"),
    } for vout in data.get("vout") or [] if isinstance(vout, dict)]
    return _ok("blockstream", txid=value, found=True,
               fee_sats=data.get("fee"), size_bytes=data.get("size"),
               weight=data.get("weight"),
               confirmed=bool(status.get("confirmed")),
               block_height=status.get("block_height"),
               block_time=status.get("block_time"),
               inputs=inputs, outputs=outputs)


def blockstream_block(block: str) -> dict[str, Any]:
    """Detalhes de um bloco Bitcoin por hash ou altura (Blockstream, sem chave).

    ``block`` aceita hash de bloco (64 hex) ou altura (número). Levanta
    ``ValidationError`` para entrada vazia ou formato inválido.
    """
    value = _require_text(block, "block")
    if _TXID_RE.match(value):
        url = f"{_BLOCKSTREAM_API}/block/{value.lower()}"
    elif value.isdigit():
        # /block-height/{altura} devolve o hash como texto puro, não JSON.
        block_hash, err = _fetch_text(
            "blockstream", f"{_BLOCKSTREAM_API}/block-height/{value}", _BLOCKSTREAM_HOST
        )
        if err is not None:
            if err.get("_not_found"):
                return _ok("blockstream", block=value, found=False)
            return err
        if not block_hash or not _TXID_RE.match(block_hash):
            return _fail("blockstream", "resposta inesperada do Blockstream")
        url = f"{_BLOCKSTREAM_API}/block/{block_hash}"
    else:
        raise ValidationError("block deve ser um hash de bloco (64 hex) ou uma altura numérica")
    data, err = _fetch_json("blockstream", url, _BLOCKSTREAM_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("blockstream", block=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("blockstream", "resposta inesperada do Blockstream")
    return _ok("blockstream", block=value, found=True,
               block_id=data.get("id"), height=data.get("height"),
               timestamp=data.get("timestamp"), tx_count=data.get("tx_count"),
               size_bytes=data.get("size"), weight=data.get("weight"),
               merkle_root=data.get("merkle_root"),
               previous_block=data.get("previousblockhash"))


# ---------------------------------------------------------------------------
# Blockchain.com (Bitcoin, sem chave, 1 req/10s)
# ---------------------------------------------------------------------------

def blockchaincom_address(address: str) -> dict[str, Any]:
    """Saldo e transações de um endereço Bitcoin (Blockchain.com, sem chave).

    Respeite o limite da fonte: 1 requisição a cada 10 segundos. Retorna
    saldo em satoshis e BTC e as transações mais recentes. Levanta
    ``ValidationError`` para endereço Bitcoin inválido.
    """
    value, check = _require_address(address, _btc_validate, "Bitcoin")
    data, err = _fetch_json("blockchaincom", f"{_BLOCKCHAINCOM_API}/rawaddr/{value}",
                            _BLOCKCHAINCOM_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("blockchaincom", address=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("blockchaincom", "resposta inesperada do Blockchain.com")
    transactions = []
    for item in data.get("txs") or []:
        if not isinstance(item, dict):
            continue
        transactions.append({
            "txid": item.get("hash"),
            "time": item.get("time"),
            "block_height": item.get("block_height"),
            "fee_sats": item.get("fee"),
            "result_sats": item.get("result"),
            "inputs": [
                {"address": (vin.get("prev_out") or {}).get("addr"),
                 "value_sats": (vin.get("prev_out") or {}).get("value")}
                for vin in item.get("inputs") or [] if isinstance(vin, dict)
            ],
            "outputs": [
                {"address": out.get("addr"), "value_sats": out.get("value")}
                for out in item.get("out") or [] if isinstance(out, dict)
            ],
        })
    final_balance = _as_int(data.get("final_balance"))
    return _ok("blockchaincom", address=value, found=True,
               balance_sats=final_balance,
               balance_btc=_sats_to_btc(final_balance),
               total_received_sats=data.get("total_received"),
               total_sent_sats=data.get("total_sent"),
               tx_count=data.get("n_tx"), transactions=transactions)


def blockchaincom_transaction(txid: str) -> dict[str, Any]:
    """Detalhes de uma transação Bitcoin (Blockchain.com, sem chave).

    Levanta ``ValidationError`` para txid fora do formato (64 hex).
    """
    value = _require_txid(txid)
    data, err = _fetch_json("blockchaincom", f"{_BLOCKCHAINCOM_API}/rawtx/{value}",
                            _BLOCKCHAINCOM_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("blockchaincom", txid=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("blockchaincom", "resposta inesperada do Blockchain.com")
    return _ok("blockchaincom", txid=value, found=True,
               time=data.get("time"), block_height=data.get("block_height"),
               fee_sats=data.get("fee"), size_bytes=data.get("size"),
               inputs=[
                   {"address": (vin.get("prev_out") or {}).get("addr"),
                    "value_sats": (vin.get("prev_out") or {}).get("value")}
                   for vin in data.get("inputs") or [] if isinstance(vin, dict)
               ],
               outputs=[
                   {"address": out.get("addr"), "value_sats": out.get("value")}
                   for out in data.get("out") or [] if isinstance(out, dict)
               ])


def blockchaincom_block(block: str) -> dict[str, Any]:
    """Detalhes de um bloco Bitcoin por hash (Blockchain.com, sem chave).

    ``block`` aceita hash de bloco (64 hex). Levanta ``ValidationError``
    para hash fora do formato.
    """
    value = _require_text(block, "block")
    if not _TXID_RE.match(value):
        raise ValidationError("block deve ser um hash de bloco (64 hex)")
    data, err = _fetch_json("blockchaincom", f"{_BLOCKCHAINCOM_API}/rawblock/{value.lower()}",
                            _BLOCKCHAINCOM_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("blockchaincom", block=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("blockchaincom", "resposta inesperada do Blockchain.com")
    return _ok("blockchaincom", block=value, found=True,
               block_hash=data.get("hash"), height=data.get("height"),
               time=data.get("time"), n_tx=data.get("n_tx"),
               fee_sats=data.get("fee"), size_bytes=data.get("size"),
               merkle_root=data.get("mrkl_root"),
               previous_block=data.get("prev_block"))


# ---------------------------------------------------------------------------
# Routescan (multi-chain EVM: Avalanche, Fantom, Celo)
# ---------------------------------------------------------------------------

def _routescan_query(chain: str, module: str, action: str,
                     params: dict[str, str]) -> tuple[Any | None, dict[str, Any] | None]:
    """Consulta a API compatível com Etherscan do Routescan; retorna (result, erro)."""
    chain_id = _ROUTESCAN_CHAINS.get(chain.lower())
    if chain_id is None:
        raise ValidationError(
            f"rede Routescan desconhecida: {chain} "
            f"(opções: {', '.join(sorted(_ROUTESCAN_CHAINS))})"
        )
    query = "&".join(f"{name}={quote(value)}" for name, value in params.items())
    url = (f"{_ROUTESCAN_API}/{chain_id}/etherscan/api"
           f"?module={module}&action={action}&{query}")
    data, err = _fetch_json("routescan", url, _ROUTESCAN_HOST)
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("routescan", "recurso não encontrado no Routescan (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    result, problem = _etherscan_result(data)
    if problem is not None:
        return None, _fail("routescan", problem)
    return result, None


def routescan_balance(address: str, chain: str = "avalanche") -> dict[str, Any]:
    """Saldo de um endereço EVM numa cadeia do Routescan (sem chave, 2 req/s).

    ``chain`` aceita ``avalanche``, ``fantom`` ou ``celo``. Retorna saldo
    em wei e na moeda nativa. Levanta ``ValidationError`` para endereço
    EVM inválido ou rede desconhecida.
    """
    value, check = _require_address(address, _evm_validate, "EVM")
    chain_name = _require_chain(chain, _ROUTESCAN_CHAINS, "Routescan")
    result, err = _routescan_query(chain_name, "account", "balance",
                                   {"address": value, "tag": "latest"})
    if err is not None:
        return err
    balance_wei = _as_int(result)
    out = _ok("routescan", address=value, chain=chain_name,
              balance_wei=balance_wei, balance_native=_wei_to_eth(balance_wei))
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def routescan_transactions(address: str, chain: str = "avalanche",
                           limit: int = 10) -> dict[str, Any]:
    """Transações de um endereço EVM numa cadeia do Routescan (sem chave).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido, rede desconhecida
    ou limite fora de 1..100.
    """
    value, check = _require_address(address, _evm_validate, "EVM")
    chain_name = _require_chain(chain, _ROUTESCAN_CHAINS, "Routescan")
    limit = _require_limit(limit)
    result, err = _routescan_query(
        chain_name, "account", "txlist",
        {"address": value, "startblock": "0", "endblock": "99999999",
         "page": "1", "offset": str(limit), "sort": "desc"},
    )
    if err is not None:
        return err
    transactions = []
    if isinstance(result, list):
        for item in result:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "hash": item.get("hash"),
                "from": item.get("from"),
                "to": item.get("to"),
                "value_wei": item.get("value"),
                "value_native": _wei_to_eth(item.get("value")),
                "block_number": _as_int(item.get("blockNumber")),
                "timestamp": _as_int(item.get("timeStamp")),
                "is_error": item.get("isError"),
            })
    out = _ok("routescan", address=value, chain=chain_name, transactions=transactions)
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


# ---------------------------------------------------------------------------
# TONAPI (TON, sem chave)
# ---------------------------------------------------------------------------

def tonapi_account(address: str) -> dict[str, Any]:
    """Conta TON: saldo, status e interfaces (TONAPI, sem chave).

    Retorna saldo em nanotons e TON. Levanta ``ValidationError`` para
    endereço TON inválido.
    """
    value, check = _require_address(address, _ton_validate, "TON")
    data, err = _fetch_json("tonapi", f"{_TONAPI_API}/accounts/{quote(value)}",
                            _TONAPI_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _ok("tonapi", address=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("tonapi", "resposta inesperada do TONAPI")
    balance = _as_int(data.get("balance"))
    out = _ok("tonapi", address=value, found=True,
              balance_nanotons=balance,
              balance_ton=balance / 1_000_000_000 if balance is not None else None,
              status=data.get("status"),
              is_scam=data.get("is_scam"),
              interfaces=data.get("interfaces"))
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def tonapi_transactions(address: str, limit: int = 10) -> dict[str, Any]:
    """Eventos/transações de uma conta TON (TONAPI, sem chave).

    Retorna até ``limit`` eventos (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _ton_validate, "TON")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "tonapi", f"{_TONAPI_API}/accounts/{quote(value)}/events?limit={limit}",
        _TONAPI_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("tonapi", address=value, events=[])
        return err
    events = []
    if isinstance(data, dict):
        for item in data.get("events") or []:
            if not isinstance(item, dict):
                continue
            events.append({
                "event_id": item.get("event_id"),
                "timestamp": item.get("timestamp"),
                "is_scam": item.get("is_scam"),
                "actions": item.get("actions"),
            })
    out = _ok("tonapi", address=value, events=events)
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def tonapi_nfts(address: str, limit: int = 10) -> dict[str, Any]:
    """NFTs de uma conta TON (TONAPI, sem chave).

    Retorna até ``limit`` NFTs (1..100). Levanta ``ValidationError`` para
    endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _ton_validate, "TON")
    limit = _require_limit(limit)
    data, err = _fetch_json(
        "tonapi",
        f"{_TONAPI_API}/accounts/{quote(value)}/nfts?limit={limit}&offset=0&indirect_ownership=false",
        _TONAPI_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("tonapi", address=value, nfts=[])
        return err
    nfts = []
    if isinstance(data, dict):
        for item in data.get("nft_items") or []:
            if not isinstance(item, dict):
                continue
            metadata = item.get("metadata") or {}
            nfts.append({
                "address": item.get("address"),
                "index": item.get("index"),
                "name": metadata.get("name"),
                "description": metadata.get("description"),
                "image": metadata.get("image"),
                "collection_address": (item.get("collection") or {}).get("address"),
            })
    out = _ok("tonapi", address=value, nfts=nfts)
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


# ---------------------------------------------------------------------------
# Chainalysis Sanctions API (OFAC SDN, sem chave)
# ---------------------------------------------------------------------------

def chainalysis_sanctions_check(address: str) -> dict[str, Any]:
    """Verifica se um endereço está na lista de sanções (Chainalysis, sem chave).

    Consulta o oráculo de sanções da Chainalysis (lista OFAC SDN): retorna
    ``sanctioned`` verdadeiro quando o endereço aparece na lista, com o
    risco e as identificações associadas. O endereço é aceito em qualquer
    formato de cadeia suportado pela API (EVM, Bitcoin, TRON, Solana);
    a validação local é tolerante — só rejeita texto vazio. Levanta
    ``ValidationError`` para entrada vazia.
    """
    value = _require_text(address, "address")
    data, err = _fetch_json(
        "chainalysis", f"{_CHAINALYSIS_API}/{quote(value)}", _CHAINALYSIS_HOST
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("chainalysis", address=value, sanctioned=False, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("chainalysis", "resposta inesperada da Chainalysis")
    identifications = data.get("identifications") or []
    return _ok("chainalysis", address=value, found=True,
               sanctioned=bool(data.get("risk") == "Severe" or identifications),
               risk=data.get("risk"), risk_reason=data.get("riskReason"),
               identifications=identifications)


# ---------------------------------------------------------------------------
# OKLink (multi-chain, conta grátis)
# ---------------------------------------------------------------------------

def _oklink_chain(chain: str) -> str:
    """Normaliza nome de cadeia para o chainShortName do OKLink."""
    name = _require_text(chain, "chain").lower()
    if name in _OKLINK_CHAINS:
        return _OKLINK_CHAINS[name]
    if name.upper() in _OKLINK_CHAINS.values():
        return name.upper()
    raise ValidationError(
        f"rede OKLink desconhecida: {chain} "
        f"(opções: {', '.join(sorted(_OKLINK_CHAINS))})"
    )


def oklink_address(address: str, chain: str = "ethereum") -> dict[str, Any]:
    """Resumo de um endereço multi-chain (OKLink, 5k req/dia, conta grátis).

    Retorna saldo, contagem de transações e se é contrato. Levanta
    ``ValidationError`` para endereço vazio ou rede desconhecida.
    """
    value = _require_text(address, "address")
    short = _oklink_chain(chain)
    key = _api_key("OKLINK_API_KEY")
    if key is None:
        return _missing_key("oklink", "OKLINK_API_KEY")
    data, err = _fetch_json(
        "oklink",
        f"{_OKLINK_API}/address/address-summary?chainShortName={short}&address={quote(value)}",
        _OKLINK_HOST, headers={"Ok-Access-Key": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("oklink", address=value, chain=short, found=False)
        return err
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        return _fail("oklink", "resposta inesperada do OKLink")
    summary = data["data"][0] if data["data"] else {}
    if not isinstance(summary, dict):
        return _fail("oklink", "resposta inesperada do OKLink")
    return _ok("oklink", address=value, chain=short, found=True,
               balance=summary.get("balance"),
               balance_symbol=summary.get("balanceSymbol"),
               transaction_count=summary.get("transactionCount"),
               is_contract=summary.get("isContract"),
               first_transaction_time=summary.get("firstTransactionTime"),
               last_transaction_time=summary.get("lastTransactionTime"))


def oklink_transactions(address: str, chain: str = "ethereum",
                        limit: int = 10) -> dict[str, Any]:
    """Transações de um endereço multi-chain (OKLink, conta grátis).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço vazio, rede desconhecida ou
    limite fora de 1..100.
    """
    value = _require_text(address, "address")
    short = _oklink_chain(chain)
    limit = _require_limit(limit)
    key = _api_key("OKLINK_API_KEY")
    if key is None:
        return _missing_key("oklink", "OKLINK_API_KEY")
    data, err = _fetch_json(
        "oklink",
        f"{_OKLINK_API}/address/transaction-list?chainShortName={short}"
        f"&address={quote(value)}&limit={limit}",
        _OKLINK_HOST, headers={"Ok-Access-Key": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("oklink", address=value, chain=short, transactions=[])
        return err
    transactions = []
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        for item in data["data"]:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "txid": item.get("txId"),
                "from": item.get("from"),
                "to": item.get("to"),
                "amount": item.get("amount"),
                "transaction_time": item.get("transactionTime"),
                "state": item.get("state"),
            })
    return _ok("oklink", address=value, chain=short, transactions=transactions)

# ---------------------------------------------------------------------------
# WhatsOnChain (Bitcoin SV, sem chave, 3 req/s)
# ---------------------------------------------------------------------------

def whatsonchain_address(address: str) -> dict[str, Any]:
    """Saldo de um endereço Bitcoin SV (WhatsOnChain, sem chave).

    Retorna saldo confirmado e não confirmado em satoshis e BSV. Levanta
    ``ValidationError`` para endereço Bitcoin SV inválido.
    """
    value, check = _require_address(address, _bsv_validate, "Bitcoin SV")
    data, err = _fetch_json(
        "whatsonchain", f"{_WHATSONCHAIN_API}/address/{value}/balance",
        _WHATSONCHAIN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("whatsonchain", address=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("whatsonchain", "resposta inesperada do WhatsOnChain")
    confirmed = _as_int(data.get("confirmed"))
    unconfirmed = _as_int(data.get("unconfirmed"))
    return _ok("whatsonchain", address=value, found=True,
               balance_confirmed_sats=confirmed,
               balance_confirmed_bsv=_sats_to_btc(confirmed),
               balance_unconfirmed_sats=unconfirmed,
               balance_unconfirmed_bsv=_sats_to_btc(unconfirmed))


def whatsonchain_transaction(txid: str) -> dict[str, Any]:
    """Detalhes de uma transação Bitcoin SV (WhatsOnChain, sem chave).

    Levanta ``ValidationError`` para txid fora do formato (64 hex).
    """
    value = _require_txid(txid)
    data, err = _fetch_json(
        "whatsonchain", f"{_WHATSONCHAIN_API}/tx/hash/{value}",
        _WHATSONCHAIN_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("whatsonchain", txid=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("whatsonchain", "resposta inesperada do WhatsOnChain")
    return _ok("whatsonchain", txid=value, found=True,
               block_height=data.get("blockheight"),
               block_hash=data.get("blockhash"),
               time=data.get("time"),
               fee_sats=data.get("fee"),
               inputs=[
                   {"address": vin.get("addr"), "value_sats": vin.get("value")}
                   for vin in data.get("vin") or [] if isinstance(vin, dict)
               ],
               outputs=[
                   {"address": vout.get("scriptPubKey", {}).get("addresses", [None])[0]
                    if isinstance(vout.get("scriptPubKey"), dict) else None,
                    "value_sats": vout.get("value")}
                   for vout in data.get("vout") or [] if isinstance(vout, dict)
               ])


# ---------------------------------------------------------------------------
# Subscan (Polkadot/Kusama, sem chave)
# ---------------------------------------------------------------------------

def _subscan_post(network: str, path: str,
                  payload: dict[str, Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """POST JSON na API do Subscan da rede; retorna (data, erro)."""
    host = _SUBSCAN_HOSTS[network]
    url = f"https://{host}/api{path}"
    body = json.dumps(payload).encode("utf-8")
    data, err = _fetch_json(
        "subscan", url, (host,),
        headers={"Content-Type": "application/json"},
        method="POST", body=body,
    )
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("subscan", "recurso não encontrado no Subscan (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict):
        return None, _fail("subscan", "resposta inesperada do Subscan")
    if data.get("code") not in (0, None):
        return None, _fail("subscan", f"Subscan respondeu erro: {data.get('message') or data.get('code')}")
    return data.get("data"), None


def subscan_account(address: str, network: str = "polkadot") -> dict[str, Any]:
    """Conta Substrate: saldo, travado e staking (Subscan, sem chave).

    ``network`` aceita ``polkadot`` ou ``kusama``. Retorna saldo livre,
    reservado e travado na unidade mínima da rede. Levanta
    ``ValidationError`` para endereço SS58 inválido ou rede desconhecida.
    """
    value, check = _require_address(address, _substrate_validate, "Substrate")
    network_name = _require_chain(network, _SUBSCAN_HOSTS, "Subscan")
    data, err = _subscan_post(network_name, "/scan/account", {"key": value})
    if err is not None:
        return err
    if not isinstance(data, dict):
        return _fail("subscan", "resposta inesperada do Subscan")
    return _ok("subscan", address=value, network=network_name, found=True,
               balance=data.get("balance"),
               balance_lock=data.get("balance_lock"),
               reserved=data.get("reserved"),
               nonce=data.get("nonce"),
               staking_bonded=data.get("bonded"),
               account_index=data.get("account_index"),
               display=(data.get("account_display") or {}).get("display"))


def subscan_transfers(address: str, network: str = "polkadot",
                      limit: int = 10) -> dict[str, Any]:
    """Transferências de uma conta Substrate (Subscan, sem chave).

    Retorna até ``limit`` transferências (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido, rede desconhecida
    ou limite fora de 1..100.
    """
    value, check = _require_address(address, _substrate_validate, "Substrate")
    network_name = _require_chain(network, _SUBSCAN_HOSTS, "Subscan")
    limit = _require_limit(limit)
    data, err = _subscan_post(
        network_name, "/scan/transfers",
        {"address": value, "row": limit, "page": 0},
    )
    if err is not None:
        return err
    transfers = []
    if isinstance(data, dict):
        for item in data.get("transfers") or []:
            if not isinstance(item, dict):
                continue
            transfers.append({
                "hash": item.get("hash"),
                "from": item.get("from"),
                "to": item.get("to"),
                "amount": item.get("amount"),
                "block_num": item.get("block_num"),
                "block_timestamp": item.get("block_timestamp"),
                "success": item.get("success"),
                "asset_symbol": item.get("asset_symbol"),
            })
    return _ok("subscan", address=value, network=network_name, transfers=transfers)


# ---------------------------------------------------------------------------
# Helius (Solana RPC + API, chave grátis)
# ---------------------------------------------------------------------------

def helius_balances(address: str) -> dict[str, Any]:
    """Saldos de SOL e de tokens de uma conta Solana (Helius, chave grátis).

    Retorna saldo nativo em lamports/SOL e os saldos de tokens SPL.
    Levanta ``ValidationError`` para endereço Solana inválido.
    """
    value, check = _require_address(address, _solana_validate, "Solana")
    key = _api_key("HELIUS_API_KEY")
    if key is None:
        return _missing_key("helius", "HELIUS_API_KEY")
    data, err = _fetch_json(
        "helius", f"{_HELIUS_API}/addresses/{value}/balances?api-key={quote(key)}",
        _HELIUS_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("helius", address=value, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("helius", "resposta inesperada do Helius")
    native = _as_int(data.get("nativeBalance"))
    tokens = []
    for item in data.get("tokens") or []:
        if not isinstance(item, dict):
            continue
        tokens.append({
            "mint": item.get("mint"),
            "amount": item.get("amount"),
            "decimals": item.get("decimals"),
        })
    return _ok("helius", address=value, found=True,
               native_balance_lamports=native,
               native_balance_sol=native / 1_000_000_000 if native is not None else None,
               tokens=tokens)


def helius_transactions(address: str, limit: int = 10) -> dict[str, Any]:
    """Transações de uma conta Solana (Helius, chave grátis).

    Retorna até ``limit`` transações (1..100), mais recentes primeiro.
    Levanta ``ValidationError`` para endereço inválido ou limite fora de 1..100.
    """
    value, check = _require_address(address, _solana_validate, "Solana")
    limit = _require_limit(limit)
    key = _api_key("HELIUS_API_KEY")
    if key is None:
        return _missing_key("helius", "HELIUS_API_KEY")
    data, err = _fetch_json(
        "helius",
        f"{_HELIUS_API}/addresses/{value}/transactions?api-key={quote(key)}&limit={limit}",
        _HELIUS_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("helius", address=value, transactions=[])
        return err
    transactions = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "signature": item.get("signature"),
                "type": item.get("type"),
                "description": item.get("description"),
                "timestamp": item.get("timestamp"),
                "fee_lamports": item.get("fee"),
                "slot": item.get("slot"),
            })
    return _ok("helius", address=value, transactions=transactions)


# ---------------------------------------------------------------------------
# Alchemy (RPC multi-chain, 30M CU/mês)
# ---------------------------------------------------------------------------

def _alchemy_rpc(network: str, method: str,
                 params: list[Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Chamada JSON-RPC na Alchemy; retorna (result, erro)."""
    host = _ALCHEMY_HOSTS[network]
    key = _api_key("ALCHEMY_API_KEY")
    if key is None:
        return None, _missing_key("alchemy", "ALCHEMY_API_KEY")
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
    }).encode("utf-8")
    data, err = _fetch_json(
        "alchemy", f"https://{host}/v2/{quote(key)}", (host,),
        headers={"Content-Type": "application/json"}, method="POST", body=body,
    )
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("alchemy", "recurso não encontrado na Alchemy (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict):
        return None, _fail("alchemy", "resposta inesperada da Alchemy")
    if "error" in data and isinstance(data["error"], dict):
        return None, _fail("alchemy", f"Alchemy respondeu erro: {data['error'].get('message')}")
    return data.get("result"), None


def alchemy_balance(address: str, network: str = "eth-mainnet") -> dict[str, Any]:
    """Saldo nativo de um endereço EVM via RPC (Alchemy, 30M CU/mês grátis).

    ``network`` aceita ``eth-mainnet``, ``polygon-mainnet``,
    ``arbitrum-mainnet``, ``optimism-mainnet`` ou ``base-mainnet``.
    Retorna saldo em wei e na moeda nativa. Levanta ``ValidationError``
    para endereço inválido ou rede desconhecida.
    """
    value, check = _require_address(address, _evm_validate, "EVM")
    network_name = _require_chain(network, _ALCHEMY_HOSTS, "Alchemy")
    result, err = _alchemy_rpc(network_name, "eth_getBalance", [value, "latest"])
    if err is not None:
        return err
    balance_wei = _as_int(result)
    out = _ok("alchemy", address=value, network=network_name,
              balance_wei=balance_wei, balance_native=_wei_to_eth(balance_wei))
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def alchemy_token_balances(address: str, network: str = "eth-mainnet") -> dict[str, Any]:
    """Saldos de tokens ERC-20 de um endereço EVM (Alchemy, chave grátis).

    Retorna contrato, saldo bruto e decimais de cada token. Levanta
    ``ValidationError`` para endereço inválido ou rede desconhecida.
    """
    value, check = _require_address(address, _evm_validate, "EVM")
    network_name = _require_chain(network, _ALCHEMY_HOSTS, "Alchemy")
    result, err = _alchemy_rpc(
        network_name, "alchemy_getTokenBalances", [value, "erc20"]
    )
    if err is not None:
        return err
    tokens = []
    if isinstance(result, dict):
        for item in result.get("tokenBalances") or []:
            if not isinstance(item, dict):
                continue
            tokens.append({
                "contract_address": item.get("contractAddress"),
                "token_balance": item.get("tokenBalance"),
                "error": item.get("error"),
            })
    out = _ok("alchemy", address=value, network=network_name, tokens=tokens)
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


# ---------------------------------------------------------------------------
# Ankr (RPC multi-chain, 200M créditos/mês; chave opcional)
# ---------------------------------------------------------------------------

def _ankr_rpc(network: str, method: str,
              params: list[Any]) -> tuple[Any | None, dict[str, Any] | None]:
    """Chamada JSON-RPC na Ankr; retorna (result, erro)."""
    key = _api_key("ANKR_API_KEY")
    path = f"{network}/{quote(key)}" if key else network
    url = f"https://rpc.ankr.com/{path}"
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
    }).encode("utf-8")
    data, err = _fetch_json(
        "ankr", url, ("rpc.ankr.com",),
        headers={"Content-Type": "application/json"}, method="POST", body=body,
    )
    if err is not None:
        if err.get("_not_found"):
            return None, _fail("ankr", "recurso não encontrado na Ankr (HTTP 404)",
                               rate=err.get("rate_limit"))
        return None, err
    if not isinstance(data, dict):
        return None, _fail("ankr", "resposta inesperada da Ankr")
    if "error" in data and isinstance(data["error"], dict):
        return None, _fail("ankr", f"Ankr respondeu erro: {data['error'].get('message')}")
    return data.get("result"), None


def ankr_balance(address: str, network: str = "eth") -> dict[str, Any]:
    """Saldo nativo de um endereço EVM via RPC (Ankr, sem chave obrigatória).

    ``network`` aceita ``eth``, ``polygon``, ``bsc``, ``arbitrum``,
    ``avalanche``, ``fantom``, ``optimism`` ou ``base``. Retorna saldo em
    wei e na moeda nativa. Levanta ``ValidationError`` para endereço
    inválido ou rede desconhecida.
    """
    value, check = _require_address(address, _evm_validate, "EVM")
    network_name = _require_chain(network, {name: name for name in _ANKR_NETWORKS}, "Ankr")
    result, err = _ankr_rpc(network_name, "eth_getBalance", [value, "latest"])
    if err is not None:
        return err
    balance_wei = _as_int(result)
    out = _ok("ankr", address=value, network=network_name,
              balance_wei=balance_wei, balance_native=_wei_to_eth(balance_wei))
    if check.get("warning"):
        out["checksum_warning"] = check["warning"]
    return out


def ankr_block_number(network: str = "eth") -> dict[str, Any]:
    """Altura do bloco mais recente de uma rede via RPC (Ankr).

    ``network`` aceita as mesmas redes de :func:`ankr_balance`. Levanta
    ``ValidationError`` para rede desconhecida.
    """
    network_name = _require_chain(network, {name: name for name in _ANKR_NETWORKS}, "Ankr")
    result, err = _ankr_rpc(network_name, "eth_blockNumber", [])
    if err is not None:
        return err
    return _ok("ankr", network=network_name, block_number=_as_int(result))


# ---------------------------------------------------------------------------
# Tatum (RPC multi-chain, 100k créditos)
# ---------------------------------------------------------------------------

def _tatum_get(path: str) -> tuple[Any | None, dict[str, Any] | None]:
    """GET na API v3 do Tatum com a chave do ambiente; retorna (data, erro)."""
    key = _api_key("TATUM_API_KEY")
    if key is None:
        return None, _missing_key("tatum", "TATUM_API_KEY")
    return _fetch_json(
        "tatum", f"{_TATUM_API}{path}", _TATUM_HOST,
        headers={"x-api-key": key},
    )


def tatum_balance(address: str, chain: str = "ethereum") -> dict[str, Any]:
    """Saldo de um endereço multi-chain (Tatum, 100k créditos, chave grátis).

    ``chain`` aceita ``ethereum``, ``polygon``, ``bsc``, ``bitcoin`` ou
    ``tron``. Retorna o saldo na unidade da cadeia. Levanta
    ``ValidationError`` para endereço vazio ou rede desconhecida.
    """
    value = _require_text(address, "address")
    chain_name = _require_chain(chain, _TATUM_BALANCE_PATH, "Tatum")
    path = _TATUM_BALANCE_PATH[chain_name].format(address=quote(value))
    data, err = _tatum_get(path)
    if err is not None:
        if err.get("_not_found"):
            return _ok("tatum", address=value, chain=chain_name, found=False)
        return err
    if not isinstance(data, dict):
        return _fail("tatum", "resposta inesperada do Tatum")
    if chain_name == "bitcoin":
        incoming = _as_int(data.get("incoming"))
        outgoing = _as_int(data.get("outgoing"))
        balance = (incoming - outgoing) if incoming is not None and outgoing is not None else None
        return _ok("tatum", address=value, chain=chain_name, found=True,
                   balance_sats=balance, balance_btc=_sats_to_btc(balance),
                   tx_count=data.get("txs"))
    if chain_name == "tron":
        balance_sun = _as_int(data.get("balance"))
        return _ok("tatum", address=value, chain=chain_name, found=True,
                   balance_sun=balance_sun,
                   balance_trx=balance_sun / 1_000_000 if balance_sun is not None else None)
    balance = data.get("balance")
    return _ok("tatum", address=value, chain=chain_name, found=True,
               balance=balance, balance_native=_wei_to_eth(balance))


def tatum_transactions(address: str, chain: str = "ethereum",
                       limit: int = 10) -> dict[str, Any]:
    """Transações de um endereço EVM (Tatum, chave grátis).

    ``chain`` aceita ``ethereum``, ``polygon`` ou ``bsc``. Retorna até
    ``limit`` transações (1..100). Levanta ``ValidationError`` para
    endereço vazio, rede desconhecida ou limite fora de 1..100.
    """
    value = _require_text(address, "address")
    chain_name = _require_chain(chain, _TATUM_TX_PATH, "Tatum")
    limit = _require_limit(limit)
    path = (_TATUM_TX_PATH[chain_name].format(address=quote(value))
            + f"?pageSize={limit}&offset=0")
    data, err = _tatum_get(path)
    if err is not None:
        if err.get("_not_found"):
            return _ok("tatum", address=value, chain=chain_name, transactions=[])
        return err
    transactions = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "hash": item.get("hash"),
                "from": item.get("from"),
                "to": item.get("to"),
                "value_wei": item.get("value"),
                "value_native": _wei_to_eth(item.get("value")),
                "block_number": _as_int(item.get("blockNumber")),
                "timestamp": _as_int(item.get("timestamp")),
            })
    return _ok("tatum", address=value, chain=chain_name, transactions=transactions)
