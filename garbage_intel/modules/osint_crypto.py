"""Funções OSINT de cripto e blockchain (grupo G13 da expansão OSINT).

Validação offline de endereços Bitcoin (Base58Check e Bech32/BIP-173),
Ethereum (EIP-55), Litecoin, Dogecoin e Monero (Base58 em blocos), além de
consultas passivas a exploradores públicos (mempool.space e Blockscout) e da
montagem de grafos de transações a partir de dados já obtidos.

Limitação LGPD: endereços de criptomoedas e transações são dados de fontes
públicas (blockchains e exploradores públicos), mas podem estar associados a
pessoas. Use apenas para investigação lícita, com finalidade legítima, sem
doxxing e sem cruzar com dados restritos ou obtidos por burla de
autenticação. Nenhuma função aqui acessa carteiras, chaves privadas ou
serviços autenticados.

O checksum EIP-55 usa Keccak-256 original, implementado em Python puro
neste módulo (``hashlib.sha3_256`` é SHA-3/FIPS-202, que difere do Keccak
original usado pelo Ethereum).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "keccak_256",
    "btc_address_valid",
    "eth_address_valid",
    "ltc_doge_address_valid",
    "btc_address_info",
    "btc_tx_info",
    "btc_address_txs",
    "eth_address_info",
    "tx_graph_build",
    "crypto_address_classify",
    "xmr_address_valid",
]

_MEMPOOL = "https://mempool.space/api"
_MEMPOOL_HOST = ("mempool.space",)
_BLOCKSCOUT = "https://eth.blockscout.com/api/v2"
_BLOCKSCOUT_HOST = ("eth.blockscout.com",)

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {char: index for index, char in enumerate(_B58_ALPHABET)}

_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {char: index for index, char in enumerate(_BECH32_ALPHABET)}
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

_BTC_TXID_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_ETH_ADDRESS_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")


# ---------------------------------------------------------------------------
# Keccak-256 puro (Keccak-f[1600], taxa 1088 bits, sufixo 0x01)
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
        # chi (índice x + 5*y, como no resto da permutação)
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


def keccak_256(data: bytes) -> bytes:
    """Hash Keccak-256 (original, pré-FIPS-202) de ``data``.

    Implementação pura em Python, sem dependências. É o hash usado pelo
    Ethereum (EIP-55) e pelo Monero (checksum de endereço); não confundir
    com ``hashlib.sha3_256``, que é o SHA-3 padronizado e produz outro
    resultado.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError("keccak_256 espera bytes")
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
    for index in range(4):  # 32 bytes = 4 lanes
        out += state[index].to_bytes(8, "little")
    return bytes(out)


# ---------------------------------------------------------------------------
# Base58 / Base58Check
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

    Retorna o payload sem o checksum (byte de versão + hash). Levanta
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


# ---------------------------------------------------------------------------
# Bech32 (BIP-173)
# ---------------------------------------------------------------------------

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
    """Decodifica um endereço Bech32. Retorna ``(hrp, versão, programa)`` ou ``None``."""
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
    """Codifica um endereço Bech32 (usado em testes e como referência)."""
    data = [version] + (_bech32_convertbits(list(program), 8, 5, pad=True) or [])
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - index)) & 31 for index in range(6)]
    return hrp + "1" + "".join(_BECH32_ALPHABET[value] for value in data + checksum)


# ---------------------------------------------------------------------------
# Validadores de endereço
# ---------------------------------------------------------------------------

def _require_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def btc_address_valid(address: str) -> dict[str, Any]:
    """Valida um endereço Bitcoin (Base58Check ou Bech32/BIP-173).

    Retorna ``{"valid": bool, "format": str | None}``; ``format`` é
    ``p2pkh``, ``p2sh``, ``p2wpkh``, ``p2wsh``, ``p2tr`` (ou as variantes
    ``-testnet``) quando válido. Não levanta exceção para endereço
    malformado; só para entrada que não é texto.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "format": None}
    lowered = value.lower()
    if lowered.startswith(("bc1", "tb1")):
        decoded = _bech32_decode(value)
        if decoded is None:
            return result
        hrp, version, program = decoded
        if hrp not in ("bc", "tb"):
            return result
        if version == 0 and len(program) not in (20, 32):
            return result
        if version == 1 and len(program) != 32:
            return result
        if version > 16:
            return result
        suffix = "-testnet" if hrp == "tb" else ""
        if version == 0:
            kind = "p2wpkh" if len(program) == 20 else "p2wsh"
        elif version == 1:
            kind = "p2tr"
        else:
            kind = f"witness-v{version}"
        result.update(valid=True, format=kind + suffix)
        return result
    try:
        payload = _base58check_decode(value)
    except ValidationError:
        return result
    if len(payload) != 21:
        return result
    version = payload[0]
    formats = {0x00: "p2pkh", 0x05: "p2sh", 0x6F: "p2pkh-testnet", 0xC4: "p2sh-testnet"}
    if version not in formats:
        return result
    result.update(valid=True, format=formats[version])
    return result


def _eip55_checksum(address_lower: str) -> str:
    """Aplica o checksum EIP-55 a um endereço em minúsculas (sem ``0x``)."""
    digest = keccak_256(address_lower.encode("ascii")).hex()
    return "".join(
        char.upper() if int(digest[index], 16) >= 8 else char
        for index, char in enumerate(address_lower)
    )


def eth_address_valid(address: str) -> dict[str, Any]:
    """Valida um endereço Ethereum (hex de 20 bytes + checksum EIP-55).

    Retorna ``{"valid": bool, "checksummed": bool}``; ``checksummed`` é
    verdadeiro quando o endereço usa o checksum EIP-55 correto. Endereços
    totalmente em minúsculas ou maiúsculas são válidos, mas sem checksum.
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "checksummed": False}
    if not _ETH_ADDRESS_RE.match(value):
        return result
    body = value[2:]
    result["valid"] = True
    if body == body.lower() or body == body.upper():
        return result
    result["checksummed"] = "0x" + _eip55_checksum(body.lower()) == value
    if not result["checksummed"]:
        result["valid"] = False
    return result


_LTC_DOGE_VERSIONS = {
    "litecoin": {0x30: "p2pkh", 0x32: "p2sh"},
    "dogecoin": {0x1E: "p2pkh", 0x16: "p2sh"},
}


def ltc_doge_address_valid(address: str) -> dict[str, Any]:
    """Valida um endereço Litecoin ou Dogecoin (Base58Check, e Bech32 p/ LTC).

    Retorna ``{"valid": bool, "coin": "litecoin" | "dogecoin" | None,
    "format": str | None}``. O ``format`` é ``p2pkh``, ``p2sh`` ou
    ``p2wpkh``/``p2wsh`` (Litecoin Bech32 ``ltc1...``).
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "coin": None, "format": None}
    if value.lower().startswith("ltc1"):
        decoded = _bech32_decode(value)
        if decoded is None:
            return result
        hrp, version, program = decoded
        if hrp != "ltc" or version != 0 or len(program) not in (20, 32):
            return result
        result.update(valid=True, coin="litecoin",
                      format="p2wpkh" if len(program) == 20 else "p2wsh")
        return result
    try:
        payload = _base58check_decode(value)
    except ValidationError:
        return result
    if len(payload) != 21:
        return result
    for coin, versions in _LTC_DOGE_VERSIONS.items():
        if payload[0] in versions:
            result.update(valid=True, coin=coin, format=versions[payload[0]])
            return result
    return result


def crypto_address_classify(address: str) -> dict[str, Any]:
    """Identifica a moeda/rede de um endereço pelo formato.

    Retorna ``{"coin": str | None, "format": str | None, "valid": bool}``.
    Cobre Bitcoin, Ethereum, Litecoin, Dogecoin e Monero; qualquer outro
    formato retorna ``coin``/``format`` nulos com ``valid`` falso.
    """
    value = _require_text(address, "address")
    btc = btc_address_valid(value)
    if btc["valid"]:
        return {"coin": "bitcoin", "format": btc["format"], "valid": True}
    eth = eth_address_valid(value)
    if eth["valid"]:
        return {"coin": "ethereum", "format": "eip55", "valid": True}
    alt = ltc_doge_address_valid(value)
    if alt["valid"]:
        return {"coin": alt["coin"], "format": alt["format"], "valid": True}
    xmr = xmr_address_valid(value)
    if xmr["valid"]:
        return {"coin": "monero", "format": xmr["format"], "valid": True}
    return {"coin": None, "format": None, "valid": False}


# ---------------------------------------------------------------------------
# Monero (Base58 em blocos de 8 caracteres)
# ---------------------------------------------------------------------------

# Tamanho do último bloco Base58 do Monero: bytes restantes -> caracteres.
_XMR_BLOCK_CHARS = {0: 0, 1: 2, 2: 3, 3: 5, 4: 6, 5: 7, 6: 9, 7: 10}
_XMR_PREFIXES = {0x12: "standard", 0x13: "integrated", 0x2A: "subaddress"}


def _xmr_base58_decode(value: str) -> bytes:
    """Decodifica o Base58 do Monero (blocos de 8 caracteres -> 4 bytes)."""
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


def xmr_address_valid(address: str) -> dict[str, Any]:
    """Valida um endereço Monero (Base58 em blocos + checksum Keccak-256).

    Retorna ``{"valid": bool, "format": "standard" | "integrated" |
    "subaddress" | None}``. O checksum são os 4 primeiros bytes do
    Keccak-256 do payload (prefixo + chaves públicas + payment id).
    """
    value = _require_text(address, "address")
    result: dict[str, Any] = {"valid": False, "format": None}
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
    expected_len = 77 if prefix == 0x13 else 69
    if len(decoded) != expected_len:
        return result
    result.update(valid=True, format=_XMR_PREFIXES[prefix])
    return result


# ---------------------------------------------------------------------------
# Consultas a exploradores públicos
# ---------------------------------------------------------------------------

def _request_json(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
) -> Any | None:
    """GET JSON via ``fetcher``; ``None`` para HTTP 404 (não encontrado)."""
    result = fetcher(
        url,
        method="GET",
        headers={"Accept": "application/json"},
        allowed_hosts=hosts,
        timeout=20.0,
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError("o explorador limitou a requisição (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"o explorador respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("o explorador retornou JSON inválido") from exc


def _sats_to_btc(sats: Any) -> float | None:
    if isinstance(sats, bool) or not isinstance(sats, int):
        return None
    return sats / 100_000_000


def btc_address_info(address: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Saldo e estatísticas de um endereço Bitcoin (mempool.space, sem chave).

    Retorna saldo em satoshis e BTC, total recebido/enviado e contagem de
    transações. Se o endereço não existe no explorador, retorna
    ``{"address": ..., "found": False}``. Levanta ``ValidationError`` para
    endereço Bitcoin inválido.
    """
    value = _require_text(address, "address")
    if not btc_address_valid(value)["valid"]:
        raise ValidationError("endereço Bitcoin inválido")
    data = _request_json(f"{_MEMPOOL}/address/{value}", _MEMPOOL_HOST, fetcher)
    if data is None or not isinstance(data, dict):
        return {"address": value, "found": False}
    chain = data.get("chain_stats") or {}
    mempool = data.get("mempool_stats") or {}
    funded = chain.get("funded_txo_sum") or 0
    spent = chain.get("spent_txo_sum") or 0
    balance = funded - spent
    return {
        "address": value,
        "found": True,
        "balance_sats": balance,
        "balance_btc": _sats_to_btc(balance),
        "total_received_sats": funded,
        "total_received_btc": _sats_to_btc(funded),
        "total_sent_sats": spent,
        "total_sent_btc": _sats_to_btc(spent),
        "tx_count": chain.get("tx_count"),
        "mempool_tx_count": mempool.get("tx_count"),
        "mempool_balance_sats": (mempool.get("funded_txo_sum") or 0) - (mempool.get("spent_txo_sum") or 0),
        "source": f"https://mempool.space/address/{value}",
    }


def _simplify_btc_tx(tx: dict[str, Any]) -> dict[str, Any]:
    """Resume uma transação do mempool.space (entradas/saídas e valores)."""
    inputs = []
    for vin in tx.get("vin") or []:
        prevout = vin.get("prevout") or {}
        inputs.append({
            "address": prevout.get("scriptpubkey_address"),
            "value_sats": prevout.get("value"),
            "txid": vin.get("txid"),
        })
    outputs = []
    for vout in tx.get("vout") or []:
        outputs.append({
            "address": vout.get("scriptpubkey_address"),
            "value_sats": vout.get("value"),
        })
    status = tx.get("status") or {}
    return {
        "txid": tx.get("txid"),
        "fee_sats": tx.get("fee"),
        "size_bytes": tx.get("size"),
        "weight": tx.get("weight"),
        "confirmed": bool(status.get("confirmed")),
        "block_height": status.get("block_height"),
        "block_time": status.get("block_time"),
        "inputs": inputs,
        "outputs": outputs,
    }


def btc_tx_info(txid: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detalhes de uma transação Bitcoin (mempool.space, sem chave).

    Levanta ``ValidationError`` para txid fora do formato (64 hex). Se a
    transação não existe no explorador, retorna ``{"txid": ..., "found": False}``.
    """
    value = _require_text(txid, "txid")
    if not _BTC_TXID_RE.match(value):
        raise ValidationError("txid deve ter 64 caracteres hexadecimais")
    data = _request_json(f"{_MEMPOOL}/tx/{value.lower()}", _MEMPOOL_HOST, fetcher)
    if data is None or not isinstance(data, dict):
        return {"txid": value.lower(), "found": False}
    simplified = _simplify_btc_tx(data)
    simplified["found"] = True
    simplified["source"] = f"https://mempool.space/tx/{value.lower()}"
    return simplified


def btc_address_txs(
    address: str,
    fetcher: Callable[..., FetchResult] = FETCH,
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Transações de um endereço Bitcoin (mempool.space, sem chave).

    Retorna até ``limit`` transações (o explorador entrega 25 por página),
    resumidas como em :func:`btc_tx_info`. Levanta ``ValidationError``
    para endereço inválido ou limite fora de 1..25.
    """
    value = _require_text(address, "address")
    if not btc_address_valid(value)["valid"]:
        raise ValidationError("endereço Bitcoin inválido")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 25:
        raise ValidationError("limit deve ser um inteiro entre 1 e 25")
    data = _request_json(f"{_MEMPOOL}/address/{value}/txs", _MEMPOOL_HOST, fetcher)
    if data is None or not isinstance(data, list):
        return []
    return [_simplify_btc_tx(tx) for tx in data[:limit] if isinstance(tx, dict)]


def eth_address_info(address: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Saldo e transações de um endereço Ethereum (Blockscout público, sem chave).

    Retorna saldo em wei e ETH, contagem de transações e a primeira página
    de transações. Se o endereço não existe no explorador, retorna
    ``{"address": ..., "found": False}``. Levanta ``ValidationError`` para
    endereço Ethereum inválido.
    """
    value = _require_text(address, "address")
    if not eth_address_valid(value)["valid"]:
        raise ValidationError("endereço Ethereum inválido")
    data = _request_json(f"{_BLOCKSCOUT}/addresses/{value}", _BLOCKSCOUT_HOST, fetcher)
    if data is None or not isinstance(data, dict):
        return {"address": value, "found": False}
    balance_wei = data.get("coin_balance")
    try:
        balance_eth = int(balance_wei) / 10**18 if balance_wei is not None else None
    except (TypeError, ValueError):
        balance_eth = None
    tx_page = _request_json(
        f"{_BLOCKSCOUT}/addresses/{value}/transactions", _BLOCKSCOUT_HOST, fetcher
    )
    transactions: list[dict[str, Any]] = []
    if isinstance(tx_page, dict):
        for item in tx_page.get("items") or []:
            if not isinstance(item, dict):
                continue
            transactions.append({
                "hash": item.get("hash"),
                "from": (item.get("from") or {}).get("hash"),
                "to": (item.get("to") or {}).get("hash"),
                "value_wei": item.get("value"),
                "status": item.get("status"),
                "timestamp": item.get("timestamp"),
                "block_number": item.get("block_number"),
            })
    return {
        "address": value,
        "found": True,
        "balance_wei": balance_wei,
        "balance_eth": balance_eth,
        "tx_count": data.get("tx_count"),
        "is_contract": bool(data.get("is_contract")),
        "transactions": transactions,
        "source": f"https://eth.blockscout.com/address/{value}",
    }


# ---------------------------------------------------------------------------
# Grafo de transações
# ---------------------------------------------------------------------------

def tx_graph_build(transactions: list[dict[str, Any]]) -> dict[str, Any]:
    """Monta um grafo de endereços/transações a partir de transações BTC/ETH.

    Cada transação vira um nó ``transaction`` ligado aos nós ``address``
    das entradas (``inputs``) e das saídas (``outputs``). Entradas sem
    endereço (coinbase) viram o nó ``coinbase``. Retorna
    ``{"nodes": [...], "edges": [...]}`` com nós
    ``{"id", "kind", ...}`` e arestas ``{"from", "to", "value", "kind"}``.
    Levanta ``ValidationError`` se a entrada não for uma lista de dicts.
    """
    if not isinstance(transactions, list) or any(
        not isinstance(tx, dict) for tx in transactions
    ):
        raise ValidationError("transactions deve ser uma lista de dicionários")
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def add_node(node_id: str, kind: str, **extra: Any) -> None:
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "kind": kind, **extra}

    for tx in transactions:
        txid = tx.get("txid") or tx.get("hash")
        if not isinstance(txid, str) or not txid:
            raise ValidationError("cada transação precisa de 'txid' ou 'hash'")
        add_node(txid, "transaction")
        for vin in tx.get("inputs") or tx.get("vin") or []:
            if not isinstance(vin, dict):
                continue
            sender = vin.get("address") or (vin.get("prevout") or {}).get("scriptpubkey_address")
            sender = sender or "coinbase"
            add_node(sender, "coinbase" if sender == "coinbase" else "address")
            edges.append({
                "from": sender,
                "to": txid,
                "value": vin.get("value_sats", (vin.get("prevout") or {}).get("value")),
                "kind": "input",
            })
        for vout in tx.get("outputs") or tx.get("vout") or []:
            if not isinstance(vout, dict):
                continue
            recipient = vout.get("address") or vout.get("scriptpubkey_address")
            if not recipient:
                continue
            add_node(recipient, "address")
            edges.append({
                "from": txid,
                "to": recipient,
                "value": vout.get("value_sats", vout.get("value")),
                "kind": "output",
            })
    return {"nodes": list(nodes.values()), "edges": edges}
