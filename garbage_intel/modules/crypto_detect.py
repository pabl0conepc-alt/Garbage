"""Detecção de primitivas criptográficas em binários.

Procura constantes conhecidas (S-box AES, constantes SHA/MD5, expoentes
RSA), padrões de RC4, blobs base64/hex e codificações fora do padrão, e
recupera chaves XOR de 1 byte ou de repetição curta por análise de
frequência.

Tudo é passivo e offline: só lê bytes fornecidos pelo operador. Uma
constante encontrada indica que o algoritmo pode estar presente, não que
o binário o usa nem que é malicioso — bibliotecas legítimas contêm as
mesmas tabelas.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import struct
from collections import Counter
from typing import Any

from ..errors import ValidationError

__all__ = [
    "detect_aes_constants",
    "detect_rsa_constants",
    "detect_rc4_key_schedule",
    "detect_sha_constants",
    "recover_single_byte_xor",
    "bruteforce_repeating_xor",
    "detect_base64_blobs",
    "detect_hex_encoded_blobs",
    "detect_custom_encoding",
]

MAX_BYTES = 64 * 1024 * 1024

# Primeiros bytes da S-box AES (FIPS 197) e da S-box inversa.
_AES_SBOX_PREFIX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
_AES_INV_SBOX_PREFIX = bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")
_AES_RCON = bytes.fromhex("01020408102040801b36")
# Te0 (primeira tabela T do AES): primeiros 16 bytes.
_AES_TE0_PREFIX = bytes.fromhex("c66363a5f66363a5")

_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
)
_SHA1_H0 = bytes.fromhex("67452301efcdab8998badcfe10325476c3b9e667")
_MD5_CONSTANTS = (
    0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF, 0x4787C62A,
    0xA8304613, 0xFD469501, 0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE,
)

_ENGLISH_FREQ = {
    " ": 0.180, "e": 0.102, "t": 0.075, "a": 0.065, "o": 0.061, "n": 0.057,
    "i": 0.056, "r": 0.049, "s": 0.049, "h": 0.049, "d": 0.035, "l": 0.033,
    "u": 0.022, "c": 0.022, "m": 0.020, "f": 0.019, "w": 0.019, "y": 0.016,
    "p": 0.015, "b": 0.012, "v": 0.008, "k": 0.007, "x": 0.0015, "j": 0.001,
    "q": 0.001, "z": 0.0007,
}
# Probabilidade por byte para a log-verossimilhança (letras raras têm piso,
# para não dominarem a pontuação como fariam num qui-quadrado puro).
_BYTE_PROB: dict[int, float] = {32: 0.180}
for _ch, _p in _ENGLISH_FREQ.items():
    if _ch != " ":
        _BYTE_PROB[ord(_ch)] = _p
        _BYTE_PROB[ord(_ch.upper())] = _p * 0.1
for _ch in "0123456789":
    _BYTE_PROB[ord(_ch)] = 0.002
for _ch in ".,'!?;:-()":
    _BYTE_PROB[ord(_ch)] = 0.005


def _require_bytes(data: Any, name: str = "data") -> bytes:
    """Valida bytes dentro do limite."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{name} deve ser bytes")
    if len(data) > MAX_BYTES:
        raise ValidationError(f"{name} excede {MAX_BYTES} bytes")
    return data


def _entropy(data: bytes) -> float:
    """Entropia de Shannon."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _find_all(data: bytes, needle: bytes) -> list[int]:
    """Todos os offsets de ``needle`` em ``data``."""
    offsets: list[int] = []
    start = 0
    while True:
        found = data.find(needle, start)
        if found == -1:
            return offsets
        offsets.append(found)
        start = found + 1


def detect_aes_constants(data: bytes) -> dict[str, Any]:
    """Detecta constantes AES (S-box, S-box inversa, Rcon e Te0).

    Procura os prefixos conhecidos das tabelas. Cada acerto informa
    o tipo da constante e o offset.
    """
    data = _require_bytes(data)
    matches: list[dict[str, Any]] = []
    for kind, needle in (("aes_sbox", _AES_SBOX_PREFIX),
                         ("aes_inv_sbox", _AES_INV_SBOX_PREFIX),
                         ("aes_rcon", _AES_RCON),
                         ("aes_te0", _AES_TE0_PREFIX)):
        for offset in _find_all(data, needle):
            matches.append({"kind": kind, "offset": offset, "length": len(needle)})
    matches.sort(key=lambda item: item["offset"])
    return {"matches": matches, "count": len(matches),
            "likely_aes": len(matches) > 0}


def detect_rsa_constants(data: bytes) -> dict[str, Any]:
    """Detecta constantes RSA (expoentes e estruturas de chave).

    Procura expoentes públicos comuns (3, 17, 65537) em big/little
    endian, cabeçalhos PEM RSA e o padrão DER ``SEQUENCE + INTEGER``
    de chave pública.
    """
    data = _require_bytes(data)
    matches: list[dict[str, Any]] = []
    for exponent in (3, 17, 65537):
        for endian, label in (("big", "be"), ("little", "le")):
            needle = exponent.to_bytes(4, endian)
            for offset in _find_all(data, needle):
                matches.append({"kind": f"rsa_exponent_{exponent}_{label}",
                                "offset": offset, "length": 4})
    for needle, kind in ((b"-----BEGIN RSA PRIVATE KEY-----", "pem_rsa_private"),
                         (b"-----BEGIN RSA PUBLIC KEY-----", "pem_rsa_public"),
                         (b"-----BEGIN PUBLIC KEY-----", "pem_public"),
                         (b"-----BEGIN PRIVATE KEY-----", "pem_private")):
        for offset in _find_all(data, needle):
            matches.append({"kind": kind, "offset": offset, "length": len(needle)})
    der = re.compile(rb"\x30\x82[\x00-\xff]{2}\x02\x82\x01\x00\x02\x82\x01\x01\x00")
    for match in der.finditer(data):
        matches.append({"kind": "rsa_der_public_key", "offset": match.start(),
                        "length": match.end() - match.start()})
    matches.sort(key=lambda item: item["offset"])
    return {"matches": matches, "count": len(matches),
            "likely_rsa": len(matches) > 0}


def detect_rc4_key_schedule(data: bytes) -> dict[str, Any]:
    """Detecta padrões de RC4 (S-box de 256 bytes como permutação).

    Um estado RC4 é uma permutação de 0..255. Procura janelas de 256
    bytes que contenham cada valor exatamente uma vez, o que é
    improvável em dados aleatórios.
    """
    data = _require_bytes(data)
    matches: list[dict[str, Any]] = []
    window = 256
    offset = 0
    while offset + window <= len(data):
        chunk = data[offset:offset + window]
        if len(set(chunk)) == 256:
            matches.append({"kind": "rc4_sbox_permutation", "offset": offset,
                            "length": window})
            offset += window
        else:
            offset += 1
    return {"matches": matches, "count": len(matches),
            "likely_rc4": len(matches) > 0}


def _find_constant_sequence(data: bytes, constants: tuple[int, ...],
                            kind: str) -> list[dict[str, Any]]:
    """Procura 2+ constantes consecutivas (big e little endian)."""
    matches: list[dict[str, Any]] = []
    for endian in ("big", "little"):
        packed = b"".join(c.to_bytes(4, endian) for c in constants)
        start = 0
        while True:
            found = data.find(packed[:8], start)
            if found == -1:
                break
            run = 2
            while found + run * 4 + 4 <= len(data) and run < len(constants):
                value = int.from_bytes(data[found + run * 4:found + run * 4 + 4], endian)
                if value != constants[run]:
                    break
                run += 1
            matches.append({"kind": f"{kind}_{endian}", "offset": found,
                            "length": run * 4, "constants_found": run})
            start = found + 1
    return matches


def detect_sha_constants(data: bytes) -> dict[str, Any]:
    """Detecta constantes SHA/MD5 (tabelas K e valores iniciais).

    Procura sequências de constantes K do SHA-256, o H0 do SHA-1 e
    constantes da tabela do MD5, em ambas as endianness.
    """
    data = _require_bytes(data)
    matches: list[dict[str, Any]] = []
    matches.extend(_find_constant_sequence(data, _SHA256_K, "sha256_k"))
    matches.extend(_find_constant_sequence(data, _MD5_CONSTANTS, "md5_k"))
    for offset in _find_all(data, _SHA1_H0):
        matches.append({"kind": "sha1_h0_be", "offset": offset,
                        "length": len(_SHA1_H0), "constants_found": 5})
    for offset in _find_all(data, _SHA1_H0[::-1]):
        matches.append({"kind": "sha1_h0_le_reversed", "offset": offset,
                        "length": len(_SHA1_H0), "constants_found": 5})
    matches.sort(key=lambda item: item["offset"])
    return {"matches": matches, "count": len(matches),
            "likely_hash": len(matches) > 0}


def _chi_squared(text: bytes) -> float:
    """Média da log-verossimilhança negativa contra o inglês (menor é melhor).

    Qui-quadrado puro penaliza demais letras raras legítimas (q, x, j)
    em textos curtos, porque divide por frequências esperadas minúsculas;
    a log-verossimilhança com piso por byte não tem esse problema.
    """
    if not text:
        return float("inf")
    total = 0.0
    for byte in text:
        prob = _BYTE_PROB.get(byte, 0.0005 if 32 <= byte < 127 else 0.0001)
        total += -math.log(prob)
    return total / len(text)


def recover_single_byte_xor(data: bytes) -> dict[str, Any]:
    """Recupera chave XOR de 1 byte por análise de frequência.

    Testa os 256 valores e escolhe o que deixa o texto mais próximo
    do inglês (menor qui-quadrado). Devolve chave, texto e pontuação.
    """
    data = _require_bytes(data)
    if not data:
        raise ValidationError("data não pode ser vazia")
    best: dict[str, Any] | None = None
    for key in range(256):
        plain = bytes(b ^ key for b in data)
        score = _chi_squared(plain)
        if best is None or score < best["score"]:
            best = {"key": key, "key_hex": f"{key:02x}", "plaintext": plain,
                    "text": plain.decode("utf-8", "replace"), "score": round(score, 4)}
    assert best is not None
    return best


def _index_of_coincidence(data: bytes) -> float:
    """Índice de coincidência de um texto."""
    if len(data) < 2:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return sum(c * (c - 1) for c in counts.values()) / (total * (total - 1))


def bruteforce_repeating_xor(data: bytes, max_key_length: int = 16) -> dict[str, Any]:
    """Força bruta em XOR de chave repetida curta (frequência e IC).

    Para cada comprimento de 1 até ``max_key_length``, recupera a chave
    por coluna (como XOR de 1 byte) e pontua o texto resultante por
    qui-quadrado, com leve penalidade por chave longa. Devolve a melhor
    hipótese.
    """
    data = _require_bytes(data)
    if not data:
        raise ValidationError("data não pode ser vazia")
    if not isinstance(max_key_length, int) or isinstance(max_key_length, bool) \
            or not 1 <= max_key_length <= 32:
        raise ValidationError("max_key_length deve ser inteiro entre 1 e 32")
    best: dict[str, Any] | None = None
    for length in range(1, min(max_key_length, len(data)) + 1):
        key = bytearray()
        for position in range(length):
            column = data[position::length]
            best_byte, best_score = 0, float("inf")
            for candidate in range(256):
                plain = bytes(b ^ candidate for b in column)
                score = _chi_squared(plain)
                if score < best_score:
                    best_byte, best_score = candidate, score
            key.append(best_byte)
        plain = bytes(b ^ key[i % length] for i, b in enumerate(data))
        score = _chi_squared(plain) + 0.05 * length
        if best is None or score < best["score"]:
            best = {"key": bytes(key), "key_hex": bytes(key).hex(),
                    "key_length": length, "plaintext": plain,
                    "text": plain.decode("utf-8", "replace"),
                    "score": round(score, 4),
                    "index_of_coincidence": round(_index_of_coincidence(plain), 4)}
    assert best is not None
    return best


def detect_base64_blobs(data: bytes) -> dict[str, Any]:
    """Detecta blobs base64 longos no binário.

    Procura sequências >= 32 caracteres do alfabeto base64, valida a
    decodificação e informa entropia e uma prévia decodificada.
    """
    data = _require_bytes(data)
    matches: list[dict[str, Any]] = []
    pattern = re.compile(rb"[A-Za-z0-9+/]{32,}={0,2}")
    for match in pattern.finditer(data):
        blob = match.group(0)
        try:
            decoded = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(decoded) < 16:
            continue
        matches.append({"offset": match.start(), "length": len(blob),
                        "decoded_length": len(decoded),
                        "decoded_preview": decoded[:32].hex(),
                        "entropy": round(_entropy(decoded), 3)})
    return {"blobs": matches, "count": len(matches)}


def detect_hex_encoded_blobs(data: bytes) -> dict[str, Any]:
    """Detecta blobs hexadecimais longos no binário.

    Procura sequências >= 32 caracteres hexadecimais (tamanho par) e
    informa o conteúdo decodificado (prévia) e a entropia.
    """
    data = _require_bytes(data)
    matches: list[dict[str, Any]] = []
    pattern = re.compile(rb"[0-9a-fA-F]{32,}")
    for match in pattern.finditer(data):
        blob = match.group(0)
        if len(blob) % 2 != 0:
            blob = blob[:-1]
        if len(blob) < 32:
            continue
        try:
            decoded = binascii.unhexlify(blob)
        except binascii.Error:
            continue
        matches.append({"offset": match.start(), "length": len(blob),
                        "decoded_length": len(decoded),
                        "decoded_preview": decoded[:32].hex(),
                        "entropy": round(_entropy(decoded), 3)})
    return {"blobs": matches, "count": len(matches)}


def detect_custom_encoding(data: bytes) -> dict[str, Any]:
    """Detecta codificação customizada (alfabeto e entropia fora do padrão).

    Extrai tokens longos imprimíveis e sinaliza os que usam alfabeto
    incomum (fora de base64/hex/base32), têm alta entropia ou repetem
    um padrão curto — sinais de codificação própria ou ofuscação.
    """
    data = _require_bytes(data)
    standard = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
    suspicious: list[dict[str, Any]] = []
    for match in re.finditer(rb"[\x21-\x7e]{16,}", data):
        token = match.group(0).decode("ascii")
        chars = set(token)
        unusual = sorted(chars - standard)
        entropy = _entropy(match.group(0))
        if unusual or entropy > 5.5:
            suspicious.append({
                "offset": match.start(), "length": len(token),
                "token_preview": token[:64],
                "alphabet_size": len(chars),
                "unusual_chars": "".join(unusual),
                "entropy": round(entropy, 3),
            })
    return {"suspicious": suspicious, "count": len(suspicious)}
