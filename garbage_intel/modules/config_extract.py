"""Extração de configuração de malware: DGA, C2, beacon e chaves.

Heurísticas passivas sobre dados já coletados (strings, domínios e
blobs fornecidos pelo operador): pontuação de DGA por entropia e
n-gramas, ranqueamento de candidatos a C2, extração de configuração de
beacon e de Cobalt Strike, localização de blob de configuração por
entropia, recuperação de chave XOR e extração de chaves embutidas.

Nada aqui se conecta a um C2, executa payload ou decifra dado de
terceiros sem o material fornecido pelo operador. As pontuações são
heurísticas e geram falsos positivos: domínios legítimos longos ou
aleatórios (CDNs, encurtadores) pontuam alto.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from typing import Any

from ..errors import ValidationError

__all__ = [
    "detect_dga_domains",
    "score_domain_dga",
    "extract_c2_candidates",
    "extract_beacon_config",
    "parse_cobalt_strike_config",
    "extract_config_blob",
    "recover_xor_key",
    "decrypt_xor_strings",
    "extract_embedded_keys",
]

MAX_DOMAINS = 10_000
MAX_ITEMS = 100_000
MAX_BYTES = 64 * 1024 * 1024
MIN_BLOB_SIZE = 16

_VOWELS = set("aeiou")
_COMMON_BIGRAMS = {
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es",
    "or", "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng",
    "se", "ha", "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri",
    "ro", "ic", "ne", "ea", "ce", "li", "ch", "ll", "be", "ma", "si", "om",
    "ur", "ca", "el", "ta", "la", "ns", "di", "fo", "pe", "pr", "ra", "wa",
}
_C2_PATH_HINTS = ("beacon", "gate", "connect", "c2", "cmd", "task", "checkin",
                  "check-in", "update", "config", "payload", "api/v1", "post",
                  "submit", "register", "hello", "ping")
_BEACON_KEYS = ("interval", "sleep", "beacon_interval", "jitter", "uris",
                "uri", "method", "user_agent", "useragent", "host", "port")


def _require_bytes(data: Any, name: str = "data") -> bytes:
    """Valida bytes dentro do limite."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{name} deve ser bytes")
    if len(data) > MAX_BYTES:
        raise ValidationError(f"{name} excede {MAX_BYTES} bytes")
    return data


def _require_str(value: Any, name: str) -> str:
    """Valida string não vazia."""
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value


def _entropy_bytes(data: bytes) -> float:
    """Entropia de Shannon de bytes."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _entropy_text(text: str) -> float:
    """Entropia de Shannon de um texto (por caractere)."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def score_domain_dga(domain: str) -> dict[str, Any]:
    """Pontua um domínio por probabilidade de ser DGA (0..1).

    Combina entropia do rótulo, proporção de vogais, runs de consoantes,
    cobertura de bigramas comuns e tamanho. Domínio legítimo típico
    pontua abaixo de 0.5; DGA aleatório, acima de 0.7.
    """
    domain = _require_str(domain, "domain").strip().lower()
    if len(domain) > 253:
        raise ValidationError("domain excede 253 caracteres")
    label = domain.split(".")[0]
    label = re.sub(r"[^a-z0-9-]", "", label)
    if len(label) < 3:
        return {"domain": domain, "score": 0.0, "likely_dga": False,
                "reasons": ["rotulo_muito_curto"]}
    entropy = _entropy_text(label)
    vowels = sum(1 for ch in label if ch in _VOWELS)
    vowel_ratio = vowels / len(label)
    consonant_runs = [len(run) for run in re.findall(r"[^aeiou0-9-]+", label)]
    max_consonant_run = max(consonant_runs) if consonant_runs else 0
    bigrams = [label[i:i + 2] for i in range(len(label) - 1)]
    common_ratio = (sum(1 for b in bigrams if b in _COMMON_BIGRAMS) / len(bigrams)) if bigrams else 0.0
    digits = sum(1 for ch in label if ch.isdigit()) / len(label)
    score = 0.0
    reasons: list[str] = []
    if entropy > 3.8:
        score += 0.3
        reasons.append("alta_entropia")
    elif entropy > 3.4:
        score += 0.15
    if vowel_ratio < 0.2:
        score += 0.2
        reasons.append("poucas_vogais")
    if max_consonant_run >= 5:
        score += 0.2
        reasons.append("sequencia_longa_consoantes")
    if common_ratio < 0.25:
        score += 0.2
        reasons.append("bigramas_incomuns")
    if len(label) >= 16:
        score += 0.1
        reasons.append("rotulo_longo")
    if digits > 0.3:
        score += 0.1
        reasons.append("muitos_digitos")
    score = round(min(score, 1.0), 3)
    return {"domain": domain, "score": score, "likely_dga": score >= 0.7,
            "reasons": reasons, "entropy": round(entropy, 3),
            "vowel_ratio": round(vowel_ratio, 3),
            "common_bigram_ratio": round(common_ratio, 3)}


def detect_dga_domains(domains: Any) -> dict[str, Any]:
    """Detecta domínios gerados por DGA numa lista de domínios.

    Pontua cada domínio com :func:`score_domain_dga` e sinaliza os
    prováveis (score >= 0.7). Retorna a lista ranqueada e os sinalizados.
    """
    if not isinstance(domains, (list, tuple)):
        raise ValidationError("domains deve ser uma lista")
    if len(domains) > MAX_DOMAINS:
        raise ValidationError(f"domains excede {MAX_DOMAINS} itens")
    scored: list[dict[str, Any]] = []
    for domain in domains:
        if not isinstance(domain, str):
            raise ValidationError("cada domínio deve ser uma string")
        scored.append(score_domain_dga(domain))
    scored.sort(key=lambda item: (-item["score"], item["domain"]))
    flagged = [item for item in scored if item["likely_dga"]]
    return {"scored": scored, "flagged": flagged, "flagged_count": len(flagged),
            "total": len(scored)}


def extract_c2_candidates(indicators: Any) -> dict[str, Any]:
    """Ranqueia candidatos a C2 (URLs/IPs com contexto de uso).

    Aceita lista de strings ou de dicionários ``{value, context, count}``.
    Pontua por: caminho suspeito (beacon/gate/cmd), porta incomum, uso
    de HTTP sem TLS, frequência de aparição e contexto (DNS, HTTP, string).
    """
    if not isinstance(indicators, (list, tuple)):
        raise ValidationError("indicators deve ser uma lista")
    if len(indicators) > MAX_ITEMS:
        raise ValidationError(f"indicators excede {MAX_ITEMS} itens")
    scored: list[dict[str, Any]] = []
    for item in indicators:
        if isinstance(item, str):
            value, context, count = item, "", 1
        elif isinstance(item, dict):
            value = str(item.get("value", item.get("url", item.get("host", ""))))
            context = str(item.get("context", item.get("source", "")))
            count = item.get("count", item.get("frequency", 1))
            count = count if isinstance(count, (int, float)) and not isinstance(count, bool) else 1
        else:
            raise ValidationError("cada indicador deve ser string ou dicionário")
        if not value:
            continue
        score = 0.0
        reasons: list[str] = []
        lowered = value.lower()
        if any(hint in lowered for hint in _C2_PATH_HINTS):
            score += 0.3
            reasons.append("caminho_suspeito")
        if re.search(r":(8080|8443|4443|4444|1337|8000|8888|9000|31337)\b", lowered):
            score += 0.2
            reasons.append("porta_incomum")
        if lowered.startswith("http://"):
            score += 0.15
            reasons.append("http_sem_tls")
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?(/.*)?$", lowered):
            score += 0.15
            reasons.append("ip_direto_sem_dominio")
        if count >= 5:
            score += 0.1
            reasons.append("alta_frequencia")
        if any(word in context.lower() for word in ("dns", "http", "beacon", "network")):
            score += 0.1
            reasons.append("contexto_rede")
        scored.append({"value": value, "context": context, "count": count,
                       "score": round(min(score, 1.0), 3), "reasons": reasons})
    scored.sort(key=lambda item: (-item["score"], -item["count"], item["value"]))
    return {"candidates": scored, "top": scored[0] if scored else None,
            "total": len(scored)}


def extract_beacon_config(data: Any) -> dict[str, Any]:
    """Extrai configuração de beacon (intervalo, jitter, URIs, método).

    Aceita dicionário com as chaves (``interval``/``sleep``, ``jitter``,
    ``uris``/``uri``, ``method``, ``user_agent``) ou texto/bytes com
    pares ``chave: valor`` / JSON. Sem dados reconhecíveis, retorna
    ``found=False``.
    """
    config: dict[str, Any] = {"found": False, "interval_seconds": None,
                              "jitter": None, "uris": [], "method": None,
                              "user_agent": None, "host": None, "port": None}
    if isinstance(data, dict):
        raw = {str(k).lower(): v for k, v in data.items()}
        interval = raw.get("interval", raw.get("sleep", raw.get("beacon_interval")))
        if isinstance(interval, (int, float)) and not isinstance(interval, bool):
            config["interval_seconds"] = float(interval)
        jitter = raw.get("jitter")
        if isinstance(jitter, (int, float)) and not isinstance(jitter, bool):
            config["jitter"] = float(jitter)
        uris = raw.get("uris", raw.get("uri", []))
        config["uris"] = [str(u) for u in uris] if isinstance(uris, (list, tuple)) else ([str(uris)] if uris else [])
        method = raw.get("method")
        config["method"] = str(method).upper() if method else None
        user_agent = raw.get("user_agent", raw.get("useragent"))
        config["user_agent"] = str(user_agent) if user_agent else None
        host = raw.get("host")
        config["host"] = str(host) if host else None
        port = raw.get("port")
        config["port"] = int(port) if isinstance(port, int) and not isinstance(port, bool) else None
    elif isinstance(data, (str, bytes)):
        text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
        import json as _json
        try:
            parsed = _json.loads(text)
            if isinstance(parsed, dict):
                return extract_beacon_config(parsed)
        except ValueError:
            pass
        match = re.search(r"(?:sleep|interval|beacon)[\"'\s:=]+(\d+(?:\.\d+)?)(?:\s*(s|sec|seconds|ms|m)\b)?", text, re.IGNORECASE)
        if match:
            value = float(match.group(1))
            unit = (match.group(2) or "s").lower()
            if unit == "ms":
                value /= 1000
            elif unit == "m":
                value *= 60
            config["interval_seconds"] = value
        match = re.search(r"jitter[\"'\s:=]+(0?\.\d+|\d+)", text, re.IGNORECASE)
        if match:
            config["jitter"] = float(match.group(1))
        config["uris"] = re.findall(r'["\'](/[A-Za-z0-9_./\-]{1,128})["\']', text)
        match = re.search(r"method[\"'\s:=]+(GET|POST|PUT|HEAD)", text, re.IGNORECASE)
        if match:
            config["method"] = match.group(1).upper()
        match = re.search(r"user[-_ ]agent[\"'\s:=]+([^\"'\n]{3,120})", text, re.IGNORECASE)
        if match:
            config["user_agent"] = match.group(1).strip()
    else:
        raise ValidationError("data deve ser dicionário, string ou bytes")
    config["found"] = bool(config["interval_seconds"] or config["uris"] or
                           config["jitter"] is not None or config["host"])
    return config


def parse_cobalt_strike_config(data: Any) -> dict[str, Any]:
    """Parseia configuração de beacon Cobalt Strike de amostra em análise.

    Aceita dicionário de campos já extraídos, texto/JSON com as chaves
    conhecidas (``beacon_type``, ``sleep``, ``jitter``, ``user_agent``,
    ``http_get_uri``, ``dns``, ``pipename``, ``spawnto``) ou bytes com
    strings legíveis contendo esses campos. Devolve os campos
    normalizados e uma confiança 0..1. Não se conecta a nenhum servidor.
    """
    result: dict[str, Any] = {
        "found": False, "confidence": 0.0, "beacon_type": None,
        "sleep_seconds": None, "jitter": None, "user_agent": None,
        "http_get_uri": None, "http_post_uri": None, "host": None,
        "port": None, "dns": None, "pipename": None, "spawnto": None,
        "watermark": None, "raw_fields": {},
    }
    fields: dict[str, Any] = {}
    if isinstance(data, dict):
        fields = {str(k).lower(): v for k, v in data.items()}
    elif isinstance(data, (str, bytes)):
        text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
        import json as _json
        try:
            parsed = _json.loads(text)
            if isinstance(parsed, dict):
                return parse_cobalt_strike_config(parsed)
        except ValueError:
            pass
        for key in ("beacon_type", "sleep", "jitter", "user_agent", "http_get_uri",
                    "http_post_uri", "host", "port", "dns", "pipename", "spawnto",
                    "watermark", "c2"):
            match = re.search(rf"{re.escape(key)}[\"'\s:=]+([^\"'{{\n,;]+)", text, re.IGNORECASE)
            if match:
                fields[key] = match.group(1).strip()
        if b"cobalt" in text.lower().encode("utf-8", "ignore") or "cobalt" in text.lower():
            fields["cobalt_marker"] = True
    else:
        raise ValidationError("data deve ser dicionário, string ou bytes")
    if not fields:
        return result
    result["raw_fields"] = {k: v for k, v in fields.items() if k != "cobalt_marker"}
    sleep = fields.get("sleep", fields.get("sleep_time"))
    if isinstance(sleep, (int, float)) and not isinstance(sleep, bool):
        result["sleep_seconds"] = float(sleep)
    elif isinstance(sleep, str) and sleep.isdigit():
        result["sleep_seconds"] = float(sleep)
    jitter = fields.get("jitter")
    if isinstance(jitter, (int, float)) and not isinstance(jitter, bool):
        result["jitter"] = float(jitter)
    elif isinstance(jitter, str):
        try:
            result["jitter"] = float(jitter)
        except ValueError:
            pass
    for key in ("beacon_type", "user_agent", "http_get_uri", "http_post_uri",
                "host", "dns", "pipename", "spawnto", "watermark"):
        if fields.get(key) is not None:
            result[key] = str(fields[key])
    port = fields.get("port")
    if isinstance(port, int) and not isinstance(port, bool):
        result["port"] = port
    elif isinstance(port, str) and port.isdigit():
        result["port"] = int(port)
    hits = sum(1 for key in ("beacon_type", "sleep", "jitter", "user_agent",
                             "http_get_uri", "pipename", "spawnto", "dns", "watermark")
               if fields.get(key) is not None)
    if fields.get("cobalt_marker"):
        hits += 1
    result["confidence"] = round(min(hits / 6.0, 1.0), 3)
    result["found"] = hits >= 2
    return result


def extract_config_blob(data: bytes, min_size: int = 64, entropy_threshold: float = 7.0) -> dict[str, Any]:
    """Localiza blob de configuração por heurística (entropia, marcadores).

    Varre os bytes em janelas e devolve regiões contíguas de alta
    entropia com tamanho mínimo, anotando marcadores conhecidos
    (``config``, ``beacon``, ``key``, ``AES``, ``http``) próximos.
    """
    data = _require_bytes(data)
    if not isinstance(min_size, int) or isinstance(min_size, bool) or min_size < MIN_BLOB_SIZE:
        raise ValidationError(f"min_size deve ser inteiro >= {MIN_BLOB_SIZE}")
    if not isinstance(entropy_threshold, (int, float)) or not 0 <= entropy_threshold <= 8:
        raise ValidationError("entropy_threshold deve estar entre 0 e 8")
    markers = (b"config", b"beacon", b"key", b"AES", b"http", b"C2", b"xor")
    blobs: list[dict[str, Any]] = []
    window = 256
    offset = 0
    while offset + window <= len(data):
        chunk = data[offset:offset + window]
        if _entropy_bytes(chunk) >= entropy_threshold:
            start = offset
            end = offset + window
            while end + window <= len(data) and _entropy_bytes(data[end:end + window]) >= entropy_threshold:
                end += window
            region = data[start:end]
            nearby = [m.decode("ascii") for m in markers
                      if m in data[max(0, start - 64):start] or m in data[end:end + 64]]
            blobs.append({"offset": start, "size": len(region),
                          "entropy": round(_entropy_bytes(region), 3),
                          "markers_nearby": nearby})
            offset = end
        else:
            offset += window
    blobs = [b for b in blobs if b["size"] >= min_size]
    return {"blobs": blobs, "count": len(blobs)}


def _english_score(text: bytes) -> float:
    """Pontuação de texto em inglês: imprimíveis + frequência de espaço/letras."""
    if not text:
        return 0.0
    printable = sum(1 for b in text if 32 <= b < 127 or b in (9, 10, 13))
    score = printable / len(text)
    score += 0.3 * (text.count(b" ") / len(text))
    score += 0.2 * (sum(1 for b in text if 97 <= b <= 122) / len(text))
    return score


def recover_xor_key(data: bytes, key_length: int) -> dict[str, Any]:
    """Recupera chave XOR de repetição por análise de frequência.

    Para cada posição da chave, testa os 256 valores e escolhe o que
    produz mais texto legível (espaço e letras minúsculas pesam mais).
    """
    data = _require_bytes(data)
    if not isinstance(key_length, int) or isinstance(key_length, bool) or not 1 <= key_length <= 64:
        raise ValidationError("key_length deve ser inteiro entre 1 e 64")
    if len(data) < key_length:
        raise ValidationError("data menor que key_length")
    key = bytearray()
    for position in range(key_length):
        column = data[position::key_length]
        best_byte, best_score = 0, -1.0
        for candidate in range(256):
            decrypted = bytes(b ^ candidate for b in column)
            score = _english_score(decrypted)
            if score > best_score:
                best_byte, best_score = candidate, score
        key.append(best_byte)
    return {"key": bytes(key), "key_hex": bytes(key).hex(),
            "key_length": key_length}


def decrypt_xor_strings(data: bytes, key: Any = None, key_length: int = 8) -> dict[str, Any]:
    """Decifra strings XOR com chave conhecida ou recuperada.

    ``key`` pode ser bytes ou string; sem chave, tenta comprimentos de
    1 até ``key_length`` e fica com o melhor texto. Devolve o texto
    decifrado (quando imprimível) e a chave usada.
    """
    data = _require_bytes(data)
    if key is None:
        best: dict[str, Any] | None = None
        for length in range(1, max(1, key_length) + 1):
            recovered = recover_xor_key(data, length)
            plain = bytes(b ^ recovered["key"][i % length] for i, b in enumerate(data))
            score = _english_score(plain)
            if best is None or score > best["score"]:
                best = {"plaintext": plain, "key": recovered["key"], "score": score,
                        "key_length": length}
        assert best is not None
        return {"plaintext": best["plaintext"],
                "text": best["plaintext"].decode("utf-8", "replace"),
                "key": best["key"], "key_hex": best["key"].hex(),
                "key_length": best["key_length"], "score": round(best["score"], 3)}
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValidationError("key deve ser bytes ou string não vazia")
    key = bytes(key)
    plain = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return {"plaintext": plain, "text": plain.decode("utf-8", "replace"),
            "key": key, "key_hex": key.hex(), "key_length": len(key),
            "score": round(_english_score(plain), 3)}


def extract_embedded_keys(data: bytes) -> dict[str, Any]:
    """Extrai chaves e IVs embutidos (AES, RSA, chaves de config).

    Procura blocos PEM, sequências hexadecimais longas e regiões de
    alta entropia com tamanhos típicos de chave (16/24/32 bytes para
    AES, 16 para IV). Devolve offset, tamanho, tipo e entropia.
    """
    data = _require_bytes(data)
    found: list[dict[str, Any]] = []
    for match in re.finditer(rb"-----BEGIN ([A-Z0-9 ]+)-----", data):
        found.append({"offset": match.start(), "size": None, "kind": "pem",
                      "label": match.group(1).decode("ascii", "replace"),
                      "entropy": None})
    for match in re.finditer(rb"[0-9a-fA-F]{32,128}", data):
        blob = match.group(0)
        if len(blob) % 2 != 0:
            continue
        try:
            raw = binascii.unhexlify(blob)
        except binascii.Error:
            continue
        if len(raw) in (16, 24, 32):
            found.append({"offset": match.start(), "size": len(raw),
                          "kind": "aes_key_hex" if len(raw) in (16, 24, 32) else "hex_key",
                          "label": None, "entropy": round(_entropy_bytes(raw), 3)})
    window = 32
    offset = 0
    while offset + window <= len(data):
        chunk = data[offset:offset + window]
        if _entropy_bytes(chunk) >= 7.5:
            found.append({"offset": offset, "size": window, "kind": "high_entropy_key_candidate",
                          "label": None, "entropy": round(_entropy_bytes(chunk), 3)})
            offset += window
        else:
            offset += 1
    found.sort(key=lambda item: item["offset"])
    return {"keys": found, "count": len(found)}
