"""Indicadores (IoC): extração, validação, normalização e defang.

Funções puras e offline para trabalhar com indicadores em texto livre e
em valores isolados: extração com reconhecimento de defang, validação de
formato por tipo, normalização (caixa, punycode, barras), defang/refang,
detecção de tipo, deduplicação e atribuição de confiança inicial.
Nenhuma função acessa a rede; resolução de DNS ou consultas externas
ficam fora deste módulo.

Limitação LGPD: os indicadores aqui são de infraestrutura (IPs,
domínios, URLs, hashes, e-mails genéricos) de fontes públicas; nada
aqui identifica pessoas nem usa dados pessoais restritos.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "ioc_extract_text",
    "ioc_validate_format",
    "ioc_normalize_value",
    "ioc_defang",
    "ioc_refang",
    "ioc_type_detect",
    "ioc_deduplicate",
    "ioc_confidence_assign",
    "ioc_hash_normalize",
    "ioc_domain_normalize",
    "ioc_ip_normalize",
]

MAX_TEXT = 1_000_000
_IOC_TYPES = ("ip", "domain", "url", "hash", "email", "file", "other")

# Reconhecimento de defang: hxxp, h**p, hxxps, [.], (.), [dot], {dot}.
_DEFANG_SCHEMES = {"hxxp": "http", "hxxps": "https", "h**p": "http", "h**ps": "https"}
_DOT_VARIANTS = re.compile(r"\s*(?:\[\.\]|\[\.\]|\(\.\)|\{dot\}|\[dot\]|\(\.\)|\s+dot\s+)\s*", re.IGNORECASE)

_URL_RE = re.compile(
    r"\b(?:https?|hxxps?|h\*\*ps?|ftp)://[^\s\"'<>]+", re.IGNORECASE
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+(?:@|\[@\]|\(\@\))[A-Za-z0-9.-]+(?:\.|\[\.\])[A-Za-z]{2,}\b"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{128}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,}|xn--[a-zA-Z0-9-]+)\b"
)
_HASH_ALGOS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

_CONFIDENCE_BY_SOURCE = {
    "cisa_kev": 95,
    "misp": 85,
    "alienvault_otx": 80,
    "abuse_ch": 85,
    "virustotal": 75,
    "interna": 70,
    "comunidade": 55,
    "desconhecida": 40,
}
_CONFIDENCE_BY_TYPE = {
    "hash": 10,
    "ip": 0,
    "domain": 0,
    "url": -5,
    "email": -5,
    "file": 0,
    "other": -10,
}


def _require_text(value: Any, field: str) -> str:
    """Valida um texto não vazio e devolve-o."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser um texto não vazio", field=field)
    return value


def _clean_url_tail(value: str) -> str:
    """Remove pontuação final que costuma grudar em URLs coladas em texto."""
    return value.rstrip(".,;:!?)]}\"'<")


def _defang_dots(value: str) -> str:
    """Restaura os pontos de um valor defanged (``[.]``, ``(.)``, ``dot``)."""
    result = _DOT_VARIANTS.sub(".", value)
    result = result.replace("[.]", ".").replace("(.)", ".")
    return result


def ioc_extract_text(text: str, *, types: list[str] | None = None) -> dict[str, Any]:
    """Extrai indicadores de um texto livre com defang automático reconhecido.

    Reconhece URLs (inclusive ``hxxp``), e-mails, IPs, hashes e domínios
    defanged (``[.]``, ``(.)``, ``dot``). Devolve os indicadores com o
    valor normalizado e a forma original encontrada.
    """
    text = _require_text(text, "text")
    if len(text) > MAX_TEXT:
        raise ValidationError(f"text excede {MAX_TEXT} caracteres", field="text")
    wanted = None
    if types is not None:
        if not isinstance(types, list):
            raise ValidationError("types deve ser uma lista", field="types")
        wanted = {str(t).lower() for t in types}
        unknown = wanted - set(_IOC_TYPES)
        if unknown:
            raise ValidationError(f"tipos desconhecidos: {', '.join(sorted(unknown))}", field="types")
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(ioc_type: str, raw: str) -> None:
        if wanted is not None and ioc_type not in wanted:
            return
        try:
            normalized = ioc_normalize_value(raw, ioc_type)
        except ValidationError:
            return
        key = (ioc_type, normalized.lower())
        if key in seen:
            return
        seen.add(key)
        found.append({"type": ioc_type, "value": normalized, "raw": raw})

    for match in _URL_RE.finditer(text):
        raw = _clean_url_tail(match.group(0))
        _add("url", raw)
    for match in _EMAIL_RE.finditer(text):
        _add("email", match.group(0))
    for match in _IP_RE.finditer(text):
        raw = match.group(0)
        try:
            ipaddress.ip_address(raw.split("/")[0])
        except ValueError:
            continue
        _add("ip", raw)
    for match in _HASH_RE.finditer(text):
        _add("hash", match.group(0))
    # Domínios: no texto com pontos restaurados, ignorando trechos que já
    # fazem parte de uma URL ou de um e-mail encontrado acima.
    defanged_text = _defang_dots(text)
    occupied = [(m.start(), m.end()) for m in _URL_RE.finditer(defanged_text)]
    occupied += [(m.start(), m.end()) for m in _EMAIL_RE.finditer(defanged_text)]

    def _inside_occupied(start: int, end: int) -> bool:
        return any(start >= s and end <= e for s, e in occupied)

    for match in _DOMAIN_RE.finditer(defanged_text):
        if _inside_occupied(match.start(), match.end()):
            continue
        candidate = match.group(0)
        # Evita capturar o TLD isolado de um endereço já tratado.
        if candidate.count(".") < 1:
            continue
        _add("domain", candidate)
    return {"indicators": found, "count": len(found), "text_length": len(text)}


def ioc_validate_format(value: str, ioc_type: str) -> dict[str, Any]:
    """Valida o formato de um indicador conforme seu tipo declarado."""
    value = _require_text(value, "value")
    if not isinstance(ioc_type, str) or ioc_type.lower() not in _IOC_TYPES:
        raise ValidationError(
            f"ioc_type deve ser um de: {', '.join(_IOC_TYPES)}", field="ioc_type"
        )
    ioc_type = ioc_type.lower()
    value = value.strip()
    valid = False
    reason = ""
    if ioc_type == "ip":
        try:
            ipaddress.ip_address(value.split("/")[0])
            if "/" in value:
                ipaddress.ip_network(value, strict=False)
            valid = True
        except ValueError:
            reason = "IP ou CIDR inválido"
    elif ioc_type == "domain":
        try:
            normalized = ioc_domain_normalize(value)
            valid = bool(_DOMAIN_RE.fullmatch(normalized))
            reason = "" if valid else "domínio inválido"
        except ValidationError as exc:
            reason = str(exc)
    elif ioc_type == "url":
        valid = bool(re.match(r"^https?://[^\s/$.?#].[^\s]*$", value, re.IGNORECASE))
        reason = "" if valid else "URL deve começar com http:// ou https://"
    elif ioc_type == "hash":
        valid = bool(re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}", value))
        reason = "" if valid else "hash deve ter 32, 40, 64 ou 128 hexadecimais"
    elif ioc_type == "email":
        valid = bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value))
        reason = "" if valid else "e-mail inválido"
    elif ioc_type == "file":
        valid = len(value) <= 255 and "/" not in value and "\\" not in value and value not in (".", "..")
        reason = "" if valid else "nome de arquivo inválido"
    else:
        valid = True
    return {"value": value, "type": ioc_type, "valid": valid, "reason": reason}


def ioc_normalize_value(value: str, ioc_type: str | None = None) -> str:
    """Normaliza o valor de um indicador (caixa, punycode, barras)."""
    value = _require_text(value, "value")
    value = value.strip()
    detected = ioc_type_detect(value)["type"] if ioc_type is None else ioc_type.lower()
    if detected == "url":
        refanged = ioc_refang(value)
        scheme, _, rest = refanged.partition("://")
        if not rest:
            return refanged
        scheme = scheme.lower()
        host, sep, path = rest.partition("/")
        host = ioc_domain_normalize(host) if host else host
        return scheme + "://" + host + (sep + path if sep else "")
    if detected == "domain":
        return ioc_domain_normalize(value)
    if detected == "ip":
        return ioc_ip_normalize(value)
    if detected == "hash":
        return ioc_hash_normalize(value)
    if detected == "email":
        refanged = ioc_refang(value)
        local, _, domain = refanged.partition("@")
        return local + "@" + ioc_domain_normalize(domain) if domain else refanged.lower()
    return value


def ioc_defang(value: str) -> str:
    """Converte um indicador para forma segura (defanged) para relatório."""
    value = _require_text(value, "value")
    value = value.strip()
    lowered = value.lower()
    for real, defanged in (("https://", "hxxps://"), ("http://", "hxxp://")):
        if lowered.startswith(real):
            value = defanged + value[len(real):]
            break
    value = value.replace("@", "[@]")
    value = value.replace(".", "[.]")
    return value


def ioc_refang(value: str) -> str:
    """Reverte um indicador defanged para a forma original validável."""
    value = _require_text(value, "value")
    value = value.strip()
    value = value.replace("[@]", "@").replace("(@)", "@")
    lowered = value.lower()
    for defanged, real in _DEFANG_SCHEMES.items():
        if lowered.startswith(defanged + "://"):
            value = real + "://" + value[len(defanged) + 3:]
            break
    value = _defang_dots(value)
    return value


def ioc_type_detect(value: str) -> dict[str, Any]:
    """Detecta o tipo de um indicador pelo padrão do valor."""
    value = _require_text(value, "value")
    value = value.strip()
    refanged = ioc_refang(value)
    detected: str | None = None
    detail: dict[str, Any] = {}
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}", value):
        detected = "hash"
        detail["algorithm"] = _HASH_ALGOS[len(value)]
    elif _URL_RE.match(refanged) or re.match(r"^hxxps?://", value, re.IGNORECASE):
        detected = "url"
    elif _EMAIL_RE.match(refanged) or "@" in refanged:
        detected = "email"
    elif _IP_RE.fullmatch(value) or "/" in value and _IP_RE.match(value):
        try:
            ipaddress.ip_address(value.split("/")[0])
            detected = "ip"
        except ValueError:
            detected = None
    if detected is None and _DOMAIN_RE.fullmatch(refanged):
        detected = "domain"
    if detected is None:
        detected = "other"
    return {"value": value, "type": detected, "detail": detail}


def ioc_deduplicate(indicators: list[dict[str, Any] | str]) -> dict[str, Any]:
    """Remove indicadores duplicados após normalização por tipo e valor."""
    if not isinstance(indicators, list):
        raise ValidationError("indicators deve ser uma lista", field="indicators")
    if len(indicators) > 100_000:
        raise ValidationError("indicators excede 100000 itens", field="indicators")
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    duplicates = 0
    for item in indicators:
        if isinstance(item, str):
            detected = ioc_type_detect(item)
            entry = {"type": detected["type"], "value": item}
        elif isinstance(item, dict):
            entry = dict(item)
            if "value" not in entry:
                raise ValidationError("indicador dict precisa de 'value'", field="indicators")
            if "type" not in entry:
                entry["type"] = ioc_type_detect(str(entry["value"]))["type"]
        else:
            raise ValidationError("indicador deve ser str ou dict", field="indicators")
        try:
            normalized = ioc_normalize_value(str(entry["value"]), str(entry["type"]).lower())
        except ValidationError:
            normalized = str(entry["value"]).strip().lower()
        key = (str(entry["type"]).lower(), normalized.lower())
        if key in unique:
            duplicates += 1
            continue
        unique[key] = {"type": str(entry["type"]).lower(), "value": normalized}
    return {
        "indicators": list(unique.values()),
        "count": len(unique),
        "duplicates_removed": duplicates,
        "total": len(indicators),
    }


def ioc_confidence_assign(ioc: dict[str, Any]) -> dict[str, Any]:
    """Atribui confiança inicial a um indicador pela fonte e pelo tipo."""
    if not isinstance(ioc, dict):
        raise ValidationError("ioc deve ser um dict", field="ioc")
    value = _require_text(ioc.get("value"), "ioc.value")
    ioc_type = str(ioc.get("type") or ioc_type_detect(value)["type"]).lower()
    if ioc_type not in _IOC_TYPES:
        raise ValidationError(f"ioc.type deve ser um de: {', '.join(_IOC_TYPES)}", field="ioc")
    source = str(ioc.get("source") or "desconhecida").lower()
    base = _CONFIDENCE_BY_SOURCE.get(source, 40)
    score = max(0, min(100, base + _CONFIDENCE_BY_TYPE.get(ioc_type, 0)))
    if ioc.get("first_seen") and ioc.get("last_seen"):
        score = min(100, score + 5)
    assigned = dict(ioc)
    assigned["type"] = ioc_type
    assigned["confidence"] = score
    assigned["confidence_reason"] = f"fonte {source} ({base}) + tipo {ioc_type} ({_CONFIDENCE_BY_TYPE.get(ioc_type, 0)})"
    return assigned


def ioc_hash_normalize(value: str) -> str:
    """Normaliza hashes para minúsculas e valida o tamanho por algoritmo."""
    value = _require_text(value, "value")
    value = value.strip().lower()
    if len(value) not in _HASH_ALGOS or not re.fullmatch(r"[0-9a-f]+", value):
        raise ValidationError(
            "hash deve ter 32 (md5), 40 (sha1), 64 (sha256) ou 128 (sha512) hexadecimais",
            field="value",
        )
    return value


def ioc_domain_normalize(value: str) -> str:
    """Normaliza domínios para forma canônica com punycode resolvido."""
    value = _require_text(value, "value")
    value = ioc_refang(value.strip().lower())
    value = value.rstrip(".")
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/")[0].split(":")[0]
    if not value or len(value) > 253:
        raise ValidationError("domínio inválido", field="value")
    labels = []
    for label in value.split("."):
        if not label:
            raise ValidationError("domínio com rótulo vazio", field="value")
        try:
            encoded = label.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValidationError(f"rótulo de domínio inválido: {label}", field="value")
        labels.append(encoded.lower())
    normalized = ".".join(labels)
    if not _DOMAIN_RE.fullmatch(normalized):
        raise ValidationError("domínio inválido", field="value")
    return normalized


def ioc_ip_normalize(value: str) -> str:
    """Normaliza endereços IP e CIDR para forma canônica."""
    value = _require_text(value, "value")
    value = value.strip()
    try:
        if "/" in value:
            network, _, prefix = value.partition("/")
            return str(ipaddress.ip_network(_strip_ipv4_zeros(network) + "/" + prefix, strict=False))
        return str(ipaddress.ip_address(_strip_ipv4_zeros(value)))
    except ValueError:
        raise ValidationError("IP ou CIDR inválido", field="value")


def _strip_ipv4_zeros(value: str) -> str:
    """Remove zeros à esquerda de octetos IPv4 (rejeitados por ipaddress)."""
    parts = value.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(str(int(p)) for p in parts)
    return value
