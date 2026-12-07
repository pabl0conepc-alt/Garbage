"""Certificados X.509: campos, auditoria e CT (lote B04, grupo B).

Funções passivas sobre certificados fornecidos pelo operador (PEM) e
sobre o índice público do crt.sh: extração de campos, janela de
validade, emissor/CA, auditoria de chave e assinatura, inventário de
extensões e SANs, SCTs de Certificate Transparency, revogação, padrões
de renovação, detecção de emissão indevida, CAA e reuso de chave.
A rede (só crt.sh) passa por ``garbage_intel.net.fetch``.

Limitação LGPD: só são usados dados de fontes públicas (certificados
fornecidos pelo operador e o índice público do crt.sh). Certificados
podem conter nomes de pessoas em sujeito/emissor; esses dados só são
tratados quando já são públicos, nunca são enriquecidos com dados
restritos e nunca são usados para identificar pessoas fora do contexto
da investigação do certificado. Nada de doxxing, nada de dado
restrito, nada que burle autenticação.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError
from .x509 import (
    WEAK_SIGNATURES,
    CertificateError,
    hostname_matches,
    parse_certificate,
)

FETCH: Callable[..., FetchResult] = net.fetch

CRTSH_HOST = "crt.sh"
CRTSH_URL = "https://crt.sh/"

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----"
)
_DOMAIN_RE = re.compile(
    r"\A(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\Z"
)

_SCT_OID = "1.3.6.1.4.1.11129.2.4.2"

# Curvas elípticas que o parser x509 não mapeia para bits (OID ou nome).
_EC_CURVE_BITS: dict[str, int] = {
    "P-192": 192,
    "1.2.840.10045.3.1.1": 192,
    "P-224": 224,
    "1.3.132.0.33": 224,
    "P-256": 256,
    "P-384": 384,
    "P-521": 521,
}

# CAs conhecidas: (trecho do emissor em minúsculas, nome canônico,
# domínio CAA, gratuita?). Tabela curada pública; pode ficar desatualizada.
_KNOWN_CAS: tuple[tuple[str, str, str, bool], ...] = (
    ("let's encrypt", "Let's Encrypt", "letsencrypt.org", True),
    ("letsencrypt", "Let's Encrypt", "letsencrypt.org", True),
    ("digicert", "DigiCert", "digicert.com", False),
    ("sectigo", "Sectigo", "sectigo.com", False),
    ("comodo", "Sectigo", "sectigo.com", False),
    ("globalsign", "GlobalSign", "globalsign.com", False),
    ("godaddy", "GoDaddy", "godaddy.com", False),
    ("cloudflare", "Cloudflare", "cloudflare.com", True),
    ("google trust", "Google Trust Services", "pki.goog", True),
    ("google", "Google Trust Services", "pki.goog", True),
    ("amazon", "Amazon Trust Services", "amazontrust.com", False),
    ("microsoft", "Microsoft", "microsoft.com", False),
    ("entrust", "Entrust", "entrust.net", False),
    ("zerossl", "ZeroSSL", "zerossl.com", True),
    ("buypass", "Buypass", "buypass.com", True),
    ("ssl.com", "SSL.com", "ssl.com", False),
    ("certum", "Certum", "certum.pl", False),
    ("actalis", "Actalis", "actalis.it", False),
    ("harica", "HARICA", "harica.gr", False),
    ("quovadis", "QuoVadis", "quovadisglobal.com", False),
    ("geotrust", "GeoTrust", "geotrust.com", False),
    ("thawte", "Thawte", "thawte.com", False),
    ("rapidssl", "RapidSSL", "rapidssl.com", False),
    ("symantec", "Symantec", "symantec.com", False),
    ("verisign", "VeriSign", "verisign.com", False),
    ("ssl-trust", "SSL-Trust", "ssl-trust.com", False),
)


def _identify_ca(issuer_text: str) -> dict[str, Any] | None:
    """Identifica uma CA conhecida no texto do emissor; ``None`` se desconhecida."""
    lowered = issuer_text.lower()
    for needle, name, caa_domain, free in _KNOWN_CAS:
        if needle in lowered:
            return {"name": name, "caa_domain": caa_domain, "free": free}
    return None


def _pem_blocks(cert_pem: str | bytes | bytearray) -> list[bytes]:
    """Extrai os blocos DER de um texto PEM (um ou vários certificados)."""
    if isinstance(cert_pem, (bytes, bytearray)):
        try:
            text = bytes(cert_pem).decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValidationError("o PEM do certificado não é ASCII válido") from exc
    elif isinstance(cert_pem, str):
        text = cert_pem
    else:
        raise ValidationError("o certificado precisa ser str ou bytes em PEM")
    blocks: list[bytes] = []
    for match in _PEM_BLOCK_RE.finditer(text):
        try:
            blocks.append(base64.b64decode(re.sub(r"\s+", "", match.group(1)), validate=True))
        except (binascii.Error, ValueError) as exc:
            raise ValidationError("bloco PEM de certificado com base64 inválido") from exc
    if not blocks:
        raise ValidationError("nenhum certificado PEM encontrado (esperado '-----BEGIN CERTIFICATE-----')")
    return blocks


def _parse_pem(cert_pem: str | bytes | bytearray, *, now: datetime | None = None) -> dict[str, Any]:
    """Faz o parse do primeiro certificado PEM e devolve o dicionário do x509."""
    try:
        return parse_certificate(_pem_blocks(cert_pem)[0], now=now)
    except CertificateError as exc:
        raise ValidationError(f"certificado inválido: {exc}") from exc


def _validate_domain(domain: str) -> str:
    """Normaliza e valida um domínio; levanta ``ValidationError`` se inválido."""
    if not isinstance(domain, str):
        raise ValidationError("o domínio precisa ser uma string")
    clean = domain.strip().lower().rstrip(".")
    if not clean or not _DOMAIN_RE.match(clean):
        raise ValidationError(f"domínio inválido: {domain!r}")
    return clean


def _crtsh_rows(domain: str, fetcher: Callable[..., FetchResult]) -> list[dict[str, Any]]:
    """Consulta o crt.sh e devolve as linhas JSON da busca por ``%.<domínio>``."""
    url = f"{CRTSH_URL}?q={quote('%.' + domain, safe='')}&output=json&exclude=expired"
    result = fetcher(
        url,
        headers={"Accept": "application/json"},
        allowed_hosts=(CRTSH_HOST,),
        max_bytes=16 * 1024 * 1024,
        timeout=25.0,
    )
    if result.status == 404:
        return []
    if result.status == 429:
        raise NetworkError("o crt.sh limitou a requisição (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"o crt.sh respondeu HTTP {result.status}")
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("o crt.sh devolveu JSON inválido") from exc
    if not isinstance(data, list):
        raise NetworkError("o crt.sh devolveu um JSON inesperado (esperada uma lista)")
    return [row for row in data if isinstance(row, dict)]


def _parse_crtsh_date(value: Any) -> datetime | None:
    """Faz o parse de uma data do crt.sh (``AAAA-MM-DDTHH:MM:SS``)."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def _crtsh_entries(domain: str, fetcher: Callable[..., FetchResult]) -> list[dict[str, Any]]:
    """Linhas do crt.sh normalizadas e ordenadas por ``not_before``."""
    entries: list[dict[str, Any]] = []
    for row in _crtsh_rows(domain, fetcher):
        entries.append({
            "id": row.get("id"),
            "issuer": str(row.get("issuer_name", "")),
            "common_name": str(row.get("common_name", "")),
            "name_value": str(row.get("name_value", "")),
            "not_before": _parse_crtsh_date(row.get("not_before")),
            "not_after": _parse_crtsh_date(row.get("not_after")),
            "not_before_raw": str(row.get("not_before", "")),
            "not_after_raw": str(row.get("not_after", "")),
        })
    entries.sort(key=lambda item: item["not_before"] or datetime.min.replace(tzinfo=timezone.utc))
    return entries


# --- Leitura DER mínima (só para a extensão SCT) ---------------------------


def _tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Lê um elemento DER e devolve (tag, início, fim do conteúdo, próximo)."""
    if offset + 2 > len(data):
        raise CertificateError("elemento DER truncado")
    tag = data[offset]
    length = data[offset + 1]
    position = offset + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or position + count > len(data):
            raise CertificateError("comprimento DER não suportado")
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    end = position + length
    if end > len(data):
        raise CertificateError("elemento DER além do contêiner")
    return tag, position, end, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    """Devolve os elementos filhos (tag, início, fim) de um contêiner DER."""
    items: list[tuple[int, int, int]] = []
    offset = start
    while offset < end:
        tag, content_start, content_end, offset = _tlv(data, offset)
        items.append((tag, content_start, content_end))
        if len(items) > 4096:
            raise CertificateError("elementos DER demais")
    return items


def _oid(raw: bytes) -> str:
    """Decodifica um OID DER para a forma pontuada."""
    if not raw:
        raise CertificateError("OID vazio")
    first = raw[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(part) for part in parts)


def _extension_raw_value(der: bytes, wanted_oid: str) -> bytes | None:
    """Conteúdo bruto (bytes do OCTET STRING) de uma extensão pelo OID."""
    try:
        _, cert_start, cert_end, _ = _tlv(der, 0)
        top = _children(der, cert_start, cert_end)
        tbs = _children(der, top[0][1], top[0][2])
        index = 1 if tbs and tbs[0][0] == 0xA0 else 0
        for tag, start, end in tbs[index + 6:]:
            if tag != 0xA3:
                continue
            for _, ext_start, ext_end in _children(der, *_children(der, start, end)[0][1:]):
                parts = _children(der, ext_start, ext_end)
                if not parts:
                    continue
                if _oid(der[parts[0][1] : parts[0][2]]) != wanted_oid:
                    continue
                _, value_start, value_end = parts[-1]
                return der[value_start:value_end]
    except (CertificateError, IndexError, ValueError):
        return None
    return None


def _parse_sct_list(raw: bytes) -> list[dict[str, Any]]:
    """Faz o parse de uma SignedCertificateTimestampList (RFC 6962)."""
    scts: list[dict[str, Any]] = []
    if len(raw) < 2:
        return scts
    total = int.from_bytes(raw[:2], "big")
    offset = 2
    end = min(2 + total, len(raw))
    while offset + 43 <= end:
        version = raw[offset]
        log_id = raw[offset + 1 : offset + 33].hex()
        timestamp_ms = int.from_bytes(raw[offset + 33 : offset + 41], "big")
        ext_len = int.from_bytes(raw[offset + 41 : offset + 43], "big")
        pos = offset + 43 + ext_len
        if pos + 4 > end:
            break
        hash_alg = raw[pos]
        sig_alg = raw[pos + 1]
        sig_len = int.from_bytes(raw[pos + 2 : pos + 4], "big")
        pos += 4 + sig_len
        if pos > end:
            break
        timestamp = datetime.fromtimestamp(timestamp_ms / 1000, tz=timezone.utc)
        scts.append({
            "version": version,
            "log_id": log_id,
            "timestamp_ms": timestamp_ms,
            "timestamp": timestamp.isoformat(),
            "hash_algorithm": hash_alg,
            "signature_algorithm": sig_alg,
        })
        offset = pos
    return scts


# ---------------------------------------------------------------------------
# 1-5. Campos, validade e emissor


def cert_field_extract(
    cert_pem: str | bytes | bytearray, *, now: datetime | None = None
) -> dict[str, Any]:
    """Extrai os campos principais de um certificado PEM.

    Devolve sujeito, emissor (texto, CN e organização), serial, versão,
    validade, se é autoassinado e os fingerprints SHA-256/SHA-1 e o
    hash SPKI (base64), úteis para correlação.
    """
    parsed = _parse_pem(cert_pem, now=now)
    return {
        "subject": parsed["subject"],
        "subject_cn": parsed["subject_cn"],
        "issuer": parsed["issuer"],
        "issuer_cn": parsed["issuer_cn"],
        "issuer_org": parsed["issuer_org"],
        "serial": parsed["serial"],
        "version": parsed["version"],
        "not_before": parsed["not_before"],
        "not_after": parsed["not_after"],
        "validity_days": parsed["validity_days"],
        "self_signed": bool(parsed["self_issued"]),
        "sha256": parsed["sha256"],
        "sha1": parsed["sha1"],
        "spki_sha256": parsed["spki_sha256"],
    }


def cert_validity_window(
    cert_pem: str | bytes | bytearray, *, now: datetime | None = None
) -> dict[str, Any]:
    """Calcula a janela de validade e a duração total de um certificado.

    Devolve início/fim, duração em dias, dias restantes e os status
    ``expired`` e ``not_yet_valid`` em relação ao momento informado
    (padrão: agora).
    """
    parsed = _parse_pem(cert_pem, now=now)
    return {
        "not_before": parsed["not_before"],
        "not_after": parsed["not_after"],
        "start": parsed["not_before"],
        "end": parsed["not_after"],
        "validity_days": parsed["validity_days"],
        "duration_days": parsed["validity_days"],
        "days_remaining": int(parsed["days_remaining"]),
        "expired": bool(parsed["expired"]),
        "not_yet_valid": bool(parsed["not_yet_valid"]),
    }


def cert_short_lived_detect(
    cert_pem: str | bytes | bytearray, *, threshold_days: int = 90
) -> dict[str, Any]:
    """Detecta certificado de vida curta (ex.: 90 dias, típico de ACME).

    Um certificado é de vida curta quando sua validade total é menor ou
    igual ao limiar (padrão 90 dias). ``acme_like`` marca validades
    entre 85 e 95 dias, o padrão do Let's Encrypt e de outras CAs ACME.
    """
    if isinstance(threshold_days, bool) or not isinstance(threshold_days, int) or not 1 <= threshold_days <= 3650:
        raise ValidationError("threshold_days deve ser um inteiro entre 1 e 3650", field="threshold_days")
    parsed = _parse_pem(cert_pem)
    validity = int(parsed["validity_days"])
    return {
        "short_lived": validity <= threshold_days,
        "validity_days": validity,
        "threshold_days": threshold_days,
        "acme_like": 85 <= validity <= 95,
    }


def cert_issuer_identify(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Identifica o emissor/CA de um certificado (tabela curada).

    Compara o emissor com uma tabela curada de CAs públicas e devolve
    o nome canônico, o domínio CAA e se a CA é gratuita. Emissor fora
    da tabela devolve ``known_ca`` ``False`` e o nome original.
    """
    parsed = _parse_pem(cert_pem)
    issuer = str(parsed["issuer"])
    found = _identify_ca(issuer) or _identify_ca(str(parsed["issuer_org"]))
    return {
        "issuer": issuer,
        "issuer_cn": parsed["issuer_cn"],
        "issuer_org": parsed["issuer_org"],
        "ca": found["name"] if found else None,
        "caa_domain": found["caa_domain"] if found else None,
        "free_ca": bool(found["free"]) if found else False,
        "known_ca": found is not None,
    }


def cert_ca_type_classify(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Classifica a CA (pública, privada, gratuita, interna).

    ``public``: emissor numa CA pública conhecida; ``free``: CA pública
    gratuita (ex.: Let's Encrypt); ``private``: certificado
    autoassinado ou emissor interno; ``unknown``: emissor não
    reconhecido e não autoassinado.
    """
    parsed = _parse_pem(cert_pem)
    issuer = str(parsed["issuer"])
    found = _identify_ca(issuer) or _identify_ca(str(parsed["issuer_org"]))
    self_signed = bool(parsed["self_issued"])
    lowered = issuer.lower()
    if found and found["free"]:
        ca_type = "free"
    elif found:
        ca_type = "public"
    elif self_signed:
        ca_type = "private"
    elif any(word in lowered for word in ("internal", "interna", "private", "privada", "local", "intranet")):
        ca_type = "private"
    else:
        ca_type = "unknown"
    return {
        "issuer": issuer,
        "issuer_cn": parsed["issuer_cn"],
        "ca": found["name"] if found else None,
        "ca_type": ca_type,
        "free": ca_type == "free",
        "self_signed": self_signed,
        "known_ca": found is not None,
    }


# ---------------------------------------------------------------------------
# 6-9. Chave, assinatura e extensões


def cert_key_algorithm_audit(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Audita algoritmo e tamanho da chave (RSA, ECDSA, Ed25519).

    RSA abaixo de 2048 bits e curvas elípticas abaixo de 256 bits são
    fracas; Ed25519/Ed448 são considerados fortes. Curva desconhecida
    (0 bits) é ``unknown``.
    """
    parsed = _parse_pem(cert_pem)
    key = parsed.get("public_key") or {}
    algorithm = str(key.get("algorithm", "unknown"))
    bits = int(key.get("bits") or 0)
    curve = str(key.get("curve") or "")
    if algorithm == "EC" and bits == 0:
        bits = _EC_CURVE_BITS.get(curve, 0)
    issues: list[str] = []
    if algorithm == "RSA" and bits < 2048:
        issues.append(f"chave RSA de {bits} bits (mínimo recomendado: 2048)")
    elif algorithm == "EC" and bits == 0:
        issues.append("curva elíptica desconhecida")
    elif algorithm == "EC" and bits < 256:
        issues.append(f"curva elíptica de {bits} bits (mínimo recomendado: 256)")
    elif algorithm == "unknown":
        issues.append("algoritmo de chave pública não reconhecido")
    assessment = "unknown" if (algorithm == "EC" and bits == 0) or algorithm == "unknown" else ("weak" if issues else "ok")
    return {
        "algorithm": algorithm,
        "bits": bits,
        "curve": curve,
        "assessment": assessment,
        "issues": issues,
        "weak": bool(issues),
    }


def cert_signature_algorithm_audit(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Audita o algoritmo de assinatura (SHA-256, SHA-1 obsoleto).

    SHA-1 e MD5 são fracos/obsoletos; SHA-256, SHA-384, SHA-512 e
    ECDSA com SHA-2 são considerados adequados.
    """
    parsed = _parse_pem(cert_pem)
    algorithm = str(parsed.get("signature_algorithm", ""))
    weak = algorithm in WEAK_SIGNATURES or "sha1" in algorithm.lower() or "md5" in algorithm.lower()
    return {
        "signature_algorithm": algorithm,
        "algorithm": algorithm,
        "weak": weak,
        "deprecated": weak,
        "assessment": "weak" if weak else "ok",
    }


def cert_extension_inventory(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Inventaria as extensões do certificado.

    Lista as extensões conhecidas (SAN, basicConstraints, keyUsage,
    extendedKeyUsage, AIA, CRL DP e SCT embutido) com presença e
    valores, e a contagem de extensões presentes.
    """
    parsed = _parse_pem(cert_pem)
    san = parsed.get("san") or {}
    has_aia = bool(parsed.get("ocsp") or parsed.get("ca_issuers"))
    extensions = [
        {"name": "subjectAltName", "present": bool(san.get("dns") or san.get("ip") or san.get("email") or san.get("uri"))},
        {"name": "basicConstraints", "present": bool(parsed.get("ca")), "ca": bool(parsed.get("ca"))},
        {"name": "keyUsage", "present": bool(parsed.get("key_usage"))},
        {"name": "extendedKeyUsage", "present": bool(parsed.get("extended_key_usage"))},
        {"name": "authorityInfoAccess", "present": has_aia},
        {"name": "crlDistributionPoints", "present": bool(parsed.get("crl"))},
        {"name": "signedCertificateTimestampList", "present": bool(parsed.get("sct_embedded"))},
    ]
    return {
        "extensions": extensions,
        "present": [item["name"] for item in extensions if item["present"]],
        "count": sum(1 for item in extensions if item["present"]),
        "san": san,
        "is_ca": bool(parsed.get("ca")),
        "key_usage": list(parsed.get("key_usage") or []),
        "extended_key_usage": list(parsed.get("extended_key_usage") or []),
        "ocsp_urls": list(parsed.get("ocsp") or []),
        "ca_issuer_urls": list(parsed.get("ca_issuers") or []),
        "crl_urls": list(parsed.get("crl") or []),
        "sct_embedded": bool(parsed.get("sct_embedded")),
    }


def cert_key_usage_audit(
    cert_pem: str | bytes | bytearray, *, expected: list[str] | None = None
) -> dict[str, Any]:
    """Verifica keyUsage e extendedKeyUsage contra o uso esperado.

    Sem ``expected``, aplica checagens heurísticas: CA sem
    ``keyCertSign``, folha sem ``digitalSignature`` e folha sem EKU.
    Com ``expected`` (lista de usos de chave), verifica cada uso
    esperado e devolve os faltantes.
    """
    parsed = _parse_pem(cert_pem)
    key_usage = list(parsed.get("key_usage") or [])
    eku = list(parsed.get("extended_key_usage") or [])
    is_ca = bool(parsed.get("ca"))
    issues: list[str] = []
    if is_ca and "keyCertSign" not in key_usage:
        issues.append("CA sem keyCertSign no keyUsage")
    if not is_ca and "digitalSignature" not in key_usage:
        issues.append("folha sem digitalSignature no keyUsage")
    if not is_ca and not eku:
        issues.append("folha sem extendedKeyUsage")
    missing_expected: list[str] = []
    if expected is not None:
        if not isinstance(expected, list) or not all(isinstance(item, str) for item in expected):
            raise ValidationError("expected deve ser uma lista de strings", field="expected")
        missing_expected = [item for item in expected if item not in key_usage]
        if missing_expected:
            issues.append(f"usos esperados ausentes no keyUsage: {', '.join(missing_expected)}")
    return {
        "key_usage": key_usage,
        "extended_key_usage": eku,
        "is_ca": is_ca,
        "expected": list(expected) if expected is not None else None,
        "missing_expected": missing_expected,
        "matches_expected": not missing_expected if expected is not None else None,
        "issues": issues,
        "ok": not issues,
    }


# ---------------------------------------------------------------------------
# 10-14. SANs e CT


def cert_san_inventory(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Inventaria os SANs por tipo (DNS, IP, e-mail, URI)."""
    parsed = _parse_pem(cert_pem)
    san = parsed.get("san") or {}
    dns = list(san.get("dns") or [])
    ips = list(san.get("ip") or [])
    emails = list(san.get("email") or [])
    uris = list(san.get("uri") or [])
    return {
        "dns": dns,
        "ip": ips,
        "email": emails,
        "uri": uris,
        "by_type": {"dns": len(dns), "ip": len(ips), "email": len(emails), "uri": len(uris)},
        "total": len(dns) + len(ips) + len(emails) + len(uris),
    }


def cert_san_wildcard_count(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Conta SANs wildcard de um certificado."""
    parsed = _parse_pem(cert_pem)
    san = parsed.get("san") or {}
    dns = list(san.get("dns") or [])
    wildcards = sorted({name for name in dns if name.startswith("*.")})
    return {
        "wildcards": wildcards,
        "wildcard_count": len(wildcards),
        "total_dns": len(dns),
        "wildcard_ratio": (len(wildcards) / len(dns)) if dns else 0.0,
    }


def cert_san_depth_profile(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Mede a profundidade dos SANs (níveis de subdomínio cobertos).

    A profundidade é o número de rótulos do nome sem o ``*.`` do
    curinga. Ex.: ``*.static.example.com`` tem profundidade 3.
    """
    parsed = _parse_pem(cert_pem)
    san = parsed.get("san") or {}
    dns = list(san.get("dns") or [])
    depths: dict[int, int] = {}
    deepest: list[str] = []
    max_depth = 0
    for name in dns:
        base = name[2:] if name.startswith("*.") else name
        depth = len([label for label in base.split(".") if label])
        depths[depth] = depths.get(depth, 0) + 1
        if depth > max_depth:
            max_depth = depth
            deepest = [name]
        elif depth == max_depth and depth:
            deepest.append(name)
    total = len(dns)
    avg = (sum(depth * count for depth, count in depths.items()) / total) if total else 0.0
    return {
        "max_depth": max_depth,
        "min_depth": min(depths) if depths else 0,
        "avg_depth": avg,
        "depths": {str(depth): count for depth, count in sorted(depths.items())},
        "deepest": sorted(deepest),
        "total_dns": total,
    }


def cert_transparency_scts(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Extrai os SCTs embutidos no certificado (logs CT e timestamps).

    Faz o parse da extensão SCT (OID 1.3.6.1.4.1.11129.2.4.2) e devolve
    um item por SCT com o id do log (hex), o timestamp (ms e ISO) e a
    versão. Sem a extensão, a lista vem vazia.
    """
    der = _pem_blocks(cert_pem)[0]
    try:
        parse_certificate(der)
    except CertificateError as exc:
        raise ValidationError(f"certificado inválido: {exc}") from exc
    raw = _extension_raw_value(der, _SCT_OID)
    scts = _parse_sct_list(raw) if raw is not None else []
    log_ids = sorted({item["log_id"] for item in scts})
    return {
        "scts": scts,
        "count": len(scts),
        "embedded": bool(scts),
        "distinct_logs": len(log_ids),
        "log_ids": log_ids,
    }


def cert_ct_log_coverage(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Mede a cobertura de logs CT de um certificado.

    Conta os SCTs embutidos e os logs distintos: nenhum SCT é
    ``none``, um só é ``single`` e dois ou mais são ``multiple``.
    Navegadores exigem ao menos 2 SCTs; ``meets_minimum`` reflete isso.
    """
    result = cert_transparency_scts(cert_pem)
    count = result["count"]
    coverage = "none" if count == 0 else ("single" if count == 1 else "multiple")
    return {
        "sct_count": count,
        "distinct_log_count": result["distinct_logs"],
        "distinct_logs": result["log_ids"],
        "embedded": result["embedded"],
        "coverage": coverage,
        "meets_minimum": count >= 2,
    }


# ---------------------------------------------------------------------------
# 15-19. Revogação e fingerprints


def cert_revocation_status_hint(revocation_data: Any) -> dict[str, Any]:
    """Aponta o status de revogação via OCSP/CRL a partir de dados fornecidos.

    Função puramente offline: recebe um dict com ``ocsp_status``
    (``good``/``revoked``/``unknown``), ``crl_status``, ``revoked``
    (bool), ``serial`` e ``crl_revoked_serials`` (lista de seriais
    revogados). Devolve ``revoked``, ``good`` ou ``unknown`` com as
    evidências que decidiram.
    """
    if not isinstance(revocation_data, dict):
        raise ValidationError("revocation_data deve ser um dict", field="revocation_data")
    ocsp_status = str(revocation_data.get("ocsp_status") or "unknown").lower()
    crl_status = str(revocation_data.get("crl_status") or "unknown").lower()
    serial = str(revocation_data.get("serial") or "")
    revoked_serials = revocation_data.get("crl_revoked_serials") or []
    if not isinstance(revoked_serials, list):
        raise ValidationError("crl_revoked_serials deve ser uma lista", field="revocation_data")
    evidence: list[str] = []
    revoked = bool(revocation_data.get("revoked"))
    if ocsp_status == "revoked":
        revoked = True
        evidence.append("OCSP respondeu revoked")
    if serial and serial.lower() in {str(item).lower() for item in revoked_serials}:
        revoked = True
        evidence.append("serial presente na CRL")
    if ocsp_status == "good":
        evidence.append("OCSP respondeu good")
    if crl_status == "good":
        evidence.append("CRL não lista o serial")
    if revoked:
        status = "revoked"
    elif ocsp_status == "good" or crl_status == "good":
        status = "good"
    else:
        status = "unknown"
        evidence.append("sem evidência de revogação nem de validade")
    return {
        "status": status,
        "revoked": revoked,
        "ocsp_status": ocsp_status,
        "crl_status": crl_status,
        "serial": serial or None,
        "evidence": evidence,
    }


def cert_ocsp_url_extract(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Extrai a URL OCSP do AIA do certificado."""
    parsed = _parse_pem(cert_pem)
    urls = list(parsed.get("ocsp") or [])
    return {"ocsp_urls": urls, "urls": urls, "count": len(urls)}


def cert_crl_url_extract(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Extrai as URLs de CRL do certificado."""
    parsed = _parse_pem(cert_pem)
    urls = list(parsed.get("crl") or [])
    return {"crl_urls": urls, "urls": urls, "count": len(urls)}


def cert_fingerprint_sha1(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Calcula o fingerprint SHA-1 do certificado (correlação legada)."""
    parsed = _parse_pem(cert_pem)
    return {
        "sha1": parsed["sha1"],
        "fingerprint": parsed["sha1"],
        "algorithm": "sha1",
        "subject": parsed["subject"],
    }


def cert_fingerprint_md5(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Calcula o fingerprint MD5 do certificado (correlação com intel antiga)."""
    der = _pem_blocks(cert_pem)[0]
    try:
        parsed = parse_certificate(der)
    except CertificateError as exc:
        raise ValidationError(f"certificado inválido: {exc}") from exc
    digest = hashlib.md5(der).hexdigest()
    return {
        "md5": digest,
        "fingerprint": digest,
        "algorithm": "md5",
        "subject": parsed["subject"],
    }


# ---------------------------------------------------------------------------
# 20-25. Histórico no crt.sh e cobertura


def cert_issuer_change_detect(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Detecta mudança de emissor entre certificados do mesmo domínio.

    Ordena os certificados do crt.sh por emissão e lista cada troca de
    emissor, com a data da mudança. Sem troca, ``changes`` vem vazio.
    """
    clean = _validate_domain(domain)
    entries = _crtsh_entries(clean, fetcher)
    issuers = [
        {"id": item["id"], "issuer": item["issuer"], "not_before": item["not_before_raw"], "not_after": item["not_after_raw"]}
        for item in entries
    ]
    changes: list[dict[str, Any]] = []
    previous: dict[str, Any] | None = None
    for item in issuers:
        if previous is not None and item["issuer"] != previous["issuer"]:
            changes.append({
                "from": previous["issuer"],
                "to": item["issuer"],
                "date": item["not_before"],
                "certificate_id": item["id"],
            })
        previous = item
    return {
        "domain": clean,
        "issuers": issuers,
        "changes": changes,
        "change_count": len(changes),
        "current_issuer": issuers[-1]["issuer"] if issuers else None,
        "previous_issuer": issuers[-2]["issuer"] if len(issuers) >= 2 else None,
        "total_certificates": len(issuers),
    }


def cert_renewal_pattern(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Analisa o padrão de renovação (intervalo, sobreposição entre certs).

    A partir das emissões do crt.sh, calcula os intervalos em dias entre
    emissões sucessivas e as sobreposições de validade entre um
    certificado e o seguinte (renovação antecipada).
    """
    clean = _validate_domain(domain)
    entries = _crtsh_entries(clean, fetcher)
    certificates = [
        {"id": item["id"], "issuer": item["issuer"], "common_name": item["common_name"],
         "not_before": item["not_before_raw"], "not_after": item["not_after_raw"]}
        for item in entries
    ]
    intervals: list[int] = []
    overlaps: list[dict[str, Any]] = []
    for previous, current in zip(entries, entries[1:]):
        if previous["not_before"] and current["not_before"]:
            intervals.append((current["not_before"] - previous["not_before"]).days)
        if previous["not_after"] and current["not_before"] and current["not_before"] < previous["not_after"]:
            overlaps.append({
                "certificate_id": current["id"],
                "previous_id": previous["id"],
                "overlap_days": (previous["not_after"] - current["not_before"]).days,
            })
    return {
        "domain": clean,
        "certificates": certificates,
        "renewal_count": len(certificates),
        "intervals_days": intervals,
        "avg_interval_days": (sum(intervals) / len(intervals)) if intervals else None,
        "min_interval_days": min(intervals) if intervals else None,
        "max_interval_days": max(intervals) if intervals else None,
        "overlaps": overlaps,
        "overlap_count": len(overlaps),
    }


def cert_overlap_detect(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Detecta certificados válidos simultaneamente para o mesmo domínio.

    Compara todos os pares de certificados do crt.sh: dois certificados
    se sobrepõem quando suas janelas de validade se cruzam.
    """
    clean = _validate_domain(domain)
    entries = _crtsh_entries(clean, fetcher)
    pairs: list[dict[str, Any]] = []
    for index, first in enumerate(entries):
        for second in entries[index + 1:]:
            if not all([first["not_before"], first["not_after"], second["not_before"], second["not_after"]]):
                continue
            start = max(first["not_before"], second["not_before"])
            end = min(first["not_after"], second["not_after"])
            if start < end:
                pairs.append({
                    "id_a": first["id"],
                    "id_b": second["id"],
                    "issuer_a": first["issuer"],
                    "issuer_b": second["issuer"],
                    "overlap_days": (end - start).days,
                    "overlap_start": start.date().isoformat(),
                    "overlap_end": end.date().isoformat(),
                })
    return {
        "domain": clean,
        "overlapping_pairs": pairs,
        "overlap_count": len(pairs),
        "has_overlap": bool(pairs),
        "total_certificates": len(entries),
    }


def cert_misissuance_hint(
    domain: str,
    *,
    expected_issuers: list[str] | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Aponta indícios de emissão indevida (emissor inesperado, SAN estranho).

    Marca certificados do crt.sh com emissor fora da lista esperada
    (quando informada) ou fora da tabela de CAs conhecidas, e SANs que
    apontam para domínios fora do domínio investigado. São indícios,
    não prova de emissão indevida.
    """
    clean = _validate_domain(domain)
    if expected_issuers is not None and (
        not isinstance(expected_issuers, list)
        or not all(isinstance(item, str) for item in expected_issuers)
    ):
        raise ValidationError("expected_issuers deve ser uma lista de strings", field="expected_issuers")
    entries = _crtsh_entries(clean, fetcher)
    expected = [item.lower() for item in expected_issuers] if expected_issuers else None
    suspicious: list[dict[str, Any]] = []
    unexpected_issuers: list[str] = []
    foreign_names: list[str] = []
    suffix = "." + clean
    for item in entries:
        reasons: list[str] = []
        issuer_lower = item["issuer"].lower()
        if expected is not None and not any(word in issuer_lower for word in expected):
            reasons.append("issuer_unexpected")
            if item["issuer"] not in unexpected_issuers:
                unexpected_issuers.append(item["issuer"])
        elif expected is None and not _identify_ca(item["issuer"]):
            reasons.append("issuer_unknown")
            if item["issuer"] not in unexpected_issuers:
                unexpected_issuers.append(item["issuer"])
        for raw in item["name_value"].splitlines():
            name = raw.strip().lower().rstrip(".").lstrip("*.")
            if name and name != clean and not name.endswith(suffix):
                reasons.append(f"foreign_san:{name}")
                if name not in foreign_names:
                    foreign_names.append(name)
        if reasons:
            suspicious.append({
                "id": item["id"],
                "issuer": item["issuer"],
                "common_name": item["common_name"],
                "not_before": item["not_before_raw"],
                "reasons": sorted(set(reasons)),
            })
    return {
        "domain": clean,
        "suspicious": suspicious,
        "suspicious_count": len(suspicious),
        "unexpected_issuers": unexpected_issuers,
        "foreign_names": sorted(foreign_names),
        "total_certificates": len(entries),
    }


def cert_domain_coverage_map(
    cert_pem: str | bytes | bytearray, hostnames: list[str]
) -> dict[str, Any]:
    """Mapeia quais hosts um certificado cobre (SANs × subdomínios conhecidos).

    Testa cada hostname informado contra os SANs do certificado
    (curinga cobre só um nível). Devolve cobertos, descobertos e a
    fração de cobertura.
    """
    if not isinstance(hostnames, list) or not all(isinstance(item, str) for item in hostnames):
        raise ValidationError("hostnames deve ser uma lista de strings", field="hostnames")
    parsed = _parse_pem(cert_pem)
    san = parsed.get("san") or {}
    names = list(san.get("dns") or [])
    covered: list[str] = []
    uncovered: list[str] = []
    for host in hostnames:
        clean = host.strip().lower().rstrip(".")
        if not clean:
            raise ValidationError("hostname vazio na lista", field="hostnames")
        (covered if hostname_matches(clean, names) else uncovered).append(clean)
    total = len(hostnames)
    return {
        "subject": parsed["subject"],
        "san_dns": names,
        "covered": covered,
        "uncovered": uncovered,
        "covered_count": len(covered),
        "total": total,
        "coverage_ratio": (len(covered) / total) if total else 1.0,
    }


def cert_ct_volume_profile(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Traça o perfil de volume de emissões em CT por período.

    Agrupa as emissões do crt.sh por mês (``AAAA-MM``) e aponta o mês
    de pico. Um pico súbito pode indicar emissão em massa ou automação
    nova no domínio.
    """
    clean = _validate_domain(domain)
    entries = _crtsh_entries(clean, fetcher)
    by_month: dict[str, int] = {}
    for item in entries:
        if item["not_before"] is None:
            continue
        month = item["not_before"].strftime("%Y-%m")
        by_month[month] = by_month.get(month, 0) + 1
    peak_month = max(by_month.items(), key=lambda pair: pair[1])[0] if by_month else None
    return {
        "domain": clean,
        "by_month": dict(sorted(by_month.items())),
        "total": len(entries),
        "months": len(by_month),
        "peak_month": peak_month,
        "peak_count": by_month.get(peak_month, 0) if peak_month else 0,
    }


# ---------------------------------------------------------------------------
# 26-31. Escopo de curinga, cadeia, CAA, entrada CT e reuso de chave


def cert_wildcard_scope_audit(
    cert_pem: str | bytes | bytearray, hostnames: list[str] | None = None
) -> dict[str, Any]:
    """Audita o escopo de um certificado wildcard (o que cobre e o que não cobre).

    Um curinga ``*.exemplo.com`` cobre só um nível (``a.exemplo.com``),
    não o ápice (``exemplo.com``) nem dois níveis (``a.b.exemplo.com``).
    Com ``hostnames``, testa cada um e devolve cobertos e descobertos.
    """
    parsed = _parse_pem(cert_pem)
    san = parsed.get("san") or {}
    wildcards = sorted({name for name in san.get("dns") or [] if name.startswith("*.")})
    scope = [
        {
            "wildcard": wildcard,
            "base": wildcard[2:],
            "covers_one_level_only": True,
            "covers_apex": False,
            "covers_deeper_levels": False,
        }
        for wildcard in wildcards
    ]
    checks: list[dict[str, Any]] = []
    if hostnames is not None:
        if not isinstance(hostnames, list) or not all(isinstance(item, str) for item in hostnames):
            raise ValidationError("hostnames deve ser uma lista de strings", field="hostnames")
        names = list(san.get("dns") or [])
        for host in hostnames:
            clean = host.strip().lower().rstrip(".")
            covered_by = next(
                (wildcard for wildcard in wildcards if hostname_matches(clean, [wildcard])),
                None,
            )
            checks.append({
                "hostname": clean,
                "covered": hostname_matches(clean, names),
                "covered_by_wildcard": covered_by,
            })
    return {
        "wildcards": wildcards,
        "wildcard_count": len(wildcards),
        "scope": scope,
        "checks": checks,
        "covered": [item["hostname"] for item in checks if item["covered"]],
        "uncovered": [item["hostname"] for item in checks if not item["covered"]],
    }


def cert_expired_chain_detect(
    pem_bundle: str | bytes | bytearray, *, now: datetime | None = None
) -> dict[str, Any]:
    """Detecta cadeia com certificado expirado (nível de cadeia, não de cert único).

    Faz o parse de cada certificado do bundle PEM e lista os expirados
    (com índice, sujeito e fim da validade). ``chain_valid`` é ``False``
    quando há ao menos um expirado.
    """
    ders = _pem_blocks(pem_bundle)
    moment = now or datetime.now(timezone.utc)
    expired: list[dict[str, Any]] = []
    subjects: list[str] = []
    for index, der in enumerate(ders):
        try:
            parsed = parse_certificate(der, now=moment)
        except CertificateError as exc:
            raise ValidationError(f"certificado {index + 1} do bundle é inválido: {exc}") from exc
        subjects.append(parsed["subject"])
        if parsed["expired"]:
            expired.append({
                "index": index,
                "subject": parsed["subject"],
                "not_after": parsed["not_after"],
                "days_overdue": -int(parsed["days_remaining"]),
            })
    return {
        "total": len(ders),
        "subjects": subjects,
        "expired": expired,
        "expired_count": len(expired),
        "has_expired": bool(expired),
        "chain_valid": not expired,
    }


def cert_self_signed_detect(cert_pem: str | bytes | bytearray) -> dict[str, Any]:
    """Detecta certificado autoassinado (sujeito igual ao emissor)."""
    parsed = _parse_pem(cert_pem)
    self_signed = bool(parsed["self_issued"])
    return {
        "self_signed": self_signed,
        "subject": parsed["subject"],
        "issuer": parsed["issuer"],
        "subject_cn": parsed["subject_cn"],
        "issuer_cn": parsed["issuer_cn"],
    }


def _parse_caa_records(caa_records: Any) -> tuple[list[str], list[str]]:
    """Normaliza registros CAA (str ou dict) em listas issue/issuewild."""
    if not isinstance(caa_records, list) or not all(
        isinstance(item, (str, dict)) for item in caa_records
    ):
        raise ValidationError("caa_records deve ser uma lista de strings ou dicts", field="caa_records")
    issue: list[str] = []
    issuewild: list[str] = []
    for record in caa_records:
        if isinstance(record, dict):
            tag = str(record.get("tag") or "").lower()
            value = str(record.get("value") or "").strip().lower()
        else:
            parts = record.strip().split(None, 2)
            if len(parts) < 3:
                raise ValidationError(f"registro CAA inválido: {record!r}", field="caa_records")
            tag = parts[1].lower()
            value = parts[2].strip().strip('"').lower()
        value = value.split(";")[0].strip()
        if tag == "issue" and value and value not in issue:
            issue.append(value)
        elif tag == "issuewild" and value and value not in issuewild:
            issuewild.append(value)
    return issue, issuewild


def cert_caa_mismatch_detect(
    domain: str,
    caa_records: list[Any],
    cert_pem: str | bytes | bytearray | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Detecta divergência entre o CAA do DNS e o emissor real do certificado.

    Compara os valores ``issue``/``issuewild`` do CAA com o domínio CAA
    da CA emissora (tabela curada). Sem registros CAA, qualquer CA é
    permitida e não há divergência; com emissor desconhecido, não dá
    para verificar e ``allowed`` é ``None``.
    """
    clean = _validate_domain(domain)
    issue, issuewild = _parse_caa_records(caa_records)
    issuer_text: str | None = None
    caa_domain: str | None = None
    if cert_pem is not None:
        parsed = _parse_pem(cert_pem)
        issuer_text = str(parsed["issuer"])
    else:
        entries = _crtsh_entries(clean, fetcher)
        if entries:
            issuer_text = entries[-1]["issuer"]
    if issuer_text:
        found = _identify_ca(issuer_text)
        caa_domain = found["caa_domain"] if found else None
    if not issue and not issuewild:
        allowed: bool | None = True
        mismatch = False
        note = "sem registros CAA: qualquer CA é permitida"
    elif caa_domain is None:
        allowed = None
        mismatch = False
        note = "emissor fora da tabela curada: não dá para verificar o CAA"
    else:
        allowed_values = issue or issuewild
        allowed = caa_domain in allowed_values
        mismatch = not allowed
        note = "" if allowed else f"CAA permite {', '.join(allowed_values)} mas o emissor é {caa_domain}"
    return {
        "domain": clean,
        "caa_issue": issue,
        "caa_issuewild": issuewild,
        "issuer": issuer_text,
        "issuer_caa_domain": caa_domain,
        "allowed": allowed,
        "mismatch": mismatch,
        "note": note,
    }


def cert_ct_log_entry_parse(entry: Any) -> dict[str, Any]:
    """Faz o parse de uma entrada de log CT (leaf, SCT, timestamp).

    Aceita um dict de ``get-entries`` (``leaf_input`` em base64) ou
    bytes do MerkleTreeLeaf. Devolve o tipo da folha, o timestamp, o
    SHA-256 do certificado/TBS e, quando o DER é parseável, sujeito e
    emissor. Entradas malformadas levantam ``ValidationError``.
    """
    if isinstance(entry, dict):
        raw = entry.get("leaf_input")
        if isinstance(raw, str):
            try:
                leaf = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValidationError("leaf_input não é base64 válido", field="entry") from exc
        elif isinstance(raw, (bytes, bytearray)):
            leaf = bytes(raw)
        else:
            raise ValidationError("entry precisa ter leaf_input (base64 ou bytes)", field="entry")
    elif isinstance(entry, (bytes, bytearray)):
        leaf = bytes(entry)
    else:
        raise ValidationError("entry deve ser dict ou bytes", field="entry")
    if len(leaf) < 12:
        raise ValidationError("entrada de log CT truncada", field="entry")
    version = leaf[0]
    leaf_type = leaf[1]
    timestamp_ms = int.from_bytes(leaf[2:10], "big")
    timestamp = datetime.fromtimestamp(timestamp_ms / 1000, tz=timezone.utc)
    offset = 10
    cert_der: bytes | None = None
    if leaf_type == 0:  # x509_entry
        if offset + 2 > len(leaf):
            raise ValidationError("entrada de log CT truncada (extensões)", field="entry")
        ext_len = int.from_bytes(leaf[offset : offset + 2], "big")
        offset += 2 + ext_len
        if offset + 3 > len(leaf):
            raise ValidationError("entrada de log CT truncada (certificado)", field="entry")
        cert_len = int.from_bytes(leaf[offset : offset + 3], "big")
        offset += 3
        if offset + cert_len > len(leaf):
            raise ValidationError("entrada de log CT truncada (certificado incompleto)", field="entry")
        cert_der = leaf[offset : offset + cert_len]
    elif leaf_type == 1:  # precert_entry
        if offset + 32 + 3 > len(leaf):
            raise ValidationError("entrada de log CT truncada (precert)", field="entry")
        offset += 32
        tbs_len = int.from_bytes(leaf[offset : offset + 3], "big")
        offset += 3
        if offset + tbs_len > len(leaf):
            raise ValidationError("entrada de log CT truncada (TBS incompleto)", field="entry")
        cert_der = leaf[offset : offset + tbs_len]
    else:
        raise ValidationError(f"tipo de folha CT desconhecido: {leaf_type}", field="entry")
    result: dict[str, Any] = {
        "version": version,
        "leaf_type": leaf_type,
        "leaf_type_name": "x509_entry" if leaf_type == 0 else "precert_entry",
        "timestamp_ms": timestamp_ms,
        "timestamp": timestamp.isoformat(),
        "certificate_sha256": hashlib.sha256(cert_der).hexdigest() if cert_der else None,
        "subject": None,
        "issuer": None,
    }
    if cert_der and leaf_type == 0:
        try:
            parsed = parse_certificate(cert_der)
        except CertificateError:
            parsed = None
        if parsed is not None:
            result["subject"] = parsed["subject"]
            result["issuer"] = parsed["issuer"]
    return result


def cert_key_reuse_detect(cert_pems: list[str | bytes | bytearray]) -> dict[str, Any]:
    """Detecta reuso da mesma chave pública em certificados de subjects distintos.

    Agrupa os certificados pelo hash SPKI (SHA-256 base64): um grupo
    com dois ou mais sujeitos distintos indica reuso de chave, o que
    amplia o impacto de um vazamento da chave privada.
    """
    if not isinstance(cert_pems, list) or not cert_pems:
        raise ValidationError("cert_pems deve ser uma lista não vazia de PEMs", field="cert_pems")
    groups: dict[str, dict[str, Any]] = {}
    for item in cert_pems:
        parsed = _parse_pem(item)
        spki = str(parsed["spki_sha256"])
        group = groups.setdefault(spki, {"spki_sha256": spki, "subjects": [], "count": 0})
        group["count"] += 1
        if parsed["subject"] not in group["subjects"]:
            group["subjects"].append(parsed["subject"])
    ordered = sorted(groups.values(), key=lambda group: -group["count"])
    reused = [group for group in ordered if len(group["subjects"]) > 1]
    return {
        "groups": ordered,
        "reused": reused,
        "reuse_detected": bool(reused),
        "total": len(cert_pems),
        "unique_keys": len(groups),
    }


__all__ = [
    "cert_field_extract",
    "cert_validity_window",
    "cert_short_lived_detect",
    "cert_issuer_identify",
    "cert_ca_type_classify",
    "cert_key_algorithm_audit",
    "cert_signature_algorithm_audit",
    "cert_extension_inventory",
    "cert_key_usage_audit",
    "cert_san_inventory",
    "cert_san_wildcard_count",
    "cert_san_depth_profile",
    "cert_transparency_scts",
    "cert_ct_log_coverage",
    "cert_revocation_status_hint",
    "cert_ocsp_url_extract",
    "cert_crl_url_extract",
    "cert_fingerprint_sha1",
    "cert_fingerprint_md5",
    "cert_issuer_change_detect",
    "cert_renewal_pattern",
    "cert_overlap_detect",
    "cert_misissuance_hint",
    "cert_domain_coverage_map",
    "cert_ct_volume_profile",
    "cert_wildcard_scope_audit",
    "cert_expired_chain_detect",
    "cert_self_signed_detect",
    "cert_caa_mismatch_detect",
    "cert_ct_log_entry_parse",
    "cert_key_reuse_detect",
]
