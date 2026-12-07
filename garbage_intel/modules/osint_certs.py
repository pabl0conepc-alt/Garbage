"""Certificados X.509 e Certificate Transparency (grupo G6 da expansão OSINT).

Funções passivas sobre certificados: extração de SANs, montagem de cadeia,
hash SPKI para pinning, relatório de expiração, detecção de chaves fracas,
lista curada de logs CT e consultas públicas ao crt.sh (subdomínios e linha
do tempo de emissão).

Limitação LGPD: tudo aqui usa só fontes públicas (certificados fornecidos
pelo operador e o índice público do crt.sh). Certificados podem conter nomes
de pessoas em campos de sujeito/emissor; esses dados só são tratados quando
já são públicos, nunca são enriquecidos com dados restritos e nunca são
usados para identificar pessoas fora do contexto da investigação do
certificado. Nada de doxxing, nada de dado restrito, nada que burle
autenticação.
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
from .x509 import WEAK_SIGNATURES, CertificateError, parse_certificate

FETCH: Callable[..., FetchResult] = net.fetch

CRTSH_HOST = "crt.sh"
CRTSH_URL = "https://crt.sh/"
CRTSH_MAX_BYTES = 16 * 1024 * 1024
CRTSH_TIMEOUT = 25.0

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----"
)
_DOMAIN_RE = re.compile(
    r"\A(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\Z"
)

# Logs de Certificate Transparency conhecidos, com as URLs públicas dos
# operadores (Google, Cloudflare, Sectigo, DigiCert). A lista é curada e
# embutida: nenhum log é descoberto por rede aqui.
CT_LOGS: tuple[dict[str, str], ...] = (
    {"name": "Google Argon 2026", "operator": "Google", "url": "https://ct.googleapis.com/logs/argon2026/"},
    {"name": "Google Xenon 2026", "operator": "Google", "url": "https://ct.googleapis.com/logs/xenon2026/"},
    {"name": "Google Argon 2025", "operator": "Google", "url": "https://ct.googleapis.com/logs/argon2025/"},
    {"name": "Google Xenon 2025", "operator": "Google", "url": "https://ct.googleapis.com/logs/xenon2025/"},
    {"name": "Cloudflare Nimbus 2026", "operator": "Cloudflare", "url": "https://ct.cloudflare.com/logs/nimbus2026/"},
    {"name": "Cloudflare Nimbus 2025", "operator": "Cloudflare", "url": "https://ct.cloudflare.com/logs/nimbus2025/"},
    {"name": "Sectigo Sabre", "operator": "Sectigo", "url": "https://sabre.ct.comodo.com/"},
    {"name": "DigiCert Yeti", "operator": "DigiCert", "url": "https://yeti.ct.digicert.com/"},
)

_RENEWAL_CRITICAL_DAYS = 7
_RENEWAL_WARNING_DAYS = 30
_RSA_MIN_BITS = 2048
_RSA_CRITICAL_BITS = 1024
_EC_MIN_BITS = 256
_RSA_MIN_EXPONENT = 65537


# ---------------------------------------------------------------------------
# Auxiliares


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


def _pem_text_blocks(cert_pem: str | bytes | bytearray) -> list[str]:
    """Devolve os blocos PEM completos (com cabeçalho e rodapé) do texto."""
    if isinstance(cert_pem, (bytes, bytearray)):
        try:
            text = bytes(cert_pem).decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValidationError("o PEM do certificado não é ASCII válido") from exc
    elif isinstance(cert_pem, str):
        text = cert_pem
    else:
        raise ValidationError("o certificado precisa ser str ou bytes em PEM")
    blocks = [match.group(0) for match in _PEM_BLOCK_RE.finditer(text)]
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
    """Normaliza e valida um domínio; levanta ValidationError se inválido."""
    if not isinstance(domain, str):
        raise ValidationError("o domínio precisa ser uma string")
    clean = domain.strip().lower().rstrip(".")
    if not clean or not _DOMAIN_RE.match(clean):
        raise ValidationError(f"domínio inválido: {domain!r}")
    return clean


def _crtsh_rows(domain: str, fetcher: Callable[..., FetchResult]) -> tuple[list[dict[str, Any]], FetchResult]:
    """Consulta o crt.sh e devolve as linhas JSON da busca por ``%.<domínio>``."""
    url = f"{CRTSH_URL}?q={quote('%.' + domain, safe='')}&output=json&exclude=expired"
    result = fetcher(
        url,
        headers={"Accept": "application/json"},
        allowed_hosts=(CRTSH_HOST,),
        max_bytes=CRTSH_MAX_BYTES,
        timeout=CRTSH_TIMEOUT,
    )
    if result.status == 404:
        return [], result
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
    return [row for row in data if isinstance(row, dict)], result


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


def _rsa_exponent(der: bytes) -> int | None:
    """Extrai o expoente público de uma chave RSA do DER; None se não for RSA."""
    try:
        _, cert_start, cert_end, _ = _tlv(der, 0)
        tbs = _children(der, *_children(der, cert_start, cert_end)[0][1:])
        index = 1 if tbs and tbs[0][0] == 0xA0 else 0
        _, spki_start, spki_end = tbs[index + 5]
        spki = _children(der, spki_start, spki_end)
        algorithm = _children(der, spki[0][1], spki[0][2])
        oid_bytes = der[algorithm[0][1] : algorithm[0][2]]
        if oid_bytes != bytes.fromhex("2a864886f70d010101"):  # 1.2.840.113549.1.1.1 (RSA)
            return None
        _, bits_start, bits_end = spki[1]
        key_bytes = der[bits_start + 1 : bits_end]  # pula o byte de bits não usados
        _, seq_start, seq_end, _ = _tlv(key_bytes, 0)
        parts = _children(key_bytes, seq_start, seq_end)
        if len(parts) < 2:
            return None
        _, exp_start, exp_end = parts[1]
        return int.from_bytes(key_bytes[exp_start:exp_end], "big")
    except (CertificateError, IndexError, ValueError):
        return None


# ---------------------------------------------------------------------------
# G6 — Certificados e CT


def san_subdomains(cert_pem: str | bytes | bytearray) -> list[str]:
    """Extrai os subdomínios (nomes DNS) da extensão SAN de um certificado PEM.

    Devolve os nomes em minúsculas, sem duplicatas e ordenados. Entradas
    curinga (``*.exemplo.com``) são devolvidas como estão.
    """
    parsed = _parse_pem(cert_pem)
    names = parsed.get("san", {}).get("dns", []) if isinstance(parsed.get("san"), dict) else []
    return sorted({str(name).strip().lower().rstrip(".") for name in names if str(name).strip()})


def cert_chain_build(pem_bundle: str | bytes | bytearray) -> list[dict[str, Any]]:
    """Separa um bundle PEM e ordena a cadeia por emissor/sujeito.

    A ordem devolvida vai do certificado final (folha) até a raiz: começa
    pelo certificado que não emite nenhum outro do bundle e segue o elo
    emissor → sujeito até a raiz autoassinada ou até o emissor ausente.
    Certificados que não se ligam à cadeia principal vão para o fim, na
    ordem original do bundle.
    """
    ders = _pem_blocks(pem_bundle)
    pem_texts = _pem_text_blocks(pem_bundle)
    certs: list[dict[str, Any]] = []
    for index, der in enumerate(ders):
        try:
            parsed = parse_certificate(der)
        except CertificateError as exc:
            raise ValidationError(f"certificado {index + 1} do bundle é inválido: {exc}") from exc
        certs.append(
            {
                "subject": parsed["subject"],
                "issuer": parsed["issuer"],
                "pem": pem_texts[index],
                "sha256": parsed["sha256"],
                "self_signed": bool(parsed["self_issued"]),
            }
        )
    by_subject = {cert["subject"]: cert for cert in certs}
    issued_subjects = {cert["issuer"] for cert in certs}
    leaves = [cert for cert in certs if cert["subject"] not in issued_subjects]
    ordered: list[dict[str, Any]] = []
    seen: set[str] = set()
    starts = leaves or certs[:1]
    for start in starts:
        current: dict[str, Any] | None = start
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            ordered.append(current)
            if current["self_signed"]:
                break
            nxt = by_subject.get(current["issuer"])
            current = nxt if nxt is not None and nxt is not current else None
    for cert in certs:
        if id(cert) not in seen:
            ordered.append(cert)
    return [
        {"subject": cert["subject"], "issuer": cert["issuer"], "pem": cert["pem"],
         "sha256": cert["sha256"], "self_signed": cert["self_signed"]}
        for cert in ordered
    ]


def spki_hash(cert_pem: str | bytes | bytearray) -> str:
    """Devolve o hash SHA-256 (base64) da chave pública do certificado.

    É o valor usado em pinning de chave pública (RFC 7469): o SHA-256 do
    SubjectPublicKeyInfo completo, em base64.
    """
    return str(_parse_pem(cert_pem)["spki_sha256"])


def cert_expiry_report(
    cert_pem: str | bytes | bytearray, *, now: datetime | None = None
) -> dict[str, Any]:
    """Relata a expiração de um certificado PEM: dias restantes e status.

    Status: ``expired`` (vencido), ``critical`` (7 dias ou menos),
    ``warning`` (30 dias ou menos) ou ``ok`` (mais de 30 dias).
    """
    moment = now or datetime.now(timezone.utc)
    parsed = _parse_pem(cert_pem, now=moment)
    days_left = int(parsed["days_remaining"])
    if parsed["expired"]:
        status = "expired"
    elif days_left <= _RENEWAL_CRITICAL_DAYS:
        status = "critical"
    elif days_left <= _RENEWAL_WARNING_DAYS:
        status = "warning"
    else:
        status = "ok"
    return {
        "subject": parsed["subject"],
        "issuer": parsed["issuer"],
        "not_before": parsed["not_before"],
        "not_after": parsed["not_after"],
        "validity_days": parsed["validity_days"],
        "days_left": days_left,
        "status": status,
    }


def weak_key_check(cert_pem: str | bytes | bytearray) -> list[dict[str, Any]]:
    """Detecta chaves fracas num certificado PEM.

    Verifica RSA curto (menos de 2048 bits), expoente RSA pequeno (menor
    que 65537), curvas elípticas fracas ou desconhecidas (menos de 256 bits)
    e algoritmo de assinatura fraco (SHA-1 ou MD5). Devolve uma lista de
    ``{issue, severity, detail}``; lista vazia significa chave sem problema
    detectado.
    """
    der = _pem_blocks(cert_pem)[0]
    try:
        parsed = parse_certificate(der)
    except CertificateError as exc:
        raise ValidationError(f"certificado inválido: {exc}") from exc
    issues: list[dict[str, Any]] = []
    key = parsed.get("public_key") or {}
    algorithm = str(key.get("algorithm", "unknown"))
    bits = int(key.get("bits") or 0)
    if algorithm == "RSA":
        if bits < _RSA_MIN_BITS:
            issues.append(
                {
                    "issue": "rsa_key_too_short",
                    "severity": "critical" if bits <= _RSA_CRITICAL_BITS else "high",
                    "detail": f"chave RSA de {bits} bits (mínimo recomendado: {_RSA_MIN_BITS})",
                }
            )
        exponent = _rsa_exponent(der)
        if exponent is not None and exponent < _RSA_MIN_EXPONENT:
            issues.append(
                {
                    "issue": "rsa_small_exponent",
                    "severity": "critical" if exponent < 3 else "medium",
                    "detail": f"expoente público RSA {exponent} (esperado 65537)",
                }
            )
    elif algorithm == "EC":
        if bits == 0:
            issues.append(
                {
                    "issue": "ec_unknown_curve",
                    "severity": "high",
                    "detail": f"curva elíptica desconhecida ({key.get('curve') or 'sem OID reconhecido'})",
                }
            )
        elif bits < _EC_MIN_BITS:
            issues.append(
                {
                    "issue": "ec_curve_too_small",
                    "severity": "high",
                    "detail": f"curva elíptica de {bits} bits (mínimo recomendado: {_EC_MIN_BITS})",
                }
            )
    elif algorithm in {"Ed25519", "Ed448"}:
        pass
    elif algorithm == "unknown":
        issues.append(
            {
                "issue": "unknown_key_algorithm",
                "severity": "medium",
                "detail": "algoritmo de chave pública não reconhecido",
            }
        )
    signature = str(parsed.get("signature_algorithm", ""))
    if signature in WEAK_SIGNATURES:
        issues.append(
            {
                "issue": "weak_signature_algorithm",
                "severity": "high",
                "detail": f"assinatura com algoritmo fraco: {signature}",
            }
        )
    return issues


def ct_log_list() -> list[dict[str, str]]:
    """Devolve a lista curada de logs de Certificate Transparency conhecidos.

    Cada item tem ``name``, ``operator`` e ``url`` (a URL pública do log).
    Nenhuma rede é usada: a lista é embutida e pode ficar desatualizada se
    um operador aposentar um log.
    """
    return [dict(entry) for entry in CT_LOGS]


def crtsh_subdomains(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> list[str]:
    """Lista os subdomínios únicos de um domínio segundo o crt.sh.

    Consulta o índice público do crt.sh (``%.<domínio>``), tira o prefixo
    curinga e devolve só nomes do próprio domínio, em minúsculas, sem
    duplicatas e ordenados.
    """
    clean = _validate_domain(domain)
    rows, _ = _crtsh_rows(clean, fetcher)
    suffix = "." + clean
    names: set[str] = set()
    for row in rows:
        for raw in str(row.get("name_value", "")).splitlines():
            name = raw.strip().lower().rstrip(".").lstrip("*.")
            if name and (name == clean or name.endswith(suffix)):
                names.add(name)
    return sorted(names)


def cert_transparency_timeline(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> list[dict[str, Any]]:
    """Linha do tempo de emissão de certificados de um domínio via crt.sh.

    Devolve um item por certificado (sem duplicar o mesmo id), ordenado por
    data de emissão, com ``id``, ``not_before``, ``not_after``, ``issuer`` e
    ``common_name``.
    """
    clean = _validate_domain(domain)
    rows, _ = _crtsh_rows(clean, fetcher)
    seen: set[Any] = set()
    entries: list[dict[str, Any]] = []
    for row in sorted(rows, key=lambda item: str(item.get("not_before", ""))):
        cert_id = row.get("id")
        if cert_id in seen:
            continue
        seen.add(cert_id)
        entries.append(
            {
                "id": cert_id,
                "not_before": str(row.get("not_before", "")),
                "not_after": str(row.get("not_after", "")),
                "issuer": str(row.get("issuer_name", "")),
                "common_name": str(row.get("common_name", "")),
            }
        )
    return entries
