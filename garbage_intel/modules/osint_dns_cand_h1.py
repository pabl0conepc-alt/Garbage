"""Autenticação de e-mail por DNS (grupo H, lote H04) — candidatas.

Analisa registros públicos de DNS do próprio domínio (ou do domínio
auditado pelo operador): SPF, DKIM, DMARC, MTA-STS, TLS-RPT e MX, além
de relatórios agregados DMARC (XML rua) já fornecidos pelo operador.
Tudo offline: a entrada é texto, dict ou XML entregue pelo operador;
nenhuma função faz consulta DNS nem rede.

Limitação LGPD: só são usados registros DNS públicos e relatórios
fornecidos pelo operador. Relatórios DMARC agregados contêm IPs de
remetentes (infraestrutura), nunca dados pessoais; nada aqui identifica
pessoas, burla autenticação ou acessa dado restrito. Chaves DKIM nunca
são devolvidas — só presença, tamanho e fingerprint (hash).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any
from xml.etree import ElementTree as ET

from ..errors import ValidationError

__all__ = [
    "spf_policy_parse",
    "spf_policy_evaluate",
    "dkim_record_audit",
    "dmarc_policy_audit",
    "dmarc_aggregate_report_parse",
    "mta_sts_policy_audit",
    "tls_rpt_record_audit",
    "mx_record_audit",
]

_MAX_TEXT = 5 * 1024 * 1024
_MAX_ITEMS = 10_000
_MAX_LOOKUPS = 10

_SPF_MECH = re.compile(r"^([+\-~?]?)(a|mx|ptr|ip4|ip6|include|exists|all|redirect|exp)(?::(.*))?$")
_TAG_RE = re.compile(r"\s*([A-Za-z0-9_]+)\s*=\s*([^;]*)")


def _clean(text: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text or ""))[:limit]


def _to_int(value: Any) -> int | None:
    """Inteiro de ``value`` ou None quando não for número."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _require_text(source: Any, name: str = "source") -> str:
    """Texto de entrada (str ou bytes) com limite de tamanho."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        if len(data) > _MAX_TEXT:
            raise ValidationError(f"{name} too large: max {_MAX_TEXT} bytes")
        return data.decode("utf-8", "replace")
    if isinstance(source, str):
        if len(source.encode("utf-8", "replace")) > _MAX_TEXT:
            raise ValidationError(f"{name} too large: max {_MAX_TEXT} bytes")
        return source
    raise TypeError(f"{name} must be str or bytes")


def _parse_tags(record: str) -> dict[str, str]:
    """Tags ``chave=valor`` de um registro TXT (separadas por ``;``)."""
    tags: dict[str, str] = {}
    for match in _TAG_RE.finditer(record):
        tags[match.group(1).strip().lower()] = match.group(2).strip()
    return tags


def _record_text(record: Any) -> str:
    """Registro TXT como texto, a partir de str, dict ou lista."""
    if isinstance(record, dict):
        for key in ("record", "txt", "value", "data"):
            if record.get(key):
                return _require_text(record[key], "record")
        raise ValidationError("record dict needs a 'record'/'txt'/'value' key")
    if isinstance(record, (list, tuple)):
        parts = [_require_text(part, "record") for part in record]
        return " ".join(parts)
    return _require_text(record, "record")


def spf_policy_parse(record: Any) -> dict[str, Any]:
    """Extrai e normaliza política SPF de registro TXT.

    Aceita o registro como texto (``v=spf1 ...``), dict com chave
    ``record``/``txt`` ou lista de pedaços. Devolve versão, mecanismos
    (qualificador, tipo e valor), o qualificador do ``all``, includes,
    IPs, ``redirect`` e ``exp``.
    """
    text = _record_text(record).strip().strip('"')
    if not text.lower().startswith("v=spf1"):
        raise ValidationError("not an SPF record: expected 'v=spf1'")
    rest = text[len("v=spf1"):].strip()
    mechanisms: list[dict[str, str]] = []
    includes: list[str] = []
    ip4: list[str] = []
    ip6: list[str] = []
    redirect = ""
    exp = ""
    for token in rest.split():
        match = _SPF_MECH.match(token)
        if not match:
            mechanisms.append({"qualifier": "+", "type": "unknown", "value": token})
            continue
        qualifier, mech, value = match.groups()
        qualifier = qualifier or "+"
        value = (value or "").strip()
        if mech == "include":
            includes.append(value)
        elif mech == "ip4":
            ip4.append(value)
        elif mech == "ip6":
            ip6.append(value)
        elif mech == "redirect":
            redirect = value
        elif mech == "exp":
            exp = value
        mechanisms.append({"qualifier": qualifier, "type": mech, "value": value})
    all_mechs = [m for m in mechanisms if m["type"] == "all"]
    return {
        "record": text,
        "version": "spf1",
        "mechanisms": mechanisms,
        "includes": includes,
        "ip4": ip4,
        "ip6": ip6,
        "redirect": redirect,
        "exp": exp,
        "all_qualifier": all_mechs[-1]["qualifier"] if all_mechs else "",
        "has_all": bool(all_mechs),
        "mechanism_count": len(mechanisms),
    }


def _spf_lookup_count(parsed: dict[str, Any]) -> int:
    """Consultas DNS que a avaliação SPF pode gerar (limite: 10)."""
    count = 0
    for mech in parsed["mechanisms"]:
        if mech["type"] in ("include", "a", "mx", "ptr", "exists"):
            count += 1
    if parsed["redirect"]:
        count += 1
    return count


def spf_policy_evaluate(record: Any) -> dict[str, Any]:
    """Avalia SPF (all, includes, lookups) e aponta falhas.

    Aceita o registro ou o dict de :func:`spf_policy_parse`. Pontua de
    0 a 100: ``-all`` é o ideal; ``+all`` (permissivo), falta de ``all``,
    uso de ``ptr`` (obsoleto), mais de 10 lookups e includes demais
    derrubam a nota. ``verdict`` é ``pass``, ``warn`` ou ``fail``.
    """
    parsed = record if isinstance(record, dict) and "mechanisms" in record else spf_policy_parse(record)
    lookups = _spf_lookup_count(parsed)
    issues: list[str] = []
    score = 100
    if not parsed["has_all"]:
        issues.append("NO_ALL_MECHANISM")
        score -= 30
    elif parsed["all_qualifier"] == "+":
        issues.append("PERMISSIVE_ALL")
        score -= 40
    elif parsed["all_qualifier"] == "~":
        issues.append("SOFTFAIL_ALL")
        score -= 15
    elif parsed["all_qualifier"] == "?":
        issues.append("NEUTRAL_ALL")
        score -= 25
    if lookups > _MAX_LOOKUPS:
        issues.append("TOO_MANY_DNS_LOOKUPS")
        score -= 30
    if any(m["type"] == "ptr" for m in parsed["mechanisms"]):
        issues.append("PTR_MECHANISM_DEPRECATED")
        score -= 10
    if len(parsed["includes"]) > 5:
        issues.append("TOO_MANY_INCLUDES")
        score -= 10
    if parsed["redirect"] and parsed["has_all"]:
        issues.append("REDIRECT_WITH_ALL")
        score -= 5
    score = max(score, 0)
    verdict = "fail" if score < 60 or "PERMISSIVE_ALL" in issues else "pass" if score >= 80 and not issues else "warn"
    return {
        "parsed": parsed,
        "lookup_count": lookups,
        "lookup_limit": _MAX_LOOKUPS,
        "issues": issues,
        "score": score,
        "verdict": verdict,
    }


def dkim_record_audit(record: Any, selector: Any = None, domain: Any = None) -> dict[str, Any]:
    """Audita registros DKIM (seletor, chave, rotação).

    Aceita o registro TXT (``v=DKIM1; k=rsa; p=...``) como texto ou
    dict. A chave pública nunca é devolvida: só ``key_present``,
    ``key_bits`` (estimado pelo tamanho decodificado) e o fingerprint
    SHA-256 da chave. Chave < 1024 bits, modo de teste (``t=y``) e
    ausência de ``p`` são apontados.
    """
    text = _record_text(record).strip().strip('"')
    tags = _parse_tags(text)
    if tags.get("v", "").upper() != "DKIM1":
        raise ValidationError("not a DKIM record: expected 'v=DKIM1'")
    key_b64 = re.sub(r"\s+", "", tags.get("p", ""))
    key_bits: int | None = None
    fingerprint = ""
    if key_b64:
        try:
            decoded = base64.b64decode(key_b64, validate=False)
            key_bits = len(decoded) * 8
            fingerprint = hashlib.sha256(decoded).hexdigest()
        except (binascii.Error, ValueError):
            key_bits = None
    key_type = tags.get("k", "rsa").lower()
    test_mode = "y" in tags.get("t", "").lower()
    issues: list[str] = []
    if not key_b64:
        issues.append("NO_PUBLIC_KEY")
    if key_bits is not None and key_bits < 1024:
        issues.append("WEAK_KEY")
    if test_mode:
        issues.append("TEST_MODE")
    if key_type not in ("rsa", "ed25519"):
        issues.append("UNKNOWN_KEY_TYPE")
    return {
        "selector": _clean(selector, 128) if selector is not None else "",
        "domain": _clean(domain, 253).lower() if domain is not None else "",
        "version": tags.get("v", ""),
        "key_type": key_type,
        "key_present": bool(key_b64),
        "key_bits": key_bits,
        "key_fingerprint_sha256": fingerprint,
        "test_mode": test_mode,
        "flags": tags.get("t", ""),
        "hash_algorithms": [h.strip() for h in tags.get("h", "").split(":") if h.strip()],
        "notes": tags.get("n", ""),
        "issues": issues,
    }


def dmarc_policy_audit(record: Any) -> dict[str, Any]:
    """Avalia política DMARC (p, pct, rua/ruf) do domínio.

    Aceita o registro TXT (``v=DMARC1; p=...``) como texto ou dict.
    ``p=reject`` com ``pct=100`` é o ideal; ``p=none`` é fraco, falta
    de ``rua`` impede receber relatórios e ``pct`` abaixo de 100 é
    parcial. Pontua de 0 a 100 com ``verdict`` pass/warn/fail.
    """
    text = _record_text(record).strip().strip('"')
    tags = _parse_tags(text)
    if tags.get("v", "").upper() != "DMARC1":
        raise ValidationError("not a DMARC record: expected 'v=DMARC1'")
    policy = tags.get("p", "").lower()
    sub_policy = tags.get("sp", policy)
    pct = _to_int(tags.get("pct", "100"))
    if pct is None or not 0 <= pct <= 100:
        pct = 100
    rua = [a.strip() for a in tags.get("rua", "").split(",") if a.strip()]
    ruf = [a.strip() for a in tags.get("ruf", "").split(",") if a.strip()]
    issues: list[str] = []
    score = 100
    if policy == "none":
        issues.append("POLICY_NONE")
        score -= 50
    elif policy == "quarantine":
        issues.append("POLICY_QUARANTINE")
        score -= 20
    elif policy == "reject":
        pass
    elif not policy:
        issues.append("NO_POLICY")
        score -= 60
    else:
        issues.append("UNKNOWN_POLICY")
        score -= 40
    if pct < 100:
        issues.append("PARTIAL_PCT")
        score -= 15
    if not rua:
        issues.append("NO_RUA")
        score -= 15
    if not ruf:
        issues.append("NO_RUF")
        score -= 5
    if sub_policy and sub_policy != policy:
        issues.append("SUBDOMAIN_POLICY_DIFFERS")
    score = max(score, 0)
    verdict = "pass" if score >= 80 and not issues else "fail" if score < 50 else "warn"
    return {
        "record": text,
        "policy": policy,
        "subdomain_policy": sub_policy,
        "pct": pct,
        "rua": rua,
        "ruf": ruf,
        "adkim": tags.get("adkim", "r").lower(),
        "aspf": tags.get("aspf", "r").lower(),
        "fo": tags.get("fo", ""),
        "rf": tags.get("rf", ""),
        "ri": _to_int(tags.get("ri")) if tags.get("ri") else None,
        "issues": issues,
        "score": score,
        "verdict": verdict,
    }


def _xml_text(element: Any, tag: str, default: str = "") -> str:
    """Texto de um filho XML, ou ``default``."""
    if element is None:
        return default
    child = element.find(tag)
    if child is None or child.text is None:
        return default
    return child.text.strip()


def _xml_int(element: Any, tag: str) -> int | None:
    """Inteiro de um filho XML, ou None."""
    return _to_int(_xml_text(element, tag))


def dmarc_aggregate_report_parse(source: Any) -> dict[str, Any]:
    """Lê relatórios agregados DMARC (XML rua) e resume.

    Aceita XML (texto/bytes) de relatório agregado. Extrai metadados
    (organização, id, período), política publicada e, por registro,
    IP de origem, contagem, disposição e resultados de autenticação
    DKIM/SPF. IPs aqui são de infraestrutura remetente, não dados
    pessoais.
    """
    text = _require_text(source, "DMARC report")
    if not text.strip():
        raise ValidationError("DMARC report is empty")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"XML_INVALID: {exc}") from exc
    if root.tag != "feedback":
        raise ValidationError("XML_INVALID: root element is not feedback")
    metadata = root.find("report_metadata")
    policy = root.find("policy_published")
    records: list[dict[str, Any]] = []
    for record_el in root.findall("record"):
        row = record_el.find("row")
        identifiers = record_el.find("identifiers")
        auth = record_el.find("auth_results")
        dkim_results: list[dict[str, str]] = []
        spf_results: list[dict[str, str]] = []
        if auth is not None:
            for dkim in auth.findall("dkim"):
                dkim_results.append({
                    "domain": _xml_text(dkim, "domain"),
                    "selector": _xml_text(dkim, "selector"),
                    "result": _xml_text(dkim, "result"),
                })
            for spf in auth.findall("spf"):
                spf_results.append({
                    "domain": _xml_text(spf, "domain"),
                    "scope": _xml_text(spf, "scope"),
                    "result": _xml_text(spf, "result"),
                })
        count = _xml_int(row, "count") if row is not None else None
        records.append({
            "source_ip": _xml_text(row, "source_ip") if row is not None else "",
            "count": count or 0,
            "disposition": _xml_text(row.find("policy_evaluated"), "disposition") if row is not None and row.find("policy_evaluated") is not None else "",
            "dkim": _xml_text(row.find("policy_evaluated"), "dkim") if row is not None and row.find("policy_evaluated") is not None else "",
            "spf": _xml_text(row.find("policy_evaluated"), "spf") if row is not None and row.find("policy_evaluated") is not None else "",
            "header_from": _xml_text(identifiers, "header_from") if identifiers is not None else "",
            "envelope_from": _xml_text(identifiers, "envelope_from") if identifiers is not None else "",
            "dkim_results": dkim_results,
            "spf_results": spf_results,
        })
    total = sum(r["count"] for r in records)
    dkim_pass = sum(r["count"] for r in records if r["dkim"] == "pass")
    spf_pass = sum(r["count"] for r in records if r["spf"] == "pass")
    date_range = metadata.find("date_range") if metadata is not None else None
    return {
        "metadata": {
            "org_name": _xml_text(metadata, "org_name"),
            "email": _xml_text(metadata, "email"),
            "report_id": _xml_text(metadata, "report_id"),
            "date_begin": _xml_int(date_range, "begin") if date_range is not None else None,
            "date_end": _xml_int(date_range, "end") if date_range is not None else None,
        },
        "policy_published": {
            "domain": _xml_text(policy, "domain"),
            "adkim": _xml_text(policy, "adkim"),
            "aspf": _xml_text(policy, "aspf"),
            "p": _xml_text(policy, "p"),
            "sp": _xml_text(policy, "sp"),
            "pct": _xml_int(policy, "pct"),
        } if policy is not None else {},
        "records": records,
        "totals": {
            "records": len(records),
            "messages": total,
            "dkim_pass": dkim_pass,
            "spf_pass": spf_pass,
            "dkim_pass_pct": round(100.0 * dkim_pass / total, 2) if total else 0.0,
            "spf_pass_pct": round(100.0 * spf_pass / total, 2) if total else 0.0,
            "sources": len({r["source_ip"] for r in records if r["source_ip"]}),
        },
    }


def mta_sts_policy_audit(policy: Any, txt_record: Any = None) -> dict[str, Any]:
    """Audita política MTA-STS e registro TLSRPT do domínio.

    ``policy`` é o texto da política (arquivo ``/.well-known/mta-sts.txt``)
    com ``version``, ``mode``, ``mx`` e ``max_age``. ``txt_record`` é o
    registro ``_mta-sts`` (``v=STSv1; id=...``), opcional. Modo
    ``enforce`` é o ideal; ``testing``/``none`` e ``max_age`` curto são
    apontados.
    """
    if isinstance(policy, dict):
        policy_text = _record_text(policy)
    else:
        policy_text = _require_text(policy, "MTA-STS policy")
    if not policy_text.strip():
        raise ValidationError("MTA-STS policy is empty")
    fields: dict[str, Any] = {"mx": []}
    for line in policy_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z_]+)\s*:\s*(.+?)\s*$", line)
        if not match:
            continue
        key, value = match.groups()
        key = key.strip().lower()
        if key == "mx":
            fields["mx"].append(value.strip())
        else:
            fields[key] = value.strip()
    if str(fields.get("version", "")).upper() != "STSV1":
        raise ValidationError("not an MTA-STS policy: expected 'version: STSv1'")
    mode = str(fields.get("mode", "")).lower()
    max_age = _to_int(fields.get("max_age"))
    issues: list[str] = []
    if mode == "none":
        issues.append("MODE_NONE")
    elif mode == "testing":
        issues.append("MODE_TESTING")
    elif mode != "enforce":
        issues.append("MODE_UNKNOWN")
    if max_age is None:
        issues.append("NO_MAX_AGE")
    elif max_age < 86400:
        issues.append("MAX_AGE_TOO_SHORT")
    if not fields["mx"]:
        issues.append("NO_MX")
    txt_id = ""
    txt_present = False
    if txt_record is not None:
        txt_text = _record_text(txt_record).strip().strip('"')
        txt_tags = _parse_tags(txt_text)
        txt_present = txt_tags.get("v", "").upper() == "STSV1"
        txt_id = txt_tags.get("id", "")
        if not txt_present:
            issues.append("STS_TXT_INVALID")
    return {
        "version": str(fields.get("version", "")),
        "mode": mode,
        "mx": fields["mx"],
        "max_age": max_age,
        "sts_txt_present": txt_present,
        "sts_txt_id": txt_id,
        "issues": issues,
        "enforced": mode == "enforce",
    }


def tls_rpt_record_audit(record: Any) -> dict[str, Any]:
    """Verifica registro _smtp._tls do domínio.

    Aceita o registro TXT (``v=TLSRPTv1; rua=mailto:...``) como texto
    ou dict. Aponta falta de ``rua`` (sem destino de relatório) e
    versão inválida. Só endereços ``mailto:`` são aceitos como rua.
    """
    text = _record_text(record).strip().strip('"')
    tags = _parse_tags(text)
    if tags.get("v", "").upper() != "TLSRPTV1":
        raise ValidationError("not a TLS-RPT record: expected 'v=TLSRPTv1'")
    rua = [a.strip() for a in tags.get("rua", "").split(",") if a.strip()]
    valid_rua = [a for a in rua if a.lower().startswith("mailto:")]
    issues: list[str] = []
    if not rua:
        issues.append("NO_RUA")
    elif len(valid_rua) != len(rua):
        issues.append("RUA_NOT_MAILTO")
    return {
        "version": tags.get("v", ""),
        "rua": rua,
        "valid_rua": valid_rua,
        "issues": issues,
        "configured": bool(valid_rua),
    }


def mx_record_audit(records: Any) -> dict[str, Any]:
    """Audita MX do domínio (ordem, TLS, redundância).

    Aceita lista de dicts (``preference``, ``exchange``/``host``,
    ``tls`` opcional), lista de tuplas ``(preferência, host)`` ou texto
    com uma linha por MX (``10 mail.exemplo.com.``). Aponta MX único
    (sem redundância), preferência duplicada e ausência de informação
    de TLS.
    """
    items: list[dict[str, Any]] = []
    if isinstance(records, (str, bytes)):
        text = _require_text(records, "MX records")
        for line in text.splitlines():
            match = re.match(r"^\s*(\d+)\s+(\S+)", line.strip())
            if match:
                items.append({"preference": int(match.group(1)), "exchange": match.group(2).rstrip(".")})
    elif isinstance(records, (list, tuple)):
        if len(records) > _MAX_ITEMS:
            raise ValidationError(f"too many MX records: max {_MAX_ITEMS}")
        for item in records:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                items.append({"preference": _to_int(item[0]), "exchange": str(item[1]).rstrip("."),
                              "tls": item[2] if len(item) > 2 else None})
            elif isinstance(item, dict):
                items.append(dict(item))
            else:
                raise TypeError("MX entries must be dicts or (preference, host) tuples")
    elif isinstance(records, dict):
        items = [dict(records)]
    else:
        raise TypeError("MX records must be text, a list or a dict")
    out: list[dict[str, Any]] = []
    for item in items:
        pref = _to_int(item.get("preference", item.get("pref")))
        host = _clean(item.get("exchange", item.get("host", item.get("mx", ""))), 253).lower().rstrip(".")
        if pref is None or not host:
            raise ValidationError(f"invalid MX entry: {item!r}")
        tls = item.get("tls", item.get("starttls"))
        out.append({
            "preference": pref,
            "exchange": host,
            "tls": tls if isinstance(tls, bool) else None,
        })
    out.sort(key=lambda m: (m["preference"], m["exchange"]))
    prefs = [m["preference"] for m in out]
    issues: list[str] = []
    if not out:
        issues.append("NO_MX")
    if len(out) == 1:
        issues.append("SINGLE_MX_NO_REDUNDANCY")
    if len(set(prefs)) != len(prefs):
        issues.append("DUPLICATE_PREFERENCE")
    if out and all(m["tls"] is None for m in out):
        issues.append("TLS_STATUS_UNKNOWN")
    if any(m["tls"] is False for m in out):
        issues.append("MX_WITHOUT_TLS")
    return {
        "mx": out,
        "issues": issues,
        "totals": {
            "mx_count": len(out),
            "distinct_preferences": len(set(prefs)),
            "tls_known": sum(1 for m in out if m["tls"] is not None),
        },
    }
