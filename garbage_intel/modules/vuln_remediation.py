"""Remediação de vulnerabilidades: VEX, exceções, SLA e janelas (grupo F, lote F04).

Interpretação e acompanhamento de documentos VEX (OpenVEX/CSAF), pedidos
de exceção e aceite de risco, acompanhamento de remediação, relatório de
SLA e planejamento de janelas de patch.

Tudo aqui é offline e só biblioteca padrão: documentos e registros entram
como dicts/listas já fornecidos pelo operador; nenhuma função faz requisição
de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com metadados de vulnerabilidades
e de gestão (CVE, produto, responsável, prazos) fornecidos pelo operador.
Não resolve pessoas, não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "vex_document_parse",
    "vex_status_track",
    "vuln_exception_request",
    "vuln_exception_expire",
    "vuln_remediation_track",
    "vuln_sla_breach_report",
    "vuln_risk_acceptance_record",
    "vuln_patch_window_plan",
]

_MAX_ITEMS = 10_000

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

# Status VEX válidos (OpenVEX) e seus equivalentes CSAF.
_VEX_STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
_CSAF_STATUS = {"known_not_affected": "not_affected", "known_affected": "affected",
                "fixed": "fixed", "first_affected": "affected",
                "last_affected": "affected", "under_investigation": "under_investigation"}


def _require_mapping(value: Any, name: str = "item") -> dict[str, Any]:
    """Valida que ``value`` é um dict (ou JSON dele) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or JSON text")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str = "items") -> list[Any]:
    """Valida que ``value`` é uma lista (ou JSON dela) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list or JSON text")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"too many {name}: max {_MAX_ITEMS}")
    return copy.deepcopy(value)


def _parse_time(value: Any) -> datetime | None:
    """Interpreta um timestamp ISO 8601 (com Z) ou uma data YYYY-MM-DD."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _parse_date(value: Any, name: str) -> datetime:
    """Interpreta uma data obrigatória ou levanta ValidationError."""
    parsed = _parse_time(value)
    if parsed is None:
        raise ValidationError(f"{name} must be an ISO 8601 date")
    return parsed


def _now_iso() -> str:
    """Timestamp atual em UTC no formato ISO 8601."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_cve(value: Any) -> str:
    """Valida um identificador CVE e devolve normalizado."""
    cve = str(value or "").strip().upper()
    if not _CVE_RE.match(cve):
        raise ValidationError(f"invalid CVE id: {value!r}")
    return cve


def _vex_status(raw: Any) -> str:
    """Normaliza um status VEX/CSAF para o vocabulário OpenVEX."""
    text = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if text in _VEX_STATUSES:
        return text
    if text in _CSAF_STATUS:
        return _CSAF_STATUS[text]
    raise ValidationError(f"unknown VEX status: {raw!r}")


def vex_document_parse(document: Any) -> dict[str, Any]:
    """Interpreta um documento VEX e extrai o status por vulnerabilidade e produto.

    Aceita OpenVEX (``vulnerabilities`` com ``status`` e ``status_notes``)
    e CSAF (``vulnerabilities`` com ``product_status``). Devolve o documento
    normalizado: por CVE, o status e os produtos afetados/não afetados.
    """
    data = _require_mapping(document, "document")
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValidationError("VEX document must have a 'vulnerabilities' list")
    if len(vulnerabilities) > _MAX_ITEMS:
        raise ValidationError(f"too many vulnerabilities: max {_MAX_ITEMS}")
    parsed: dict[str, dict[str, Any]] = {}
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            raise ValidationError("VEX vulnerabilities must be dicts")
        cve = _validate_cve(entry.get("cve") or entry.get("id") or entry.get("name"))
        products: dict[str, list[str]] = defaultdict(list)
        status = None
        notes = ""
        if "status" in entry:
            status = _vex_status(entry["status"])
            notes = str(entry.get("status_notes", entry.get("justification", "")))
            for product in entry.get("products", []) or entry.get("product_ids", []) or []:
                products[status].append(str(product))
        elif "product_status" in entry:
            product_status = entry["product_status"]
            if not isinstance(product_status, dict):
                raise ValidationError("product_status must be a dict")
            for raw_status, product_list in product_status.items():
                normalized = _vex_status(raw_status)
                if not isinstance(product_list, list):
                    raise ValidationError("product_status values must be lists")
                products[normalized].extend(str(p) for p in product_list)
            if len(products) == 1:
                status = next(iter(products))
            elif "affected" in products:
                status = "affected"
            else:
                status = "not_affected"
            notes = str(entry.get("notes", ""))
        else:
            raise ValidationError(f"VEX entry for {cve} has no 'status' or 'product_status'")
        parsed[cve] = {
            "cve": cve, "status": status,
            "justification": str(entry.get("justification", "")),
            "status_notes": notes,
            "products": {k: sorted(set(v)) for k, v in sorted(products.items())},
            "product_count": sum(len(v) for v in products.values()),
        }
    summary = dict(Counter(v["status"] for v in parsed.values()))
    tracking = data.get("document_tracking")
    timestamp = data.get("timestamp", "")
    if not timestamp and isinstance(tracking, dict):
        timestamp = tracking.get("current_release_date", "")
    return {
        "document_id": str(data.get("id", data.get("@id", ""))),
        "author": str(data.get("author", "")),
        "version": str(data.get("version", "")),
        "timestamp": str(timestamp),
        "vulnerabilities": parsed,
        "vulnerability_count": len(parsed),
        "status_summary": summary,
    }


def vex_status_track(documents: Any) -> dict[str, Any]:
    """Acompanha mudanças de status VEX ao longo de versões do documento.

    ``documents`` é a lista de documentos VEX (cada um com ``version`` e/ou
    ``timestamp``). Devolve por CVE a linha do tempo de status e as mudanças.
    """
    doc_list = _require_list(documents, "documents")
    ordered: list[tuple[datetime, dict[str, Any]]] = []
    for document in doc_list:
        parsed = vex_document_parse(document)
        stamp = _parse_time(document.get("timestamp") if isinstance(document, dict) else None)
        version = str(document.get("version", "")) if isinstance(document, dict) else ""
        key = stamp or datetime.min.replace(tzinfo=timezone.utc)
        ordered.append((key, {"version": version, "timestamp": document.get("timestamp", "") if isinstance(document, dict) else "",
                              "parsed": parsed}))
    ordered.sort(key=lambda item: item[0])
    timeline: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for _, entry in ordered:
        for cve, vuln in entry["parsed"]["vulnerabilities"].items():
            timeline[cve].append({"version": entry["version"],
                                  "timestamp": entry["timestamp"],
                                  "status": vuln["status"]})
    changes: dict[str, list[dict[str, Any]]] = {}
    for cve, events in timeline.items():
        cve_changes = []
        for previous, current in zip(events, events[1:]):
            if previous["status"] != current["status"]:
                cve_changes.append({"from": previous["status"], "to": current["status"],
                                    "version": current["version"],
                                    "timestamp": current["timestamp"]})
        changes[cve] = cve_changes
    return {"timeline": {cve: events for cve, events in sorted(timeline.items())},
            "changes": changes,
            "changed_cves": sorted(c for c, ch in changes.items() if ch)}


def vuln_exception_request(vulnerability: Any, *, requester: str, justification: str,
                           expires: str, approver: str | None = None) -> dict[str, Any]:
    """Registra um pedido de exceção de vulnerabilidade com justificativa e prazo.

    ``vulnerability`` é o id CVE ou um dict com ``cve``/``id``. Devolve o
    registro da exceção com status ``pending`` (ou ``approved`` quando há
    aprovador) e o prazo de expiração.
    """
    if isinstance(vulnerability, dict):
        cve = _validate_cve(vulnerability.get("cve") or vulnerability.get("id"))
        product = str(vulnerability.get("product", ""))
    elif isinstance(vulnerability, str):
        cve = _validate_cve(vulnerability)
        product = ""
    else:
        raise ValidationError("vulnerability must be a CVE id or a dict")
    if not isinstance(requester, str) or not requester.strip():
        raise ValidationError("requester must be a non-empty string")
    if not isinstance(justification, str) or not justification.strip():
        raise ValidationError("justification must be a non-empty string")
    expiry = _parse_date(expires, "expires")
    now = datetime.now(timezone.utc)
    if expiry <= now:
        raise ValidationError("expires must be in the future")
    record: dict[str, Any] = {
        "cve": cve, "product": product, "requester": requester.strip(),
        "justification": justification.strip(),
        "requested_at": _now_iso(), "expires": expiry.isoformat(),
        "status": "approved" if approver else "pending",
    }
    if approver:
        record["approver"] = approver.strip()
    return record


def vuln_exception_expire(exceptions: Any, *, as_of: str | None = None) -> dict[str, Any]:
    """Expira exceções de vulnerabilidade vencidas e sinaliza as pendentes.

    ``exceptions`` é a lista de registros de exceção (com ``expires`` e
    ``status``). ``as_of`` é a data de referência (padrão: agora). Devolve
    as expiradas (com status atualizado para ``expired``), as ativas e as
    que vencem em até 30 dias.
    """
    exception_list = _require_list(exceptions, "exceptions")
    reference = _parse_time(as_of) if as_of else datetime.now(timezone.utc)
    if as_of and reference is None:
        raise ValidationError("as_of must be an ISO 8601 date")
    expired, active, expiring_soon = [], [], []
    for exception in exception_list:
        if not isinstance(exception, dict):
            raise ValidationError("exceptions must be dicts")
        cve = _validate_cve(exception.get("cve") or exception.get("id"))
        expiry = _parse_date(exception.get("expires"), f"expires for {cve}")
        status = str(exception.get("status", "approved")).strip().lower()
        record = copy.deepcopy(exception)
        record["cve"] = cve
        if status == "expired":
            expired.append(record)
        elif expiry <= reference:
            record["status"] = "expired"
            record["expired_at"] = reference.isoformat()
            expired.append(record)
        else:
            record["status"] = status
            active.append(record)
            if expiry - reference <= timedelta(days=30):
                expiring_soon.append(record)
    return {"expired": expired, "active": active, "expiring_soon": expiring_soon,
            "expired_count": len(expired), "active_count": len(active),
            "expiring_soon_count": len(expiring_soon)}


def vuln_remediation_track(items: Any, *, as_of: str | None = None) -> dict[str, Any]:
    """Acompanha o progresso de remediação por vulnerabilidade e responsável.

    ``items`` traz ``cve``, ``status`` (``open``/``in_progress``/``fixed``/
    ``verified``), ``owner`` e ``due_date`` opcional. Devolve o progresso
    por CVE e por responsável, o percentual geral e as vencidas.
    """
    item_list = _require_list(items, "items")
    reference = _parse_time(as_of) if as_of else datetime.now(timezone.utc)
    if as_of and reference is None:
        raise ValidationError("as_of must be an ISO 8601 date")
    valid_status = {"open", "in_progress", "fixed", "verified", "accepted"}
    by_vuln: dict[str, dict[str, Any]] = {}
    by_owner: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "fixed": 0})
    overdue: list[str] = []
    for entry in item_list:
        if not isinstance(entry, dict):
            raise ValidationError("items must be dicts")
        cve = _validate_cve(entry.get("cve") or entry.get("id"))
        status = str(entry.get("status", "open")).strip().lower().replace(" ", "_")
        if status not in valid_status:
            raise ValidationError(f"unknown remediation status: {status}")
        owner = str(entry.get("owner", "")).strip() or "unassigned"
        due = _parse_time(entry.get("due_date")) if entry.get("due_date") else None
        if entry.get("due_date") and due is None:
            raise ValidationError(f"invalid due_date for {cve}")
        is_done = status in ("fixed", "verified")
        by_vuln[cve] = {"cve": cve, "status": status, "owner": owner,
                        "due_date": entry.get("due_date", ""),
                        "overdue": bool(due and due < reference and not is_done)}
        if by_vuln[cve]["overdue"]:
            overdue.append(cve)
        by_owner[owner]["total"] += 1
        if is_done:
            by_owner[owner]["fixed"] += 1
    total = len(by_vuln)
    fixed = sum(1 for v in by_vuln.values() if v["status"] in ("fixed", "verified"))
    by_owner_pct = {owner: {"total": counts["total"], "fixed": counts["fixed"],
                            "progress_pct": round(100.0 * counts["fixed"] / counts["total"], 2)
                            if counts["total"] else 0.0}
                    for owner, counts in sorted(by_owner.items())}
    return {"by_vulnerability": by_vuln, "by_owner": by_owner_pct,
            "total": total, "fixed": fixed,
            "progress_pct": round(100.0 * fixed / total, 2) if total else 0.0,
            "overdue": sorted(overdue),
            "status_summary": dict(Counter(v["status"] for v in by_vuln.values()))}


def vuln_sla_breach_report(items: Any, sla_days_by_severity: Any) -> dict[str, Any]:
    """Gera relatório de vulnerabilidades fora do SLA de correção.

    ``items`` traz ``cve``, ``severity`` (ou ``score``), ``discovered_at`` e
    ``status``. ``sla_days_by_severity`` mapeia severidade -> dias de SLA.
    Devolve as em breach (prazo estourado sem correção), as em risco
    (<= 20% do prazo restante) e o resumo por severidade.
    """
    item_list = _require_list(items, "items")
    sla = _require_mapping(sla_days_by_severity, "sla_days_by_severity")
    sla_days: dict[str, int] = {}
    for severity, days in sla.items():
        if isinstance(days, bool) or not isinstance(days, int) or days < 1:
            raise ValidationError(f"SLA days for {severity} must be a positive integer")
        sla_days[str(severity).strip().lower()] = days
    if not sla_days:
        raise ValidationError("sla_days_by_severity must not be empty")
    now = datetime.now(timezone.utc)
    breached, at_risk, within_sla = [], [], []
    by_severity: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "breached": 0})
    for entry in item_list:
        if not isinstance(entry, dict):
            raise ValidationError("items must be dicts")
        cve = _validate_cve(entry.get("cve") or entry.get("id"))
        severity = str(entry.get("severity", "")).strip().lower()
        if not severity and isinstance(entry.get("score"), (int, float)):
            severity = _severity(entry["score"])
        if severity not in sla_days:
            raise ValidationError(f"no SLA defined for severity {severity!r} ({cve})")
        discovered = _parse_date(entry.get("discovered_at"), f"discovered_at for {cve}")
        status = str(entry.get("status", "open")).strip().lower()
        due = discovered + timedelta(days=sla_days[severity])
        days_left = (due - now).days
        record = {"cve": cve, "severity": severity, "discovered_at": entry["discovered_at"],
                  "due_date": due.date().isoformat(), "days_left": days_left,
                  "status": status, "sla_days": sla_days[severity]}
        by_severity[severity]["total"] += 1
        if status in ("fixed", "verified"):
            within_sla.append(record)
            continue
        if days_left < 0:
            breached.append(record)
            by_severity[severity]["breached"] += 1
        elif days_left <= max(1, int(0.2 * sla_days[severity])):
            at_risk.append(record)
        else:
            within_sla.append(record)
    return {"breached": breached, "at_risk": at_risk, "within_sla": within_sla,
            "breached_count": len(breached), "at_risk_count": len(at_risk),
            "total": len(item_list),
            "by_severity": {k: dict(v) for k, v in sorted(by_severity.items())}}


def _severity(score: float) -> str:
    """Faixa qualitativa de severidade CVSS a partir do escore."""
    if score <= 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def vuln_risk_acceptance_record(vulnerability: Any, *, approver: str, justification: str,
                                expires: str | None = None,
                                compensating_controls: Any = None) -> dict[str, Any]:
    """Registra aceite formal de risco de uma vulnerabilidade com aprovador.

    ``vulnerability`` é o id CVE ou um dict com ``cve``/``id``. Devolve o
    registro de aceite com aprovador, justificativa, controles
    compensatórios e prazo (padrão: 180 dias).
    """
    if isinstance(vulnerability, dict):
        cve = _validate_cve(vulnerability.get("cve") or vulnerability.get("id"))
        product = str(vulnerability.get("product", ""))
        severity = str(vulnerability.get("severity", ""))
    elif isinstance(vulnerability, str):
        cve = _validate_cve(vulnerability)
        product, severity = "", ""
    else:
        raise ValidationError("vulnerability must be a CVE id or a dict")
    if not isinstance(approver, str) or not approver.strip():
        raise ValidationError("approver must be a non-empty string")
    if not isinstance(justification, str) or not justification.strip():
        raise ValidationError("justification must be a non-empty string")
    if expires is None:
        expiry = datetime.now(timezone.utc) + timedelta(days=180)
    else:
        expiry = _parse_date(expires, "expires")
        if expiry <= datetime.now(timezone.utc):
            raise ValidationError("expires must be in the future")
    controls: list[str] = []
    if compensating_controls is not None:
        if isinstance(compensating_controls, str):
            controls = [compensating_controls]
        elif isinstance(compensating_controls, (list, tuple)):
            controls = [str(c) for c in compensating_controls]
        else:
            raise ValidationError("compensating_controls must be a string or a list")
    return {"cve": cve, "product": product, "severity": severity,
            "approver": approver.strip(), "justification": justification.strip(),
            "compensating_controls": controls,
            "accepted_at": _now_iso(), "expires": expiry.isoformat(),
            "status": "accepted"}


def vuln_patch_window_plan(vulnerabilities: Any, *, windows: Any) -> dict[str, Any]:
    """Planeja janelas de aplicação de patches por criticidade e impacto.

    ``vulnerabilities`` traz ``cve``, ``severity`` (ou ``score``) e
    ``impact`` (``high``/``medium``/``low``, padrão ``medium``).
    ``windows`` traz as janelas (``{"id": ..., "date": ..., "capacity": N}``).
    Aloca as críticas primeiro, respeitando a capacidade de cada janela.
    """
    vuln_list = _require_list(vulnerabilities, "vulnerabilities")
    window_list = _require_list(windows, "windows")
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    impact_rank = {"high": 0, "medium": 1, "low": 2}
    parsed: list[dict[str, Any]] = []
    for entry in vuln_list:
        if not isinstance(entry, dict):
            raise ValidationError("vulnerabilities must be dicts")
        cve = _validate_cve(entry.get("cve") or entry.get("id"))
        severity = str(entry.get("severity", "")).strip().lower()
        if not severity and isinstance(entry.get("score"), (int, float)):
            severity = _severity(entry["score"])
        if severity not in severity_rank:
            raise ValidationError(f"unknown severity: {severity!r} ({cve})")
        impact = str(entry.get("impact", "medium")).strip().lower()
        if impact not in impact_rank:
            raise ValidationError(f"unknown impact: {impact!r} ({cve})")
        parsed.append({"cve": cve, "severity": severity, "impact": impact,
                       "product": str(entry.get("product", ""))})
    parsed.sort(key=lambda v: (severity_rank[v["severity"]], impact_rank[v["impact"]], v["cve"]))
    plan: list[dict[str, Any]] = []
    unassigned: list[dict[str, Any]] = []
    remaining = list(parsed)
    for window in window_list:
        if not isinstance(window, dict):
            raise ValidationError("windows must be dicts")
        window_id = str(window.get("id") or window.get("date") or "").strip()
        if not window_id:
            raise ValidationError("window must have an 'id' or 'date'")
        capacity = window.get("capacity")
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity < 1:
            raise ValidationError(f"window {window_id} capacity must be a positive integer")
        assigned = remaining[:capacity]
        remaining = remaining[capacity:]
        plan.append({"window": window_id, "date": str(window.get("date", "")),
                     "capacity": capacity, "assigned": assigned,
                     "assigned_count": len(assigned)})
    unassigned = remaining
    return {"windows": plan, "unassigned": unassigned,
            "assigned_count": sum(w["assigned_count"] for w in plan),
            "unassigned_count": len(unassigned),
            "total": len(parsed)}
