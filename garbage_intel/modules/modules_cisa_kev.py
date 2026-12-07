"""Catálogo CISA KEV (grupo F, lote F04) — candidatas.

Interpretação do catálogo CISA Known Exploited Vulnerabilities, acompanhamento
de prazos de remediação, verificação de CVE explorada em campo e linha do
tempo entre publicação da CVE e entrada no KEV.

Tudo aqui é offline e só biblioteca padrão: o catálogo e as informações de
CVE entram como dicts/listas já fornecidos pelo operador; nenhuma função
faz requisição de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com metadados públicos de
vulnerabilidades (CVE, produto, datas) fornecidos pelo operador. Não
resolve pessoas, não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "kev_catalog_parse",
    "kev_due_date_track",
    "kev_exploited_check",
    "cve_known_exploited_timeline",
]

_MAX_ITEMS = 100_000

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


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


def _parse_date(value: Any, name: str) -> datetime:
    """Interpreta uma data ISO 8601 ou YYYY-MM-DD; levanta ValidationError."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} must be an ISO 8601 date")
    text = value.strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            raise ValidationError(f"{name} must be an ISO 8601 date") from None


def _validate_cve(value: Any) -> str:
    """Valida um identificador CVE e devolve normalizado."""
    cve = str(value or "").strip().upper()
    if not _CVE_RE.match(cve):
        raise ValidationError(f"invalid CVE id: {value!r}")
    return cve


def _kev_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma entrada do catálogo KEV."""
    cve = _validate_cve(entry.get("cveID") or entry.get("cve") or entry.get("id"))
    date_added = _parse_date(entry.get("dateAdded") or entry.get("date_added"),
                             f"dateAdded for {cve}")
    due_date = _parse_date(entry.get("dueDate") or entry.get("due_date"),
                           f"dueDate for {cve}")
    return {
        "cve": cve,
        "vendor": str(entry.get("vendorProject") or entry.get("vendor", "")),
        "product": str(entry.get("product", "")),
        "vulnerability_name": str(entry.get("vulnerabilityName") or entry.get("name", "")),
        "date_added": date_added.date().isoformat(),
        "due_date": due_date.date().isoformat(),
        "required_action": str(entry.get("requiredAction") or entry.get("required_action", "")),
        "ransomware": str(entry.get("knownRansomwareCampaignUse") or entry.get("ransomware", "")),
        "notes": str(entry.get("notes", "")),
    }


def kev_catalog_parse(catalog: Any) -> dict[str, Any]:
    """Interpreta o catálogo CISA KEV local com CVE, produto e data de vencimento.

    Aceita o JSON do catálogo (``vulnerabilities`` com ``cveID``,
    ``vendorProject``, ``product``, ``dateAdded`` e ``dueDate``). Devolve as
    entradas normalizadas, o índice por CVE e os metadados do catálogo.
    """
    data = _require_mapping(catalog, "catalog")
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValidationError("KEV catalog must have a 'vulnerabilities' list")
    if len(vulnerabilities) > _MAX_ITEMS:
        raise ValidationError(f"too many vulnerabilities: max {_MAX_ITEMS}")
    entries: list[dict[str, Any]] = []
    index: dict[str, dict[str, Any]] = {}
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            raise ValidationError("KEV vulnerabilities must be dicts")
        parsed = _kev_entry(entry)
        if parsed["cve"] in index:
            raise ValidationError(f"duplicate CVE in catalog: {parsed['cve']}")
        entries.append(parsed)
        index[parsed["cve"]] = parsed
    entries.sort(key=lambda e: e["cve"])
    return {
        "title": str(data.get("title", "CISA Known Exploited Vulnerabilities Catalog")),
        "version": str(data.get("version", data.get("catalogVersion", ""))),
        "date_released": str(data.get("dateReleased", data.get("date_released", ""))),
        "entries": entries, "index": index,
        "count": len(entries),
        "ransomware_count": sum(1 for e in entries if e["ransomware"].lower() == "known"),
    }


def kev_due_date_track(entries: Any, *, as_of: str | None = None,
                       due_soon_days: int = 14) -> dict[str, Any]:
    """Acompanha prazos de remediação do KEV e alerta os vencidos e próximos.

    ``entries`` é a lista de entradas KEV (ou o resultado de
    :func:`kev_catalog_parse`). ``as_of`` é a data de referência (padrão:
    hoje). Devolve vencidas, próximas do vencimento (``due_soon_days``) e
    em dia, com os dias restantes.
    """
    if isinstance(entries, dict):
        entry_list = entries.get("entries") or entries.get("vulnerabilities")
        if entry_list is None:
            raise ValidationError("entries must be a list or a parsed KEV catalog")
        entries = entry_list
    entry_list = _require_list(entries, "entries")
    if isinstance(due_soon_days, bool) or not isinstance(due_soon_days, int) or due_soon_days < 0:
        raise ValidationError("due_soon_days must be a non-negative integer")
    reference = _parse_date(as_of, "as_of") if as_of else datetime.now(timezone.utc)
    overdue, due_soon, on_track = [], [], []
    for entry in entry_list:
        if not isinstance(entry, dict):
            raise ValidationError("entries must be dicts")
        parsed = _kev_entry(entry) if "cveID" in entry or "cve" in entry else None
        if parsed is None:
            raise ValidationError("entry must have a CVE id")
        due = _parse_date(parsed["due_date"], f"dueDate for {parsed['cve']}")
        days_left = (due.date() - reference.date()).days
        record = dict(parsed)
        record["days_left"] = days_left
        if days_left < 0:
            overdue.append(record)
        elif days_left <= due_soon_days:
            due_soon.append(record)
        else:
            on_track.append(record)
    overdue.sort(key=lambda e: e["days_left"])
    due_soon.sort(key=lambda e: e["days_left"])
    on_track.sort(key=lambda e: e["days_left"])
    return {"overdue": overdue, "due_soon": due_soon, "on_track": on_track,
            "overdue_count": len(overdue), "due_soon_count": len(due_soon),
            "on_track_count": len(on_track), "total": len(entry_list),
            "as_of": reference.date().isoformat()}


def kev_exploited_check(cve: Any, catalog: Any) -> dict[str, Any]:
    """Verifica se uma CVE consta no catálogo KEV como explorada em campo.

    ``catalog`` é o catálogo (dict com ``vulnerabilities``/``entries`` ou a
    lista de entradas). Devolve ``exploited`` e a entrada correspondente.
    """
    cve_id = _validate_cve(cve)
    if isinstance(catalog, dict):
        parsed = kev_catalog_parse(catalog)
        entry = parsed["index"].get(cve_id)
    elif isinstance(catalog, list):
        entry = None
        for item in _require_list(catalog, "catalog"):
            if not isinstance(item, dict):
                raise ValidationError("catalog entries must be dicts")
            parsed_entry = _kev_entry(item)
            if parsed_entry["cve"] == cve_id:
                entry = parsed_entry
                break
    else:
        raise ValidationError("catalog must be a dict or a list of entries")
    return {"cve": cve_id, "exploited": entry is not None, "entry": entry}


def cve_known_exploited_timeline(cve: Any, cve_info: Any, kev_entry: Any) -> dict[str, Any]:
    """Monta a linha do tempo entre publicação da CVE e entrada no KEV.

    ``cve_info`` traz ``published`` (data de publicação da CVE) e dados
    opcionais (``description``, ``score``). ``kev_entry`` é a entrada KEV
    (ou None, quando a CVE não está no catálogo). Devolve as datas, os dias
    entre publicação e entrada no KEV e o prazo de remediação.
    """
    cve_id = _validate_cve(cve)
    info = _require_mapping(cve_info, "cve_info")
    published = _parse_date(info.get("published") or info.get("date_published"),
                            f"published for {cve_id}")
    events = [{"date": published.date().isoformat(), "event": "published",
               "label": "CVE publicada"}]
    result: dict[str, Any] = {
        "cve": cve_id, "published": published.date().isoformat(),
        "description": str(info.get("description", "")),
        "score": info.get("score"),
        "kev_added": None, "due_date": None,
        "days_to_kev": None, "remediation_window_days": None,
        "in_kev": False, "events": events,
    }
    if kev_entry is None:
        return result
    entry = _kev_entry(_require_mapping(kev_entry, "kev_entry"))
    if entry["cve"] != cve_id:
        raise ValidationError("kev_entry is for a different CVE")
    added = _parse_date(entry["date_added"], f"dateAdded for {cve_id}")
    due = _parse_date(entry["due_date"], f"dueDate for {cve_id}")
    result["kev_added"] = added.date().isoformat()
    result["due_date"] = due.date().isoformat()
    result["days_to_kev"] = (added.date() - published.date()).days
    result["remediation_window_days"] = (due.date() - added.date()).days
    result["in_kev"] = True
    events.append({"date": added.date().isoformat(), "event": "kev_added",
                   "label": "Entrada no catálogo KEV"})
    events.append({"date": due.date().isoformat(), "event": "due_date",
                   "label": "Prazo de remediação"})
    result["events"] = events
    return result
