"""Ciclo de vida de indicadores (IoC): validade, acertos e aposentadoria.

Funções puras e offline para gerenciar indicadores: determinar o estado
do ciclo de vida, verificar expiração, registrar e analisar acertos,
importar em lote, marcar falsos positivos, aposentar e reativar,
rastrear fontes, comparar conjuntos e relatar a idade dos indicadores.
Os indicadores entram como dicts já fornecidos pelo operador; nenhuma
função acessa a rede.

Limitação LGPD: os indicadores aqui são de fontes públicas (IPs,
domínios, hashes e URLs de infraestrutura maliciosa); nada aqui
identifica pessoas nem usa dados pessoais restritos.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "ioc_lifecycle_state",
    "ioc_expire_check",
    "ioc_hit_record",
    "ioc_hit_analyze",
    "ioc_bulk_import",
    "ioc_false_positive_mark",
    "ioc_retire",
    "ioc_reactivate",
    "ioc_source_track",
    "ioc_overlap_sets",
    "ioc_age_report",
]

MAX_LIST = 100_000
_IOC_TYPES = ("ip", "domain", "url", "hash", "email", "file", "other")
_STATUSES = ("ativo", "expirado", "aposentado", "falso_positivo", "pendente")
_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Exige um dict e devolve-o."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} deve ser um dict", field=field)
    return value


def _require_list(value: Any, field: str) -> list[Any]:
    """Exige uma lista (limitada) e devolve-a."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} deve ser uma lista", field=field)
    if len(value) > MAX_LIST:
        raise ValidationError(f"{field} excede {MAX_LIST} itens", field=field)
    return value


def _require_text(value: Any, field: str) -> str:
    """Valida um texto não vazio e devolve-o sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser um texto não vazio", field=field)
    return value.strip()


def _parse_time(value: Any) -> datetime | None:
    """Faz o parse de um timestamp ISO 8601; ``None`` quando inválido."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _validate_ioc(ioc: dict[str, Any], field: str = "ioc") -> dict[str, Any]:
    """Valida a estrutura mínima de um indicador e devolve-o."""
    ioc = _require_dict(ioc, field)
    _require_text(ioc.get("value"), f"{field}.value")
    ioc_type = str(ioc.get("type") or "other").lower()
    if ioc_type not in _IOC_TYPES:
        raise ValidationError(
            f"{field}.type deve ser um de: {', '.join(_IOC_TYPES)}", field=field
        )
    return ioc


def _status_of(ioc: dict[str, Any], now: datetime) -> str:
    """Determina o estado efetivo de um indicador no instante ``now``."""
    status = str(ioc.get("status") or "ativo").lower()
    if status in ("aposentado", "falso_positivo"):
        return status
    expires = _parse_time(ioc.get("expires_at") or ioc.get("valid_until"))
    if expires is not None and now > expires:
        return "expirado"
    if status not in _STATUSES:
        return "pendente"
    return status


def ioc_lifecycle_state(ioc: dict[str, Any], *, now: str | None = None) -> dict[str, Any]:
    """Determina o estado do ciclo de vida de um indicador (ativo, expirado, aposentado)."""
    ioc = _validate_ioc(ioc)
    reference = _parse_time(now) if now is not None else datetime.now(timezone.utc)
    if reference is None:
        raise ValidationError("now deve ser um timestamp ISO 8601 válido", field="now")
    state = _status_of(ioc, reference)
    expires = _parse_time(ioc.get("expires_at") or ioc.get("valid_until"))
    days_left = None
    if expires is not None:
        days_left = (expires - reference).days
    return {
        "value": ioc["value"],
        "type": str(ioc.get("type") or "other").lower(),
        "state": state,
        "source": ioc.get("source"),
        "first_seen": ioc.get("first_seen"),
        "expires_at": ioc.get("expires_at") or ioc.get("valid_until"),
        "days_until_expiry": days_left,
        "hit_count": int(ioc.get("hit_count", 0) or 0),
        "evaluated_at": reference.isoformat().replace("+00:00", "Z"),
    }


def ioc_expire_check(iocs: list[dict[str, Any]], *, now: str | None = None, warn_days: int = 7) -> dict[str, Any]:
    """Verifica quais indicadores passaram do prazo de validade."""
    iocs = _require_list(iocs, "iocs")
    if not isinstance(warn_days, int) or isinstance(warn_days, bool) or warn_days < 0:
        raise ValidationError("warn_days deve ser um inteiro >= 0", field="warn_days")
    reference = _parse_time(now) if now is not None else datetime.now(timezone.utc)
    if reference is None:
        raise ValidationError("now deve ser um timestamp ISO 8601 válido", field="now")
    expired: list[dict[str, Any]] = []
    expiring: list[dict[str, Any]] = []
    active = 0
    for ioc in iocs:
        ioc = _validate_ioc(ioc, "iocs")
        state = _status_of(ioc, reference)
        expires = _parse_time(ioc.get("expires_at") or ioc.get("valid_until"))
        entry = {"value": ioc["value"], "type": str(ioc.get("type") or "other").lower(),
                 "expires_at": ioc.get("expires_at") or ioc.get("valid_until")}
        if state == "expirado":
            expired.append(entry)
        elif expires is not None and (expires - reference).days <= warn_days:
            expiring.append({**entry, "days_left": (expires - reference).days})
        elif state == "ativo":
            active += 1
    return {
        "expired": expired,
        "expired_count": len(expired),
        "expiring_soon": expiring,
        "expiring_soon_count": len(expiring),
        "active_count": active,
        "total": len(iocs),
        "warn_days": warn_days,
    }


def ioc_hit_record(ioc: dict[str, Any], *, source: str, timestamp: str | None = None, context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Registra um acerto de indicador em logs locais com contexto."""
    ioc = _validate_ioc(ioc)
    source = _require_text(source, "source")
    when = _parse_time(timestamp) if timestamp is not None else datetime.now(timezone.utc)
    if when is None:
        raise ValidationError("timestamp deve ser um timestamp ISO 8601 válido", field="timestamp")
    return {
        "value": ioc["value"],
        "type": str(ioc.get("type") or "other").lower(),
        "ioc_source": ioc.get("source"),
        "hit_source": source,
        "timestamp": when.isoformat().replace("+00:00", "Z"),
        "context": dict(context or {}),
        "hit_count_after": int(ioc.get("hit_count", 0) or 0) + 1,
    }


def ioc_hit_analyze(hits: list[dict[str, Any]], *, period_days: int | None = None) -> dict[str, Any]:
    """Analisa acertos de indicadores por frequência, origem e período."""
    hits = _require_list(hits, "hits")
    if period_days is not None and (not isinstance(period_days, int) or isinstance(period_days, bool) or period_days < 1):
        raise ValidationError("period_days deve ser um inteiro >= 1", field="period_days")
    by_value: dict[str, int] = {}
    by_source: dict[str, int] = {}
    by_type: dict[str, int] = {}
    by_day: dict[str, int] = {}
    first = last = None
    for hit in hits:
        hit = _require_dict(hit, "hits")
        value = _require_text(hit.get("value"), "hits.value")
        by_value[value] = by_value.get(value, 0) + 1
        by_source[str(hit.get("hit_source") or hit.get("source") or "desconhecida")] = by_source.get(str(hit.get("hit_source") or hit.get("source") or "desconhecida"), 0) + 1
        by_type[str(hit.get("type") or "other")] = by_type.get(str(hit.get("type") or "other"), 0) + 1
        when = _parse_time(hit.get("timestamp"))
        if when is not None:
            day = when.date().isoformat()
            by_day[day] = by_day.get(day, 0) + 1
            if first is None or when < first:
                first = when
            if last is None or when > last:
                last = when
    span_days = None
    if first is not None and last is not None:
        span_days = (last.date() - first.date()).days + 1
    top = sorted(by_value.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return {
        "total_hits": len(hits),
        "unique_iocs": len(by_value),
        "by_value": dict(sorted(by_value.items())),
        "by_source": dict(sorted(by_source.items())),
        "by_type": dict(sorted(by_type.items())),
        "by_day": dict(sorted(by_day.items())),
        "top_iocs": [{"value": v, "hits": n} for v, n in top],
        "first_hit": first.isoformat().replace("+00:00", "Z") if first else None,
        "last_hit": last.isoformat().replace("+00:00", "Z") if last else None,
        "span_days": span_days,
        "period_days": period_days,
    }


def ioc_bulk_import(items: list[dict[str, Any]], *, default_ttl_days: int = 90) -> dict[str, Any]:
    """Importa listas de indicadores em lote com validação e relatório de erros."""
    items = _require_list(items, "items")
    if not isinstance(default_ttl_days, int) or isinstance(default_ttl_days, bool) or default_ttl_days < 1:
        raise ValidationError("default_ttl_days deve ser um inteiro >= 1", field="default_ttl_days")
    imported: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    duplicates = 0
    for index, item in enumerate(items):
        try:
            item = _validate_ioc(item, f"items[{index}]")
        except ValidationError as exc:
            errors.append({"index": index, "error": str(exc)})
            continue
        value = str(item["value"]).strip()
        ioc_type = str(item.get("type") or "other").lower()
        key = (ioc_type, value.lower())
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        expires = item.get("expires_at") or item.get("valid_until")
        if not expires:
            first_seen = _parse_time(item.get("first_seen")) or datetime.now(timezone.utc)
            expires = (first_seen + timedelta(days=default_ttl_days)).isoformat().replace("+00:00", "Z")
        imported.append({
            "value": value,
            "type": ioc_type,
            "source": item.get("source"),
            "first_seen": item.get("first_seen"),
            "expires_at": expires,
            "status": "ativo",
            "hit_count": 0,
        })
    return {
        "imported": imported,
        "imported_count": len(imported),
        "errors": errors,
        "error_count": len(errors),
        "duplicates_skipped": duplicates,
        "total": len(items),
    }


def ioc_false_positive_mark(ioc: dict[str, Any], *, reason: str, evidence: str | None = None) -> dict[str, Any]:
    """Marca um indicador como falso positivo com motivo e evidência."""
    ioc = _validate_ioc(ioc)
    reason = _require_text(reason, "reason")
    marked = dict(ioc)
    marked["status"] = "falso_positivo"
    marked["false_positive_reason"] = reason
    if evidence is not None:
        marked["false_positive_evidence"] = _require_text(evidence, "evidence")
    marked["false_positive_marked_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return marked


def ioc_retire(ioc: dict[str, Any], *, reason: str = "") -> dict[str, Any]:
    """Aposenta um indicador mantendo o histórico de uso."""
    ioc = _validate_ioc(ioc)
    retired = dict(ioc)
    retired["status"] = "aposentado"
    retired["retired_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    retired["retire_reason"] = reason.strip() if isinstance(reason, str) else ""
    retired["history"] = list(ioc.get("history") or []) + [{
        "action": "aposentado",
        "at": retired["retired_at"],
        "reason": retired["retire_reason"],
        "hit_count": int(ioc.get("hit_count", 0) or 0),
    }]
    return retired


def ioc_reactivate(ioc: dict[str, Any], *, reason: str, new_expiry: str | None = None) -> dict[str, Any]:
    """Reativa um indicador aposentado quando há nova evidência."""
    ioc = _validate_ioc(ioc)
    reason = _require_text(reason, "reason")
    status = str(ioc.get("status") or "").lower()
    if status not in ("aposentado", "expirado"):
        raise ValidationError(
            f"só é possível reativar um indicador aposentado ou expirado (atual: {status or 'ativo'})",
            field="ioc.status",
        )
    if new_expiry is not None and _parse_time(new_expiry) is None:
        raise ValidationError("new_expiry deve ser um timestamp ISO 8601 válido", field="new_expiry")
    reactivated = dict(ioc)
    reactivated["status"] = "ativo"
    reactivated["reactivated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    reactivated["reactivate_reason"] = reason
    if new_expiry is not None:
        reactivated["expires_at"] = new_expiry
    reactivated["history"] = list(ioc.get("history") or []) + [{
        "action": "reativado",
        "at": reactivated["reactivated_at"],
        "reason": reason,
    }]
    return reactivated


def ioc_source_track(ioc: dict[str, Any], source: str, *, first_seen: str | None = None) -> dict[str, Any]:
    """Registra todas as fontes que já reportaram um indicador."""
    ioc = _validate_ioc(ioc)
    source = _require_text(source, "source")
    if first_seen is not None and _parse_time(first_seen) is None:
        raise ValidationError("first_seen deve ser um timestamp ISO 8601 válido", field="first_seen")
    tracked = dict(ioc)
    raw_sources = list(ioc.get("sources") or [])
    # Normaliza para lista de dicts {"source": nome, ...}.
    sources: list[dict[str, Any]] = []
    for item in raw_sources:
        if isinstance(item, str):
            sources.append({"source": item})
        elif isinstance(item, dict) and item.get("source"):
            sources.append(dict(item))
    if ioc.get("source") and str(ioc["source"]) not in {s["source"] for s in sources}:
        sources.append({"source": str(ioc["source"])})
    entry: dict[str, Any] = {"source": source}
    if first_seen is not None:
        entry["first_seen"] = first_seen
    if source not in {s["source"] for s in sources}:
        sources.append(entry)
    tracked["sources"] = sources
    tracked["source_count"] = len({s["source"] for s in sources})
    return tracked


def ioc_overlap_sets(set_a: list[dict[str, Any]], set_b: list[dict[str, Any]], *, label_a: str = "A", label_b: str = "B") -> dict[str, Any]:
    """Compara conjuntos de indicadores de fontes distintas e mede a interseção."""
    set_a = _require_list(set_a, "set_a")
    set_b = _require_list(set_b, "set_b")
    label_a = _require_text(label_a, "label_a")
    label_b = _require_text(label_b, "label_b")

    def _keys(items: list[dict[str, Any]], field: str) -> set[str]:
        keys: set[str] = set()
        for item in items:
            item = _validate_ioc(item, field)
            keys.add(f"{str(item.get('type') or 'other').lower()}:{str(item['value']).strip().lower()}")
        return keys

    keys_a = _keys(set_a, "set_a")
    keys_b = _keys(set_b, "set_b")
    intersection = keys_a & keys_b
    union = keys_a | keys_b
    return {
        "label_a": label_a,
        "label_b": label_b,
        "count_a": len(keys_a),
        "count_b": len(keys_b),
        "intersection": sorted(intersection),
        "intersection_count": len(intersection),
        "only_a": sorted(keys_a - keys_b),
        "only_b": sorted(keys_b - keys_a),
        "jaccard": round(len(intersection) / len(union), 4) if union else 0.0,
        "overlap_a": round(len(intersection) / len(keys_a), 4) if keys_a else 0.0,
        "overlap_b": round(len(intersection) / len(keys_b), 4) if keys_b else 0.0,
    }


def ioc_age_report(iocs: list[dict[str, Any]], *, now: str | None = None) -> dict[str, Any]:
    """Gera relatório de idade dos indicadores ativos por tipo e fonte."""
    iocs = _require_list(iocs, "iocs")
    reference = _parse_time(now) if now is not None else datetime.now(timezone.utc)
    if reference is None:
        raise ValidationError("now deve ser um timestamp ISO 8601 válido", field="now")
    by_type: dict[str, dict[str, Any]] = {}
    by_source: dict[str, dict[str, Any]] = {}
    ages: list[float] = []
    oldest = newest = None
    active = 0
    for ioc in iocs:
        ioc = _validate_ioc(ioc, "iocs")
        if _status_of(ioc, reference) != "ativo":
            continue
        active += 1
        first_seen = _parse_time(ioc.get("first_seen"))
        age_days = (reference - first_seen).days if first_seen is not None else None
        if age_days is not None:
            ages.append(float(age_days))
            entry = {"value": ioc["value"], "age_days": age_days}
            if oldest is None or age_days > oldest["age_days"]:
                oldest = entry
            if newest is None or age_days < newest["age_days"]:
                newest = entry
        ioc_type = str(ioc.get("type") or "other").lower()
        bucket = by_type.setdefault(ioc_type, {"count": 0, "ages": []})
        bucket["count"] += 1
        if age_days is not None:
            bucket["ages"].append(age_days)
        source = str(ioc.get("source") or "desconhecida")
        sbucket = by_source.setdefault(source, {"count": 0, "ages": []})
        sbucket["count"] += 1
        if age_days is not None:
            sbucket["ages"].append(age_days)

    def _summarize(buckets: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for key, bucket in sorted(buckets.items()):
            bucket_ages = bucket["ages"]
            out[key] = {
                "count": bucket["count"],
                "avg_age_days": round(sum(bucket_ages) / len(bucket_ages), 2) if bucket_ages else None,
                "max_age_days": max(bucket_ages) if bucket_ages else None,
            }
        return out

    return {
        "active_count": active,
        "total": len(iocs),
        "by_type": _summarize(by_type),
        "by_source": _summarize(by_source),
        "avg_age_days": round(sum(ages) / len(ages), 2) if ages else None,
        "oldest": oldest,
        "newest": newest,
        "evaluated_at": reference.isoformat().replace("+00:00", "Z"),
    }
