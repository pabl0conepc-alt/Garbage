"""Automação local da plataforma (lote J05, grupo J).

Observação de diretório por polling, marcação e classificação
automáticas na importação, resumo diário e limpeza de execuções
antigas. Tudo local, só stdlib; nenhuma execução de conteúdo
importado, só leitura de arquivos e metadados.

Limitação LGPD: a classificação automática nunca decide sozinha o
tratamento de dado pessoal sensível — apenas sugere a classe e o
operador confirma; itens fora do escopo do caso são sinalizados.
"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable

from ..errors import ValidationError

__all__ = [
    "watch_directory_for_ingest",
    "auto_tag_on_import",
    "auto_classify_on_import",
    "generate_daily_digest",
    "cleanup_stale_automation_runs",
]

_MAX_FILE_BYTES = 100 * 1024 * 1024


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def watch_directory_for_ingest(
    directory: str,
    known_files: set[str],
    ingest_fn: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    """Observa uma pasta e importa novos arquivos automaticamente.

    Varre o diretório uma vez (polling de uma passada): arquivos
    ainda não presentes em ``known_files`` são passados a
    ``ingest_fn`` e marcados como conhecidos. Não executa os arquivos.
    """
    if not isinstance(directory, str) or not directory:
        raise ValidationError("directory não pode ser vazio")
    if not os.path.isdir(directory):
        raise ValidationError(f"diretório inexistente: {directory}")
    if not isinstance(known_files, set):
        raise ValidationError("known_files precisa ser um set")
    if not callable(ingest_fn):
        raise ValidationError("ingest_fn precisa ser chamável")
    imported: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if not os.path.isfile(path) or path in known_files:
            continue
        try:
            if os.path.getsize(path) > _MAX_FILE_BYTES:
                raise ValidationError("arquivo excede o tamanho máximo")
            result = ingest_fn(path)
            known_files.add(path)
            imported.append({"path": path, "result": result})
        except Exception as exc:  # noqa: BLE001 - registrado, não propagado
            errors.append({"path": path, "error": str(exc)})
    return {"directory": directory, "imported": imported, "errors": errors, "count": len(imported)}


def auto_tag_on_import(item: dict, rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Aplica tags automáticas a itens importados por regra.

    Cada regra tem ``field``, ``pattern`` (regex) e ``tag``. Devolve o
    item com as tags aplicadas e a lista de regras que casaram.
    """
    if not isinstance(item, dict):
        raise ValidationError("item precisa ser um dicionário")
    if not isinstance(rules, list):
        raise ValidationError("rules precisa ser uma lista")
    tags = list(item.get("tags") or [])
    matched: list[str] = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict) or not {"field", "pattern", "tag"} <= set(rule):
            raise ValidationError(f"regra {index} inválida")
        value = str(item.get(rule["field"], ""))
        if re.search(rule["pattern"], value, re.IGNORECASE):
            if rule["tag"] not in tags:
                tags.append(rule["tag"])
            matched.append(rule["tag"])
    out = dict(item)
    out["tags"] = tags
    return {"item": out, "tags_applied": matched}


def auto_classify_on_import(item: dict, policy: dict[str, Any]) -> dict[str, Any]:
    """Classifica itens importados conforme a política de governança.

    A política declara ``allowed_fields``, ``sensitive_fields`` e
    ``default_class``. Campos fora do escopo são sinalizados como
    ``out_of_scope`` e campos sensíveis elevam a classe para
    ``restrito`` aguardando confirmação do operador.
    """
    if not isinstance(item, dict):
        raise ValidationError("item precisa ser um dicionário")
    if not isinstance(policy, dict):
        raise ValidationError("policy precisa ser um dicionário")
    allowed = set(policy.get("allowed_fields") or [])
    sensitive = set(policy.get("sensitive_fields") or [])
    default_class = policy.get("default_class", "interno")
    fields = set(item.keys()) - {"tags"}
    out_of_scope = sorted(fields - allowed) if allowed else []
    sensitive_found = sorted(fields & sensitive)
    classification = default_class
    if sensitive_found:
        classification = "restrito"
    elif out_of_scope:
        classification = "revisar"
    return {
        "classification": classification,
        "out_of_scope_fields": out_of_scope,
        "sensitive_fields_found": sensitive_found,
        "requires_operator_review": bool(sensitive_found or out_of_scope),
    }


def generate_daily_digest(events: list[dict[str, Any]], day: str | date | None = None) -> dict[str, Any]:
    """Gera o resumo diário de atividades e alertas do operador.

    ``events`` é uma lista de ``{type, severity, message, at}``. O
    resumo conta por tipo e severidade e lista os alertas.
    """
    if not isinstance(events, list):
        raise ValidationError("events precisa ser uma lista")
    if day is None:
        day = date.today().isoformat()
    elif isinstance(day, date):
        day = day.isoformat()
    elif not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(day)):
        raise ValidationError("day precisa ser AAAA-MM-DD")
    by_type: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    alerts: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dicionário")
        by_type[event.get("type", "outro")] = by_type.get(event.get("type", "outro"), 0) + 1
        severity = str(event.get("severity", "info")).lower()
        by_severity[severity] = by_severity.get(severity, 0) + 1
        if severity in {"alerta", "alert", "warning", "critical", "critico"}:
            alerts.append(event)
    return {
        "day": str(day),
        "total_events": len(events),
        "by_type": by_type,
        "by_severity": by_severity,
        "alerts": alerts,
        "alert_count": len(alerts),
        "generated_at": _iso_now(),
    }


def cleanup_stale_automation_runs(
    runs: list[dict[str, Any]] | Any,
    retention_days: int = 90,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Remove registros antigos de execuções conforme a retenção.

    Aceita uma lista de execuções ``{id, finished_at}`` (ISO 8601) ou
    uma conexão sqlite3 com tabela ``automation_runs(id, finished_at)``.
    Devolve quantos restaram e quantos foram removidos.
    """
    if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 0:
        raise ValidationError("retention_days precisa ser um inteiro >= 0")
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    cutoff = ref - timedelta(days=retention_days)
    if hasattr(runs, "execute"):  # conexão sqlite3
        cursor = runs.execute("SELECT id, finished_at FROM automation_runs")
        rows = cursor.fetchall()
        stale = [row[0] for row in rows if _parse_iso(str(row[1])) < cutoff]
        if stale:
            runs.executemany("DELETE FROM automation_runs WHERE id = ?", [(rid,) for rid in stale])
            runs.commit()
        return {"kept": len(rows) - len(stale), "removed": len(stale), "removed_ids": stale, "cutoff": cutoff.isoformat()}
    if not isinstance(runs, list):
        raise ValidationError("runs precisa ser uma lista ou conexão sqlite3")
    kept: list[dict[str, Any]] = []
    removed: list[Any] = []
    for run in runs:
        if not isinstance(run, dict) or "finished_at" not in run:
            raise ValidationError("cada execução precisa ter finished_at")
        if _parse_iso(str(run["finished_at"])) < cutoff:
            removed.append(run.get("id"))
        else:
            kept.append(run)
    runs[:] = kept
    return {"kept": len(kept), "removed": len(removed), "removed_ids": removed, "cutoff": cutoff.isoformat()}


def _parse_iso(value: str) -> datetime:
    """Converte ISO 8601 em datetime ciente de fuso (UTC se ausente)."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
