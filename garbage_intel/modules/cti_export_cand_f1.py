"""Exportação de CTI: CSV de eventos MISP, matriz ATT&CK e blocklists (grupo F, lote F05).

Exporta atributos de um evento MISP para CSV padronizado, exporta a matriz
ATT&CK com a cobertura local para CSV e exporta indicadores ativos em
formato de blocklist, separado por tipo.

Tudo aqui é offline e só biblioteca padrão: os dados entram como dicts já
fornecidos pelo operador; nenhuma função faz requisição de rede nem executa
conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só exporta indicadores de CTI de fontes públicas
já fornecidos pelo operador. Não resolve pessoas, não busca dados pessoais
e não faz doxxing.
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "misp_export_csv",
    "attack_matrix_export_csv",
    "ioc_export_blocklist",
]

_MAX_ATTRIBUTES = 50_000
_MAX_TECHNIQUES = 10_000
_MAX_INDICATORS = 50_000

_MISP_CSV_COLUMNS = ["event_uuid", "event_info", "attribute_uuid", "category",
                     "type", "value", "comment", "to_ids", "timestamp", "tags"]
_MATRIX_CSV_COLUMNS = ["tactic_id", "tactic_name", "technique_id",
                       "technique_name", "covered", "score", "comment"]
_BLOCKLIST_FORMATS = ("text", "hosts", "csv")

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$")


def _csv_text(rows: list[list[Any]], columns: list[str]) -> str:
    """Serializa linhas para CSV (``\\n`` como terminador, aspas quando preciso)."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(columns)
    writer.writerows(rows)
    return buffer.getvalue()


def _event_attributes(event: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai os atributos de um evento MISP."""
    raw = event.get("Attribute", event.get("attributes", []))
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValidationError("event attributes must be a list")
    if len(raw) > _MAX_ATTRIBUTES:
        raise ValidationError(f"too many attributes: max {_MAX_ATTRIBUTES}")
    for item in raw:
        if not isinstance(item, dict):
            raise ValidationError("event attributes must be dicts")
    return list(raw)


def _tags_text(attr: dict[str, Any]) -> str:
    """Concatena as tags de um atributo (``;`` como separador)."""
    raw = attr.get("Tag", attr.get("tags", [])) or []
    names: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            name = str(item.get("name", "")).strip()
        elif isinstance(item, str):
            name = item.strip()
        else:
            continue
        if name:
            names.append(name)
    return ";".join(sorted(set(names)))


def misp_export_csv(event: Any) -> str:
    """Exporta atributos de um evento MISP para CSV padronizado.

    Colunas: ``event_uuid, event_info, attribute_uuid, category, type,
    value, comment, to_ids, timestamp, tags`` (tags separadas por ``;``).
    Sem atributos, devolve só o cabeçalho. Levanta
    :class:`ValidationError` se o evento não for um dict.
    """
    if not isinstance(event, dict):
        raise ValidationError("event must be a MISP event dict")
    event_uuid = str(event.get("uuid", "") or "")
    event_info = str(event.get("info", "") or "")
    rows: list[list[Any]] = []
    for attr in _event_attributes(event):
        rows.append([
            event_uuid,
            event_info,
            str(attr.get("uuid", "") or ""),
            str(attr.get("category", "") or ""),
            str(attr.get("type", "") or ""),
            str(attr.get("value", "") or ""),
            str(attr.get("comment", "") or ""),
            "1" if attr.get("to_ids") else "0",
            str(attr.get("timestamp", "") or ""),
            _tags_text(attr),
        ])
    return _csv_text(rows, _MISP_CSV_COLUMNS)


def _matrix_tactics(matrix: Any) -> list[dict[str, Any]]:
    """Normaliza a matriz ATT&CK para uma lista de táticas com técnicas."""
    tactics: list[dict[str, Any]] = []
    if isinstance(matrix, dict):
        raw = matrix.get("tactics", matrix.get("matrix", []))
        if isinstance(raw, dict):
            raw = [{"name": name, "techniques": techniques}
                   for name, techniques in raw.items()]
        if not isinstance(raw, list):
            raise ValidationError("matrix tactics must be a list")
        tactics = raw
    elif isinstance(matrix, list):
        # Lista plana de técnicas (cada uma com a sua tática).
        grouped: dict[str, list[dict[str, Any]]] = {}
        order: list[str] = []
        for item in matrix:
            if not isinstance(item, dict):
                raise ValidationError("matrix techniques must be dicts")
            tactic = str(item.get("tactic", item.get("tactic_name", "")) or "")
            if tactic not in grouped:
                grouped[tactic] = []
                order.append(tactic)
            grouped[tactic].append(item)
        tactics = [{"name": name, "techniques": grouped[name]} for name in order]
    else:
        raise ValidationError("matrix must be a dict or a list")
    if len(tactics) > _MAX_TECHNIQUES:
        raise ValidationError(f"too many tactics: max {_MAX_TECHNIQUES}")
    return tactics


def attack_matrix_export_csv(matrix: Any) -> str:
    """Exporta a matriz ATT&CK com cobertura local para CSV.

    Aceita dict com ``tactics`` (lista de ``{id, name, techniques}`` ou
    dict nome -> técnicas), ou lista plana de técnicas com campo
    ``tactic``. Cada técnica vira uma linha com ``tactic_id, tactic_name,
    technique_id, technique_name, covered, score, comment``; ``covered``
    sai como ``1``/``0``. Levanta :class:`ValidationError` para entrada inválida.
    """
    rows: list[list[Any]] = []
    for tactic in _matrix_tactics(matrix):
        if not isinstance(tactic, dict):
            raise ValidationError("matrix tactics must be dicts")
        tactic_id = str(tactic.get("id", tactic.get("tactic_id", "")) or "")
        tactic_name = str(tactic.get("name", tactic.get("tactic_name", "")) or "")
        techniques = tactic.get("techniques", [])
        if not isinstance(techniques, list):
            raise ValidationError("tactic techniques must be a list")
        for technique in techniques:
            if not isinstance(technique, dict):
                raise ValidationError("techniques must be dicts")
            rows.append([
                tactic_id,
                tactic_name,
                str(technique.get("id", technique.get("technique_id", "")) or ""),
                str(technique.get("name", technique.get("technique_name", "")) or ""),
                "1" if technique.get("covered") else "0",
                str(technique.get("score", "") or ""),
                str(technique.get("comment", "") or ""),
            ])
    return _csv_text(rows, _MATRIX_CSV_COLUMNS)


def _is_domain_like(value: str) -> bool:
    """Diz se o valor parece um domínio (para o formato ``hosts``)."""
    return bool(_DOMAIN_RE.match(value.strip().lower()))


def _blocklist_line(fmt: str, indicator_type: str, value: str) -> str:
    """Formata uma linha de blocklist conforme o formato pedido."""
    if fmt == "hosts":
        if _is_domain_like(value) or indicator_type in ("domain", "hostname"):
            return f"0.0.0.0 {value}"
        return value
    if fmt == "csv":
        return f"{indicator_type},{value}"
    return value


def ioc_export_blocklist(indicators: Any, format: str = "text") -> dict[str, Any]:
    """Exporta indicadores ativos em formato de blocklist por tipo.

    ``indicators`` é uma lista de ``{type, value, active}``; indicadores com
    ``active`` falso são ignorados (e contados em ``skipped_inactive``).
    ``format`` é ``text`` (um valor por linha), ``hosts`` (domínios como
    ``0.0.0.0 <domínio>``) ou ``csv`` (``tipo,valor``). Devolve ``format``,
    ``blocklists`` (``{tipo: texto}``), ``total``, ``types`` e
    ``skipped_inactive``. Levanta :class:`ValidationError` para formato
    desconhecido ou indicador sem tipo/valor.
    """
    fmt = str(format or "").strip().lower()
    if fmt not in _BLOCKLIST_FORMATS:
        raise ValidationError(
            f"unknown blocklist format {format!r}: expected one of "
            f"{', '.join(_BLOCKLIST_FORMATS)}")
    if not isinstance(indicators, list):
        raise ValidationError("indicators must be a list")
    if len(indicators) > _MAX_INDICATORS:
        raise ValidationError(f"too many indicators: max {_MAX_INDICATORS}")
    grouped: dict[str, list[str]] = {}
    skipped_inactive = 0
    for indicator in indicators:
        if not isinstance(indicator, dict):
            raise ValidationError("indicators must be dicts")
        if not indicator.get("active", True):
            skipped_inactive += 1
            continue
        indicator_type = str(indicator.get("type", "") or "").strip().lower()
        value = str(indicator.get("value", "") or "").strip()
        if not indicator_type:
            raise ValidationError("indicator must have a non-empty 'type'")
        if not value:
            raise ValidationError("indicator must have a non-empty 'value'")
        grouped.setdefault(indicator_type, [])
        if value not in grouped[indicator_type]:
            grouped[indicator_type].append(value)
    blocklists: dict[str, str] = {}
    total = 0
    for indicator_type in sorted(grouped):
        values = sorted(grouped[indicator_type])
        lines = [_blocklist_line(fmt, indicator_type, value) for value in values]
        blocklists[indicator_type] = "\n".join(lines) + ("\n" if lines else "")
        total += len(values)
    return {"format": fmt, "blocklists": blocklists, "total": total,
            "types": sorted(blocklists), "skipped_inactive": skipped_inactive}
