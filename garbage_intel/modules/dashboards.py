"""Painéis (dashboards) e listas de observação por caso (grupo J, lote J03).

Estruturas em memória, offline, só biblioteca padrão: painéis com
widgets configuráveis, layout em grade, clonagem, exportação/importação
de configuração em JSON e painéis de monitoramento (watchlist) com
destaque de atividade nova desde a última visita do operador.

Limitação LGPD: painéis e watchlists só referenciam entidades já
presentes no caso, por id/rótulo do operador; nada aqui coleta dado
novo nem expõe dado pessoal além do que o operador registrou.
"""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ..errors import NotFoundError, ValidationError

__all__ = [
    "create_dashboard",
    "add_dashboard_widget",
    "remove_dashboard_widget",
    "arrange_dashboard_layout",
    "clone_dashboard",
    "export_dashboard_config",
    "import_dashboard_config",
    "create_watchlist_panel",
    "add_watchlist_entry",
    "highlight_new_activity",
]

_MAX_WIDGETS = 100
_MAX_ENTRIES = 1_000

WIDGET_TYPES = (
    "summary", "timeline", "entity_list", "map", "chart",
    "indicator_table", "notes", "activity_feed",
)

ENTITY_TYPES = (
    "domain", "ip", "url", "email", "username", "file_hash",
    "organization", "person_label", "keyword",
)

RISK_LEVELS = ("baixo", "médio", "alto", "crítico")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _timestamp(value: Any, field: str = "timestamp") -> str:
    """Normaliza carimbo ISO 8601; sem valor, usa o instante atual (UTC)."""
    if value is None:
        return datetime.now(timezone.utc).isoformat()
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be an ISO 8601 string")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"{field} must be ISO 8601") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.isoformat()


def _dashboard(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or "id" not in value or "widgets" not in value:
        raise ValidationError("dashboard must be a mapping created by create_dashboard")
    return value  # type: ignore[return-value]


def _new_id() -> str:
    return uuid.uuid4().hex


def create_dashboard(
    case_id: Any,
    title: Any,
    *,
    owner: Any = None,
    widgets: Any = None,
) -> dict[str, Any]:
    """Cria painel com widgets configuráveis por caso.

    Devolve o painel com id único, caso, título, dono e lista de widgets
    (vazia, salvo quando ``widgets`` traz definições prontas, validadas
    por :func:`add_dashboard_widget`). O painel é um dicionário em
    memória; nada é persistido em disco por este módulo.
    """
    case_id = _text(case_id, "case_id")
    title = _text(title, "title")
    if owner is not None:
        owner = _text(owner, "owner")
    dashboard: dict[str, Any] = {
        "id": _new_id(),
        "case_id": case_id,
        "title": title,
        "owner": owner,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "widgets": [],
    }
    if widgets is not None:
        if isinstance(widgets, (str, bytes, Mapping)) or not isinstance(widgets, Iterable):
            raise ValidationError("widgets must be a sequence of mappings")
        for widget in widgets:
            if not isinstance(widget, Mapping):
                raise ValidationError("each widget must be a mapping")
            add_dashboard_widget(
                dashboard,
                widget.get("widget_type"),
                title=widget.get("title"),
                config=widget.get("config"),
                position=widget.get("position"),
            )
    return dashboard


def add_dashboard_widget(
    dashboard: Any,
    widget_type: Any,
    *,
    title: Any,
    config: Any = None,
    position: Any = None,
) -> dict[str, Any]:
    """Adiciona widget a painel existente.

    ``widget_type`` precisa ser um dos tipos conhecidos (summary,
    timeline, entity_list, map, chart, indicator_table, notes,
    activity_feed). ``position`` opcional é ``{row, col}`` na grade;
    sem ela, o widget vai para o fim. Devolve o widget criado.
    """
    board = _dashboard(dashboard)
    widget_type = _text(widget_type, "widget_type")
    if widget_type not in WIDGET_TYPES:
        raise ValidationError(f"unknown widget_type: {widget_type}")
    title = _text(title, "title")
    if len(board["widgets"]) >= _MAX_WIDGETS:
        raise ValidationError(f"dashboard exceeds the {_MAX_WIDGETS} widget limit")
    if config is not None and not isinstance(config, Mapping):
        raise ValidationError("config must be a mapping")
    pos: dict[str, Any] | None = None
    if position is not None:
        if not isinstance(position, Mapping):
            raise ValidationError("position must be a mapping with row and col")
        row, col = position.get("row"), position.get("col")
        for name, value in (("row", row), ("col", col)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValidationError(f"position.{name} must be a non-negative integer")
        pos = {"row": row, "col": col}
    widget = {
        "id": _new_id(),
        "widget_type": widget_type,
        "title": title,
        "config": dict(config) if config else {},
        "position": pos,
    }
    board["widgets"].append(widget)
    return widget


def remove_dashboard_widget(dashboard: Any, widget_id: Any) -> dict[str, Any]:
    """Remove widget do painel.

    Devolve o widget removido. Levanta ``NotFoundError`` quando o id não
    existe no painel.
    """
    board = _dashboard(dashboard)
    widget_id = _text(widget_id, "widget_id")
    for index, widget in enumerate(board["widgets"]):
        if widget["id"] == widget_id:
            return board["widgets"].pop(index)
    raise NotFoundError(f"widget not found: {widget_id}")


def arrange_dashboard_layout(dashboard: Any, order: Any) -> dict[str, Any]:
    """Reordena widgets em grade do painel.

    ``order`` é a lista completa dos ids dos widgets, na nova ordem.
    Precisa conter exatamente os ids atuais, sem faltar nem repetir;
    as posições em grade são recalculadas em sequência (linha por
    linha, 3 colunas). Devolve o painel reordenado.
    """
    board = _dashboard(dashboard)
    if isinstance(order, (str, bytes, Mapping)) or not isinstance(order, Iterable):
        raise ValidationError("order must be a sequence of widget ids")
    order = [_text(item, "widget id") for item in order]
    current = [widget["id"] for widget in board["widgets"]]
    if sorted(order) != sorted(current):
        raise ValidationError("order must contain exactly the current widget ids")
    if len(set(order)) != len(order):
        raise ValidationError("order has duplicate widget ids")
    by_id = {widget["id"]: widget for widget in board["widgets"]}
    board["widgets"] = [by_id[widget_id] for widget_id in order]
    for index, widget in enumerate(board["widgets"]):
        widget["position"] = {"row": index // 3, "col": index % 3}
    return board


def clone_dashboard(
    dashboard: Any,
    *,
    new_case_id: Any = None,
    new_owner: Any = None,
) -> dict[str, Any]:
    """Duplica painel para outro caso ou operador.

    Cópia profunda: painel e widgets ganham ids novos; o original não
    muda. Sem ``new_case_id``, o clone fica no mesmo caso; sem
    ``new_owner``, mantém o dono original.
    """
    board = _dashboard(dashboard)
    clone = copy.deepcopy(board)
    clone["id"] = _new_id()
    if new_case_id is not None:
        clone["case_id"] = _text(new_case_id, "new_case_id")
    if new_owner is not None:
        clone["owner"] = _text(new_owner, "new_owner")
    clone["created_at"] = datetime.now(timezone.utc).isoformat()
    clone["cloned_from"] = board["id"]
    for widget in clone["widgets"]:
        widget["id"] = _new_id()
    return clone


def export_dashboard_config(dashboard: Any) -> str:
    """Exporta configuração do painel em JSON.

    Devolve a string JSON canônica (chaves ordenadas) do painel, pronta
    para guardar ou compartilhar entre operadores do mesmo caso.
    """
    board = _dashboard(dashboard)
    return json.dumps(board, sort_keys=True, ensure_ascii=False)


def import_dashboard_config(payload: Any) -> dict[str, Any]:
    """Importa configuração de painel validada.

    Aceita string JSON ou dicionário. Valida id, caso, título e cada
    widget (tipo conhecido, título presente, ids únicos); rejeita
    configuração incompleta ou com tipo desconhecido. Devolve o painel
    importado, com ``created_at`` preservado quando presente.
    """
    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise ValidationError("payload is not valid JSON") from exc
    elif isinstance(payload, Mapping):
        data = dict(payload)
    else:
        raise ValidationError("payload must be a JSON string or a mapping")
    if not isinstance(data, Mapping):
        raise ValidationError("payload must be a JSON object")
    case_id = _text(data.get("case_id"), "case_id")
    title = _text(data.get("title"), "title")
    board: dict[str, Any] = {
        "id": _text(data.get("id"), "id") if data.get("id") is not None else _new_id(),
        "case_id": case_id,
        "title": title,
        "owner": _text(data["owner"], "owner") if data.get("owner") is not None else None,
        "created_at": _timestamp(data.get("created_at")) if data.get("created_at") is not None else datetime.now(timezone.utc).isoformat(),
        "widgets": [],
    }
    widgets = data.get("widgets", [])
    if isinstance(widgets, (str, bytes, Mapping)) or not isinstance(widgets, Iterable):
        raise ValidationError("widgets must be a sequence")
    seen: set[str] = set()
    for widget in widgets:
        if not isinstance(widget, Mapping):
            raise ValidationError("each widget must be a mapping")
        widget_type = _text(widget.get("widget_type"), "widget_type")
        if widget_type not in WIDGET_TYPES:
            raise ValidationError(f"unknown widget_type: {widget_type}")
        widget_id = _text(widget.get("id"), "widget id") if widget.get("id") is not None else _new_id()
        if widget_id in seen:
            raise ValidationError(f"duplicate widget id: {widget_id}")
        seen.add(widget_id)
        config = widget.get("config")
        if config is not None and not isinstance(config, Mapping):
            raise ValidationError("widget config must be a mapping")
        board["widgets"].append({
            "id": widget_id,
            "widget_type": widget_type,
            "title": _text(widget.get("title"), "widget title"),
            "config": dict(config) if config else {},
            "position": dict(widget["position"]) if isinstance(widget.get("position"), Mapping) else None,
        })
    return board


def create_watchlist_panel(
    case_id: Any,
    *,
    title: Any = "Watchlist",
    entities: Any = None,
) -> dict[str, Any]:
    """Cria painel de monitoramento de entidades observadas.

    Devolve o painel com lista de entradas vazia (ou preenchida a partir
    de ``entities``, cada uma um mapeamento com ``entity_type`` e
    ``entity_value``). Entradas duplicadas são ignoradas na criação.
    """
    case_id = _text(case_id, "case_id")
    title = _text(title, "title")
    panel: dict[str, Any] = {
        "id": _new_id(),
        "case_id": case_id,
        "title": title,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "entries": [],
    }
    if entities is not None:
        if isinstance(entities, (str, bytes, Mapping)) or not isinstance(entities, Iterable):
            raise ValidationError("entities must be a sequence of mappings")
        for entity in entities:
            if not isinstance(entity, Mapping):
                raise ValidationError("each entity must be a mapping")
            add_watchlist_entry(
                panel,
                entity.get("entity_type"),
                entity.get("entity_value"),
                note=entity.get("note"),
                risk=entity.get("risk"),
            )
    return panel


def add_watchlist_entry(
    panel: Any,
    entity_type: Any,
    entity_value: Any,
    *,
    note: Any = None,
    risk: Any = None,
) -> dict[str, Any]:
    """Adiciona entidade à lista de observação.

    ``entity_type`` precisa ser um dos tipos conhecidos (domain, ip,
    url, email, username, file_hash, organization, person_label,
    keyword). Entrada duplicada (mesmo tipo e valor) devolve a entrada
    existente sem duplicar. ``risk`` opcional é baixo, médio, alto ou
    crítico.
    """
    if not isinstance(panel, Mapping) or "entries" not in panel:
        raise ValidationError("panel must be a mapping created by create_watchlist_panel")
    entity_type = _text(entity_type, "entity_type")
    if entity_type not in ENTITY_TYPES:
        raise ValidationError(f"unknown entity_type: {entity_type}")
    entity_value = _text(entity_value, "entity_value")
    if len(entity_value) > 2_048:
        raise ValidationError("entity_value exceeds the 2048 character limit")
    if risk is not None:
        risk = _text(risk, "risk")
        if risk not in RISK_LEVELS:
            raise ValidationError(f"unknown risk level: {risk}")
    if note is not None:
        note = _text(note, "note")
    for entry in panel["entries"]:
        if entry["entity_type"] == entity_type and entry["entity_value"] == entity_value:
            return entry
    if len(panel["entries"]) >= _MAX_ENTRIES:
        raise ValidationError(f"watchlist exceeds the {_MAX_ENTRIES} entry limit")
    entry = {
        "id": _new_id(),
        "entity_type": entity_type,
        "entity_value": entity_value,
        "note": note,
        "risk": risk,
        "added_at": datetime.now(timezone.utc).isoformat(),
    }
    panel["entries"].append(entry)
    return entry


def highlight_new_activity(
    items: Any,
    *,
    last_visit: Any,
) -> dict[str, Any]:
    """Destaca atividade nova desde a última visita do operador.

    Recebe itens ``{id, timestamp, ...}`` e ``last_visit`` (ISO 8601).
    Devolve os itens com ``timestamp`` posterior à última visita,
    ordenados do mais recente ao mais antigo, cada um marcado com
    ``is_new: True``, mais a contagem de novos e de antigos.
    """
    if isinstance(items, (str, bytes, Mapping)) or not isinstance(items, Iterable):
        raise ValidationError("items must be a sequence of mappings")
    last = datetime.fromisoformat(_timestamp(last_visit, "last_visit").replace("Z", "+00:00"))
    new_items: list[dict[str, Any]] = []
    old_count = 0
    for item in items:
        if not isinstance(item, Mapping):
            raise ValidationError("each item must be a mapping")
        stamp = _timestamp(item.get("timestamp"), "timestamp")
        moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        marked = dict(item)
        marked["timestamp"] = stamp
        if moment > last:
            marked["is_new"] = True
            new_items.append(marked)
        else:
            old_count += 1
    new_items.sort(key=lambda entry: entry["timestamp"], reverse=True)
    return {
        "last_visit": last.isoformat(),
        "new_count": len(new_items),
        "old_count": old_count,
        "new_items": new_items,
    }
