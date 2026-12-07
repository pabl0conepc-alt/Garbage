"""Quadros kanban do caso (lote J05, grupo J).

Quadros em memória: dicionários passados pelo chamador. Cada cartão
registra quem o moveu e quando; prazos e checklists ficam no cartão.

Limitação LGPD: cartões não devem conter dados pessoais de titulares
além do estritamente necessário ao fluxo do caso; o campo de
responsável guarda apenas o identificador do operador.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_kanban_board",
    "move_card_between_columns",
    "add_card_checklist",
    "set_card_due_date",
    "filter_board_by_tag",
]


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def _check_board(board: Any) -> dict:
    """Valida a estrutura mínima de um quadro."""
    if not isinstance(board, dict) or "columns" not in board or not isinstance(board["columns"], dict):
        raise ValidationError("board inválido")
    return board


def create_kanban_board(
    name: str,
    columns: list[str] | None = None,
    owner: str = "",
) -> dict[str, Any]:
    """Cria um quadro kanban com colunas de fluxo do caso."""
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name não pode ser vazio")
    cols = columns or ["a_fazer", "em_andamento", "revisao", "concluido"]
    if len(set(cols)) != len(cols) or any(not isinstance(c, str) or not c.strip() for c in cols):
        raise ValidationError("columns precisa ter nomes únicos e não vazios")
    return {
        "id": str(uuid.uuid4()),
        "name": name.strip(),
        "owner": owner,
        "columns": {c: [] for c in cols},
        "created_at": _iso_now(),
    }


def move_card_between_columns(
    board: dict,
    card_id: str,
    to_column: str,
    operator: str,
) -> dict[str, Any]:
    """Move um cartão entre colunas com registro de quem moveu."""
    _check_board(board)
    if to_column not in board["columns"]:
        raise ValidationError(f"coluna inexistente: {to_column}")
    if not isinstance(operator, str) or not operator.strip():
        raise ValidationError("operator não pode ser vazio")
    for column, cards in board["columns"].items():
        for index, card in enumerate(cards):
            if isinstance(card, dict) and card.get("id") == card_id:
                if column == to_column:
                    raise ValidationError("cartão já está na coluna de destino")
                moved = dict(card)
                moved["history"] = list(card.get("history") or []) + [{
                    "from": column,
                    "to": to_column,
                    "by": operator.strip(),
                    "at": _iso_now(),
                }]
                del cards[index]
                board["columns"][to_column].append(moved)
                return {"card": moved, "from": column, "to": to_column, "by": operator.strip()}
    raise ValidationError(f"cartão não encontrado: {card_id}")


def add_card_checklist(card: dict, items: list[str]) -> dict[str, Any]:
    """Adiciona um checklist a um cartão do quadro."""
    if not isinstance(card, dict) or "id" not in card:
        raise ValidationError("card inválido")
    if not isinstance(items, list) or not items or any(not isinstance(i, str) or not i.strip() for i in items):
        raise ValidationError("items precisa ser uma lista não vazia de textos")
    checklist = list(card.get("checklist") or [])
    for item in items:
        checklist.append({"item": item.strip(), "done": False})
    card["checklist"] = checklist
    return {
        "card_id": card["id"],
        "checklist": checklist,
        "total": len(checklist),
        "done": sum(1 for entry in checklist if entry["done"]),
    }


def set_card_due_date(
    card: dict,
    due_date: str,
    alert_days_before: int = 2,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Define o prazo de um cartão com alerta de vencimento."""
    if not isinstance(card, dict) or "id" not in card:
        raise ValidationError("card inválido")
    try:
        due = datetime.fromisoformat(due_date.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"due_date inválida: {due_date}") from exc
    if due.tzinfo is None:
        due = due.replace(tzinfo=timezone.utc)
    if isinstance(alert_days_before, bool) or not isinstance(alert_days_before, int) or alert_days_before < 0:
        raise ValidationError("alert_days_before precisa ser um inteiro >= 0")
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    alert_at = due - timedelta(days=alert_days_before)
    card["due_date"] = due.isoformat()
    card["alert_at"] = alert_at.isoformat()
    status = "vencido" if due < ref else "alerta" if alert_at <= ref else "no_prazo"
    card["due_status"] = status
    return {"card_id": card["id"], "due_date": due.isoformat(), "alert_at": alert_at.isoformat(), "status": status}


def filter_board_by_tag(board: dict, tag: str) -> list[dict[str, Any]]:
    """Filtra cartões do quadro por etiqueta."""
    _check_board(board)
    if not isinstance(tag, str) or not tag.strip():
        raise ValidationError("tag não pode ser vazia")
    wanted = tag.strip()
    found: list[dict[str, Any]] = []
    for column, cards in board["columns"].items():
        for card in cards:
            if isinstance(card, dict) and wanted in (card.get("tags") or []):
                entry = dict(card)
                entry["column"] = column
                found.append(entry)
    return found
