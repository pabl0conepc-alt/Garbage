"""Espaço de trabalho do operador (grupo J — Plataforma, lote J02).

Visões salvas, filtros rápidos, atalhos, preferências de interface,
exportação de tabelas e colunas calculadas. Tudo local, em SQLite ou em
memória; nenhuma rede, nenhum dado pessoal sensível.

Limitação LGPD: as preferências e visões guardam apenas identificadores
de operador e configurações de interface. Nada aqui coleta dado pessoal
de terceiros.
"""

from __future__ import annotations

import ast
import csv
import difflib
import html
import io
import json
import mimetypes
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_saved_view",
    "apply_saved_view",
    "share_saved_view",
    "toggle_dark_light_theme",
    "set_density_preference",
    "register_keyboard_shortcut",
    "list_keyboard_shortcuts",
    "create_quick_filter",
    "build_faceted_search",
    "preview_file_inline",
    "compare_items_side_by_side",
    "export_view_as_csv",
    "export_view_as_json",
    "print_friendly_view",
    "collapse_expand_section",
    "set_workspace_language",
    "create_custom_column",
]

#: Operadores de filtro suportados por visões e filtros rápidos.
FILTER_OPERATORS = ("eq", "ne", "contains", "gt", "lt", "gte", "lte", "in")

#: Densidades de interface aceitas.
DENSITIES = ("compacta", "confortavel")
_DENSITY_ALIASES = {"compact": "compacta", "comfortable": "confortavel"}

#: Temas aceitos.
THEMES = ("claro", "escuro")

#: Idiomas de interface aceitos.
LANGUAGES = ("pt-BR", "en", "es", "fr", "de")

#: Tamanho máximo de arquivo aceito na prévia inline (10 MiB).
MAX_PREVIEW_BYTES = 10 * 1024 * 1024

#: Caracteres máximos da prévia de texto.
MAX_PREVIEW_CHARS = 4000

_NAME_RE = re.compile(r"^[\w][\w .-]{0,127}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS saved_views (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    filters TEXT NOT NULL DEFAULT '[]',
    columns TEXT NOT NULL DEFAULT '[]',
    owner TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS view_shares (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    view_id INTEGER NOT NULL REFERENCES saved_views(id),
    operator TEXT NOT NULL,
    shared_at TEXT NOT NULL,
    UNIQUE(view_id, operator)
);
CREATE TABLE IF NOT EXISTS keyboard_shortcuts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    keys TEXT NOT NULL,
    action TEXT NOT NULL,
    context TEXT NOT NULL DEFAULT 'global',
    created_at TEXT NOT NULL,
    UNIQUE(keys, context)
);
CREATE TABLE IF NOT EXISTS quick_filters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    field TEXT NOT NULL,
    operator TEXT NOT NULL,
    value TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ui_state (
    section TEXT PRIMARY KEY,
    collapsed INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS operator_preferences (
    operator TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (operator, key)
);
CREATE TABLE IF NOT EXISTS custom_columns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    expression TEXT NOT NULL,
    fields TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
"""


def _now() -> str:
    """Devolve o instante atual em ISO 8601 (UTC)."""
    return datetime.now(timezone.utc).isoformat()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    """Cria as tabelas do espaço de trabalho se ainda não existirem."""
    conn.executescript(_SCHEMA)
    conn.commit()


def _check_name(name: Any, campo: str = "nome") -> str:
    """Valida um nome curto e devolve-o sem espaços nas pontas."""
    if not isinstance(name, str) or not name.strip():
        raise ValidationError(f"{campo} é obrigatório", field=campo)
    name = name.strip()
    if not _NAME_RE.match(name):
        raise ValidationError(f"{campo} inválido: {name!r}", field=campo)
    return name


def _check_identifier(name: Any, campo: str = "nome") -> str:
    """Valida um identificador (letras, dígitos e ``_``)."""
    if not isinstance(name, str) or not _IDENTIFIER_RE.match(name):
        raise ValidationError(f"{campo} inválido: {name!r}", field=campo)
    return name


def _check_operator(operator: Any) -> str:
    """Valida um operador de filtro."""
    if operator not in FILTER_OPERATORS:
        raise ValidationError(
            f"operador inválido: {operator!r} (use um de {', '.join(FILTER_OPERATORS)})",
            field="operator",
        )
    return operator


def _check_filters(filters: Any) -> list[dict[str, Any]]:
    """Valida a lista de filtros de uma visão salva."""
    if not isinstance(filters, list):
        raise ValidationError("filters deve ser uma lista", field="filters")
    out: list[dict[str, Any]] = []
    for item in filters:
        if not isinstance(item, dict):
            raise ValidationError("cada filtro deve ser um objeto", field="filters")
        field = item.get("field")
        if not isinstance(field, str) or not field.strip():
            raise ValidationError("filtro sem field", field="filters")
        op = _check_operator(item.get("operator", "eq"))
        if "value" not in item:
            raise ValidationError("filtro sem value", field="filters")
        out.append({"field": field.strip(), "operator": op, "value": item["value"]})
    return out


def _check_columns(columns: Any) -> list[str]:
    """Valida a lista de colunas de uma visão salva."""
    if not isinstance(columns, list):
        raise ValidationError("columns deve ser uma lista", field="columns")
    out: list[str] = []
    for col in columns:
        if not isinstance(col, str) or not col.strip():
            raise ValidationError("coluna inválida", field="columns")
        out.append(col.strip())
    return out


def _match(value: Any, operator: str, expected: Any) -> bool:
    """Testa um valor contra um filtro (eq, ne, contains, gt, lt, gte, lte, in)."""
    try:
        if operator == "eq":
            return value == expected
        if operator == "ne":
            return value != expected
        if operator == "contains":
            return str(expected).lower() in str(value).lower()
        if operator == "gt":
            return value > expected  # type: ignore[operator]
        if operator == "lt":
            return value < expected  # type: ignore[operator]
        if operator == "gte":
            return value >= expected  # type: ignore[operator]
        if operator == "lte":
            return value <= expected  # type: ignore[operator]
        if operator == "in":
            return value in expected
    except TypeError:
        return False
    return False


def create_saved_view(
    conn: sqlite3.Connection,
    name: str,
    filters: list[dict[str, Any]] | None = None,
    columns: list[str] | None = None,
    owner: str = "",
) -> dict[str, Any]:
    """Salva um conjunto de filtros e colunas como visão nomeada.

    A visão fica guardada no SQLite e pode ser reaplicada depois com
    :func:`apply_saved_view`. Nomes duplicados são rejeitados.
    """
    _ensure_schema(conn)
    name = _check_name(name)
    filters = _check_filters(filters or [])
    columns = _check_columns(columns or [])
    if owner and not isinstance(owner, str):
        raise ValidationError("owner deve ser texto", field="owner")
    try:
        cur = conn.execute(
            "INSERT INTO saved_views (name, filters, columns, owner, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (name, json.dumps(filters, ensure_ascii=False),
             json.dumps(columns, ensure_ascii=False), owner.strip(), _now()),
        )
    except sqlite3.IntegrityError:
        raise ValidationError(f"já existe uma visão chamada {name!r}", field="name")
    conn.commit()
    return {"id": cur.lastrowid, "name": name, "filters": filters,
            "columns": columns, "owner": owner.strip()}


def _get_view(conn: sqlite3.Connection, name: str) -> dict[str, Any]:
    """Busca uma visão salva pelo nome ou levanta ValidationError."""
    _ensure_schema(conn)
    row = conn.execute(
        "SELECT id, name, filters, columns, owner FROM saved_views WHERE name = ?",
        (_check_name(name),),
    ).fetchone()
    if row is None:
        raise ValidationError(f"visão não encontrada: {name!r}", field="name")
    return {"id": row[0], "name": row[1],
            "filters": json.loads(row[2]), "columns": json.loads(row[3]),
            "owner": row[4]}


def apply_saved_view(
    conn: sqlite3.Connection,
    name: str,
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Aplica uma visão salva à tabela atual (lista de registros).

    Filtra as linhas pelos filtros da visão e projeta só as colunas
    escolhidas; se a visão não tem colunas, devolve as linhas inteiras.
    """
    view = _get_view(conn, name)
    if not isinstance(rows, list):
        raise ValidationError("rows deve ser uma lista", field="rows")
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValidationError("cada linha deve ser um objeto", field="rows")
        if all(_match(row.get(f["field"]), f["operator"], f["value"])
               for f in view["filters"]):
            if view["columns"]:
                out.append({c: row.get(c) for c in view["columns"]})
            else:
                out.append(dict(row))
    return out


def share_saved_view(
    conn: sqlite3.Connection,
    name: str,
    operator: str,
) -> dict[str, Any]:
    """Compartilha uma visão salva com outro operador do caso.

    Registra o compartilhamento; compartilhar de novo com o mesmo
    operador é rejeitado. O operador é só um identificador local.
    """
    view = _get_view(conn, name)
    operator = _check_name(operator, "operator")
    try:
        cur = conn.execute(
            "INSERT INTO view_shares (view_id, operator, shared_at)"
            " VALUES (?, ?, ?)",
            (view["id"], operator, _now()),
        )
    except sqlite3.IntegrityError:
        raise ValidationError(
            f"visão {name!r} já compartilhada com {operator!r}", field="operator")
    conn.commit()
    return {"id": cur.lastrowid, "view": name, "view_id": view["id"],
            "operator": operator}


def toggle_dark_light_theme(prefs: dict[str, Any]) -> dict[str, Any]:
    """Alterna o tema claro/escuro mantendo a monocromia.

    Recebe o dicionário de preferências do operador e devolve uma cópia
    com o tema invertido (``claro`` <-> ``escuro``). O tema atual
    inválido é rejeitado.
    """
    if not isinstance(prefs, dict):
        raise ValidationError("prefs deve ser um dicionário", field="prefs")
    current = prefs.get("theme", "claro")
    if current not in THEMES:
        raise ValidationError(f"tema inválido: {current!r}", field="theme")
    out = dict(prefs)
    out["theme"] = "escuro" if current == "claro" else "claro"
    return out


def set_density_preference(
    prefs: dict[str, Any],
    density: str,
) -> dict[str, Any]:
    """Ajusta a densidade da interface (``compacta`` ou ``confortavel``).

    Aceita também os apelidos em inglês ``compact`` e ``comfortable``.
    Devolve uma cópia das preferências com a densidade aplicada.
    """
    if not isinstance(prefs, dict):
        raise ValidationError("prefs deve ser um dicionário", field="prefs")
    if not isinstance(density, str):
        raise ValidationError("density deve ser texto", field="density")
    key = _DENSITY_ALIASES.get(density.strip().lower(), density.strip().lower())
    if key not in DENSITIES:
        raise ValidationError(
            f"densidade inválida: {density!r} (use compacta ou confortavel)",
            field="density")
    out = dict(prefs)
    out["density"] = key
    return out


def register_keyboard_shortcut(
    conn: sqlite3.Connection,
    keys: str,
    action: str,
    context: str = "global",
) -> dict[str, Any]:
    """Registra um atalho de teclado para uma ação da interface.

    ``keys`` usa a forma ``Ctrl+K`` (teclas separadas por ``+``).
    O mesmo atalho no mesmo contexto não pode ser registrado duas vezes.
    """
    _ensure_schema(conn)
    if not isinstance(keys, str) or not keys.strip():
        raise ValidationError("keys é obrigatório", field="keys")
    keys = "+".join(part.strip() for part in keys.strip().split("+") if part.strip())
    if not keys:
        raise ValidationError("keys é obrigatório", field="keys")
    action = _check_name(action, "action")
    context = _check_name(context, "context")
    try:
        cur = conn.execute(
            "INSERT INTO keyboard_shortcuts (keys, action, context, created_at)"
            " VALUES (?, ?, ?, ?)",
            (keys, action, context, _now()),
        )
    except sqlite3.IntegrityError:
        raise ValidationError(
            f"atalho {keys!r} já registrado no contexto {context!r}", field="keys")
    conn.commit()
    return {"id": cur.lastrowid, "keys": keys, "action": action,
            "context": context}


def list_keyboard_shortcuts(
    conn: sqlite3.Connection,
    context: str | None = None,
) -> list[dict[str, Any]]:
    """Lista os atalhos registrados, com ação e contexto.

    Sem ``context``, lista todos; com ele, só os daquele contexto.
    """
    _ensure_schema(conn)
    if context is None:
        rows = conn.execute(
            "SELECT id, keys, action, context FROM keyboard_shortcuts"
            " ORDER BY context, keys").fetchall()
    else:
        rows = conn.execute(
            "SELECT id, keys, action, context FROM keyboard_shortcuts"
            " WHERE context = ? ORDER BY keys",
            (_check_name(context, "context"),)).fetchall()
    return [{"id": r[0], "keys": r[1], "action": r[2], "context": r[3]}
            for r in rows]


def create_quick_filter(
    conn: sqlite3.Connection,
    name: str,
    field: str,
    value: Any,
    operator: str = "eq",
) -> dict[str, Any]:
    """Cria um filtro rápido reutilizável por campo e valor.

    O valor é guardado como JSON para preservar o tipo original
    (texto, número, booleano ou lista).
    """
    _ensure_schema(conn)
    name = _check_name(name)
    if not isinstance(field, str) or not field.strip():
        raise ValidationError("field é obrigatório", field="field")
    operator = _check_operator(operator)
    try:
        cur = conn.execute(
            "INSERT INTO quick_filters (name, field, operator, value, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (name, field.strip(), operator,
             json.dumps(value, ensure_ascii=False), _now()),
        )
    except sqlite3.IntegrityError:
        raise ValidationError(f"já existe um filtro chamado {name!r}", field="name")
    conn.commit()
    return {"id": cur.lastrowid, "name": name, "field": field.strip(),
            "operator": operator, "value": value}


def build_faceted_search(
    rows: list[dict[str, Any]],
    query: str = "",
    filters: dict[str, Any] | None = None,
    facet_fields: tuple[str, ...] = ("type", "origin"),
) -> dict[str, Any]:
    """Monta uma busca facetada por tipo, data e origem.

    Aplica a busca textual (subsequência em qualquer campo de texto) e
    os filtros de igualdade, e devolve os resultados junto com a
    contagem de cada faceta sobre o resultado filtrado.
    """
    if not isinstance(rows, list):
        raise ValidationError("rows deve ser uma lista", field="rows")
    if not isinstance(query, str):
        raise ValidationError("query deve ser texto", field="query")
    filters = filters or {}
    if not isinstance(filters, dict):
        raise ValidationError("filters deve ser um dicionário", field="filters")
    needle = query.strip().lower()
    results: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValidationError("cada linha deve ser um objeto", field="rows")
        if any(row.get(k) != v for k, v in filters.items()):
            continue
        if needle and not any(
            needle in str(v).lower() for v in row.values()
            if isinstance(v, (str, int, float, bool))
        ):
            continue
        results.append(dict(row))
    facets: dict[str, dict[str, int]] = {}
    for field in facet_fields:
        counts: dict[str, int] = {}
        for row in results:
            value = row.get(field)
            if value is None:
                continue
            counts[str(value)] = counts.get(str(value), 0) + 1
        facets[field] = dict(sorted(counts.items()))
    return {"results": results, "facets": facets, "total": len(results),
            "query": query.strip()}


def preview_file_inline(
    path: str | os.PathLike[str],
    max_chars: int = MAX_PREVIEW_CHARS,
) -> dict[str, Any]:
    """Gera uma prévia inline de um arquivo sem abrir editor externo.

    Lê no máximo 10 MiB, detecta conteúdo binário (byte nulo) e devolve
    os primeiros caracteres como texto. Arquivos binários devolvem só
    metadados, nunca o conteúdo bruto.
    """
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ValidationError("max_chars deve ser inteiro positivo", field="max_chars")
    target = Path(path)
    if not target.is_file():
        raise ValidationError(f"arquivo não encontrado: {target}", field="path")
    size = target.stat().st_size
    if size > MAX_PREVIEW_BYTES:
        raise ValidationError(
            f"arquivo grande demais para prévia: {size} bytes", field="path")
    data = target.read_bytes()
    is_binary = b"\x00" in data[:8192]
    mime, _ = mimetypes.guess_type(str(target))
    preview = ""
    truncated = False
    if not is_binary:
        text = data.decode("utf-8", errors="replace")
        if len(text) > max_chars:
            preview = text[:max_chars]
            truncated = True
        else:
            preview = text
    return {"path": str(target), "size": size, "is_binary": is_binary,
            "mime": mime or "application/octet-stream",
            "preview": preview, "truncated": truncated}


def compare_items_side_by_side(
    left: Any,
    right: Any,
) -> dict[str, Any]:
    """Exibe dois itens lado a lado com as diferenças destacadas.

    Para dicionários, compara chave a chave; para textos, gera um diff
    unificado; para outros tipos, compara por igualdade direta.
    """
    if isinstance(left, dict) and isinstance(right, dict):
        keys = sorted(set(left) | set(right))
        different: dict[str, dict[str, Any]] = {}
        only_left: dict[str, Any] = {}
        only_right: dict[str, Any] = {}
        for key in keys:
            if key not in left:
                only_right[key] = right[key]
            elif key not in right:
                only_left[key] = left[key]
            elif left[key] != right[key]:
                different[key] = {"left": left[key], "right": right[key]}
        return {"kind": "dict", "only_in_left": only_left,
                "only_in_right": only_right, "different": different,
                "equal": not different and not only_left and not only_right}
    if isinstance(left, str) and isinstance(right, str):
        diff = "\n".join(difflib.unified_diff(
            left.splitlines(), right.splitlines(),
            fromfile="left", tofile="right", lineterm=""))
        return {"kind": "text", "diff": diff, "equal": left == right}
    return {"kind": "value", "left": left, "right": right,
            "equal": left == right}


def _project(rows: list[dict[str, Any]], columns: list[str] | None) -> tuple[list[dict[str, Any]], list[str]]:
    """Projeta as linhas nas colunas pedidas (ou nas colunas presentes)."""
    if not isinstance(rows, list):
        raise ValidationError("rows deve ser uma lista", field="rows")
    for row in rows:
        if not isinstance(row, dict):
            raise ValidationError("cada linha deve ser um objeto", field="rows")
    if columns is None:
        cols: list[str] = []
        for row in rows:
            for key in row:
                if key not in cols:
                    cols.append(str(key))
    else:
        cols = _check_columns(columns)
    return [{c: row.get(c, "") for c in cols} for row in rows], cols


def export_view_as_csv(
    rows: list[dict[str, Any]],
    columns: list[str] | None = None,
) -> str:
    """Exporta a visão atual da tabela em CSV (texto, separado por vírgula)."""
    projected, cols = _project(rows, columns)
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    writer.writeheader()
    for row in projected:
        writer.writerow({c: row.get(c, "") for c in cols})
    return buf.getvalue()


def export_view_as_json(
    rows: list[dict[str, Any]],
    columns: list[str] | None = None,
) -> str:
    """Exporta a visão atual da tabela em JSON (lista de objetos)."""
    projected, _ = _project(rows, columns)
    return json.dumps(projected, ensure_ascii=False, indent=2)


def print_friendly_view(
    title: str,
    rows: list[dict[str, Any]],
    columns: list[str] | None = None,
) -> str:
    """Gera uma versão imprimível da visão atual, em HTML monocromático.

    Tabela simples com estilos de impressão (sem cores, sem scripts),
    pronta para abrir no navegador e imprimir.
    """
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("title é obrigatório", field="title")
    projected, cols = _project(rows, columns)
    esc = html.escape
    head = "".join(f"<th>{esc(c)}</th>" for c in cols)
    body_rows = []
    for row in projected:
        cells = "".join(f"<td>{esc(str(row.get(c, '')))}</td>" for c in cols)
        body_rows.append(f"<tr>{cells}</tr>")
    return (
        "<!DOCTYPE html>\n<html lang=\"pt-BR\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<title>{esc(title.strip())}</title>\n"
        "<style>body{font-family:sans-serif;color:#000;background:#fff}"
        "table{border-collapse:collapse;width:100%}"
        "th,td{border:1px solid #000;padding:4px 8px;text-align:left}"
        "@media print{body{margin:0}}</style>\n</head>\n<body>\n"
        f"<h1>{esc(title.strip())}</h1>\n<table>\n<thead><tr>{head}</tr></thead>\n"
        f"<tbody>\n{''.join(body_rows)}\n</tbody>\n</table>\n</body>\n</html>"
    )


def collapse_expand_section(
    conn: sqlite3.Connection,
    section: str,
    collapsed: bool,
) -> dict[str, Any]:
    """Recolhe ou expande uma seção da interface, com o estado salvo.

    O estado fica no SQLite por seção e sobrevive ao reinício.
    """
    _ensure_schema(conn)
    section = _check_name(section, "section")
    if not isinstance(collapsed, bool):
        raise ValidationError("collapsed deve ser booleano", field="collapsed")
    conn.execute(
        "INSERT INTO ui_state (section, collapsed, updated_at) VALUES (?, ?, ?)"
        " ON CONFLICT(section) DO UPDATE SET collapsed=excluded.collapsed,"
        " updated_at=excluded.updated_at",
        (section, 1 if collapsed else 0, _now()),
    )
    conn.commit()
    return {"section": section, "collapsed": collapsed}


def set_workspace_language(
    conn: sqlite3.Connection,
    operator: str,
    language: str,
) -> dict[str, Any]:
    """Define o idioma da interface para um operador.

    Idiomas aceitos: ``pt-BR``, ``en``, ``es``, ``fr`` e ``de``.
    """
    _ensure_schema(conn)
    operator = _check_name(operator, "operator")
    if language not in LANGUAGES:
        raise ValidationError(
            f"idioma inválido: {language!r} (use um de {', '.join(LANGUAGES)})",
            field="language")
    conn.execute(
        "INSERT INTO operator_preferences (operator, key, value, updated_at)"
        " VALUES (?, 'language', ?, ?)"
        " ON CONFLICT(operator, key) DO UPDATE SET value=excluded.value,"
        " updated_at=excluded.updated_at",
        (operator, language, _now()),
    )
    conn.commit()
    return {"operator": operator, "language": language}


#: Nós de AST permitidos em expressões de coluna calculada.
_SAFE_NODES = (
    ast.Expression, ast.BinOp, ast.UnaryOp, ast.Name, ast.Load, ast.Constant,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow,
    ast.USub, ast.UAdd, ast.Not, ast.Compare, ast.Eq, ast.NotEq, ast.Lt,
    ast.LtE, ast.Gt, ast.GtE, ast.BoolOp, ast.And, ast.Or,
    ast.IfExp,
)


def create_custom_column(
    conn: sqlite3.Connection,
    name: str,
    expression: str,
) -> dict[str, Any]:
    """Cria uma coluna calculada em tabela a partir de uma expressão.

    A expressão só pode usar aritmética, comparação e nomes de campos
    (ex.: ``valor * 2`` ou ``a + b``); chamadas de função, atributos e
    qualquer outro nó de AST são rejeitados. Os campos usados ficam
    listados no retorno para o chamador saber o que a coluna precisa.
    """
    _ensure_schema(conn)
    name = _check_identifier(name)
    if not isinstance(expression, str) or not expression.strip():
        raise ValidationError("expression é obrigatória", field="expression")
    try:
        tree = ast.parse(expression.strip(), mode="eval")
    except SyntaxError as exc:
        raise ValidationError(f"expressão inválida: {exc}", field="expression")
    fields: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, _SAFE_NODES):
            raise ValidationError(
                f"expressão usa construção não permitida: {type(node).__name__}",
                field="expression")
        if isinstance(node, ast.Name):
            if node.id not in fields:
                fields.append(node.id)
    try:
        compiled = compile(tree, "<custom_column>", "eval")
    except ValueError as exc:  # pragma: no cover - defesa
        raise ValidationError(f"expressão inválida: {exc}", field="expression")
    # Prova a expressão com valores neutros para detectar erro de sintaxe
    # tardio antes de persistir.
    probe = {field: 1 for field in fields}
    try:
        eval(compiled, {"__builtins__": {}}, probe)  # noqa: S307 - AST validada
    except Exception as exc:
        raise ValidationError(f"expressão não avaliável: {exc}", field="expression")
    try:
        cur = conn.execute(
            "INSERT INTO custom_columns (name, expression, fields, created_at)"
            " VALUES (?, ?, ?, ?)",
            (name, expression.strip(), json.dumps(fields, ensure_ascii=False), _now()),
        )
    except sqlite3.IntegrityError:
        raise ValidationError(f"já existe uma coluna chamada {name!r}", field="name")
    conn.commit()
    return {"id": cur.lastrowid, "name": name,
            "expression": expression.strip(), "fields": fields}
