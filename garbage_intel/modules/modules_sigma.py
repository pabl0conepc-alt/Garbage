"""Regras Sigma: interpretação, renderização, condições e modificadores (grupo F, lote F05).

Interpreta regras Sigma em YAML (subconjunto sem dependências externas),
reconstrói o YAML canônico, interpreta e normaliza condições lógicas,
expande seleções com curingas/listas e aplica modificadores de campo.

Tudo aqui é offline e só biblioteca padrão: as regras entram como dict,
JSON ou texto YAML já fornecidos pelo operador; nenhuma função faz
requisição de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só processa regras de detecção fornecidas pelo
operador. Não resolve pessoas, não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import base64
import copy
import json
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "sigma_rule_parse",
    "sigma_rule_render",
    "sigma_condition_parse",
    "sigma_condition_normalize",
    "sigma_selection_expand",
    "sigma_modifier_apply",
]

_MAX_TEXT = 1_000_000
_MAX_DEPTH = 32

# Ordem canônica dos campos de topo ao renderizar uma regra.
_FIELD_ORDER = [
    "title", "id", "status", "description", "references", "author", "date",
    "modified", "tags", "logsource", "detection", "falsepositives", "level",
    "fields", "related",
]

_MODIFIERS = {
    "contains", "startswith", "endswith", "re", "base64", "base64offset",
    "windash", "utf16le", "utf16be", "utf16", "all", "lt", "lte", "gt", "gte",
}


def _require_text(data: Any, name: str = "rule") -> str:
    """Devolve o texto de uma regra (str/bytes) ou levanta ValidationError."""
    if isinstance(data, (bytes, bytearray)):
        try:
            return bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{name} must be UTF-8 text") from exc
    if not isinstance(data, str):
        raise ValidationError(f"{name} must be a dict, JSON text or YAML text")
    return data


# ---------------------------------------------------------------------------
# Subconjunto de YAML (mapeamentos por indentação, listas, escalares)
# ---------------------------------------------------------------------------

_KEY_RE = re.compile(r"^([^:#][^:]*?):(?:\s+(.*))?$")
_FLOW_SPLIT_RE = re.compile(r",(?=(?:[^\"']|[\"'][^\"']*[\"'])*$)")


def _strip_comment(line: str) -> str:
    """Remove comentário ``#`` fora de aspas (aproximação segura)."""
    in_single = in_double = False
    for index, char in enumerate(line):
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            if index == 0 or line[index - 1] != "\\":
                in_double = not in_double
        elif char == "#" and not in_single and not in_double:
            if index == 0 or line[index - 1] in " \t":
                return line[:index].rstrip()
    return line.rstrip()


def _yaml_scalar(text: str) -> Any:
    """Converte um escalar YAML simples para o valor Python correspondente."""
    value = text.strip()
    if value == "":
        return ""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        inner = value[1:-1]
        if value[0] == "'":
            return inner.replace("''", "'")
        try:
            decoded = json.loads(value)
        except ValueError:
            return inner
        return decoded if isinstance(decoded, str) else inner
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_yaml_scalar(part) for part in _FLOW_SPLIT_RE.split(inner)]
    if value.startswith("{") and value.endswith("}"):
        inner = value[1:-1].strip()
        result: dict[str, Any] = {}
        if inner:
            for part in _FLOW_SPLIT_RE.split(inner):
                if ":" not in part:
                    continue
                key, _, item = part.partition(":")
                result[key.strip().strip("'\"")] = _yaml_scalar(item)
        return result
    lowered = value.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if lowered in ("null", "~", "none"):
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return _strip_comment(value)


def _parse_yaml(text: str) -> dict[str, Any]:
    """Interpreta o subconjunto de YAML usado por regras Sigma.

    Suporta mapeamentos por indentação, listas de escalares, listas de
    mapeamentos (``- chave: valor``), blocos literais/dobrados (``|``/``>``)
    e coleções em fluxo (``[a, b]``). Âncoras, aliases e tags não são
    interpretados.
    """
    rows: list[tuple[int, str]] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.expandtabs(4)
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        rows.append((indent, _strip_comment(line[indent:])))
    if not rows:
        return {}

    position = 0

    def parse_block(level: int, depth: int) -> Any:
        nonlocal position
        if depth > _MAX_DEPTH:
            raise ValidationError("YAML nesting too deep")
        node: Any = None
        while position < len(rows):
            indent, body = rows[position]
            if indent < level:
                break
            if indent > level:
                # Linha mais profunda sem chave-pai: ignora em vez de adivinhar.
                position += 1
                continue
            if body.startswith("- ") or body == "-":
                if node is None:
                    node = []
                if not isinstance(node, list):
                    break
                rest = body[2:].strip() if body.startswith("- ") else ""
                position += 1
                if not rest:
                    if position < len(rows) and rows[position][0] > indent:
                        node.append(parse_block(rows[position][0], depth + 1))
                    else:
                        node.append(None)
                    continue
                match = _KEY_RE.match(rest)
                if match:
                    # Item de lista que é um mapeamento: a primeira chave vem
                    # na linha do "-" e as demais no mesmo nível (indent+2).
                    item: dict[str, Any] = {}
                    _set_key(item, match, indent + 2, depth)
                    item_level = indent + 2
                    while position < len(rows) and rows[position][0] == item_level:
                        sub_body = rows[position][1]
                        sub_match = _KEY_RE.match(sub_body)
                        if not sub_match or sub_body.startswith("- "):
                            break
                        position += 1
                        _set_key(item, sub_match, item_level, depth)
                    node.append(item)
                else:
                    node.append(_yaml_scalar(rest))
                continue
            match = _KEY_RE.match(body)
            if not match:
                position += 1
                continue
            if node is None:
                node = {}
            if not isinstance(node, dict):
                break
            position += 1
            _set_key(node, match, indent, depth)
        return node if node is not None else {}

    def _set_key(node: dict[str, Any], match: Any, indent: int, depth: int) -> None:
        nonlocal position
        # A linha da chave já foi consumida pelo chamador; as linhas
        # seguintes (bloco aninhado ou escalar de bloco) são consumidas aqui.
        key = match.group(1).strip().strip("'\"")
        rest = (match.group(2) or "").strip()
        if rest in ("|", "|-", "|+", ">", ">-", ">+"):
            collected: list[str] = []
            while position < len(rows) and rows[position][0] > indent:
                collected.append(rows[position][1])
                position += 1
            joined = "\n".join(collected)
            node[key] = joined if rest.startswith("|") else re.sub(
                r"(?<!\n)\n(?!\n)", " ", joined)
        elif rest:
            node[key] = _yaml_scalar(rest)
        elif position < len(rows) and rows[position][0] > indent:
            node[key] = parse_block(rows[position][0], depth + 1)
        else:
            node[key] = ""

    result = parse_block(rows[0][0], 0)
    if not isinstance(result, dict):
        raise ValidationError("a Sigma rule must be a YAML mapping")
    return result


def _load_rule(data: Any) -> dict[str, Any]:
    """Carrega uma regra de dict, JSON ou YAML e devolve uma cópia."""
    if isinstance(data, dict):
        return copy.deepcopy({str(k): v for k, v in data.items()})
    text = _require_text(data)
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"rule text too large: max {_MAX_TEXT} bytes")
    stripped = text.strip()
    if not stripped:
        raise ValidationError("rule is empty")
    if stripped.startswith("---"):
        stripped = stripped[3:].lstrip("\n")
    if stripped[:1] in "[{":
        try:
            decoded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"invalid JSON rule: {exc.msg}") from exc
        if not isinstance(decoded, dict):
            raise ValidationError("a JSON rule must be an object")
        return copy.deepcopy(decoded)
    return _parse_yaml(text)


def _dedup_list(values: Any) -> list[Any]:
    """Normaliza um valor para lista, removendo duplicados sem reordenar."""
    if values is None:
        return []
    if isinstance(values, (str, int, float, bool)):
        values = [values]
    if not isinstance(values, (list, tuple)):
        raise ValidationError("expected a string or a list of strings")
    seen: set[str] = set()
    out: list[Any] = []
    for item in values:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(copy.deepcopy(item))
    return out


def sigma_rule_parse(data: Any) -> dict[str, Any]:
    """Interpreta uma regra Sigma em YAML e devolve a estrutura normalizada.

    Aceita dict, texto JSON ou texto YAML (subconjunto). Campos obrigatórios:
    ``title``, ``logsource`` e ``detection`` (com ``condition``). Normaliza
    ``status``/``level`` para minúsculas, ``tags``/``references``/
    ``falsepositives`` para listas sem duplicados e preserva a regra original
    em ``raw``. Levanta :class:`ValidationError` se faltar campo obrigatório
    ou se o texto não for YAML/JSON válido.
    """
    rule = _load_rule(data)
    title = rule.get("title")
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("Sigma rule must have a non-empty 'title'")
    logsource = rule.get("logsource")
    if not isinstance(logsource, dict) or not logsource:
        raise ValidationError("Sigma rule must have a non-empty 'logsource' mapping")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or not detection:
        raise ValidationError("Sigma rule must have a non-empty 'detection' mapping")
    condition = detection.get("condition")
    if isinstance(condition, list):
        condition = " ".join(str(c) for c in condition if str(c).strip())
    if not isinstance(condition, str) or not condition.strip():
        raise ValidationError("Sigma rule detection must have a non-empty 'condition'")
    parsed_condition = sigma_condition_parse(condition)
    if not parsed_condition["valid"]:
        raise ValidationError(
            "invalid Sigma condition: " + "; ".join(parsed_condition["errors"]))

    status = str(rule.get("status", "") or "").strip().lower()
    level = str(rule.get("level", "") or "").strip().lower()
    # Status/nível desconhecidos não barram a interpretação: ficam
    # preservados para o validador de metadados apontar o problema.

    selections: dict[str, Any] = {}
    if isinstance(detection.get("selections"), dict):
        # Forma já normalizada (re-parse de uma estrutura de sigma_rule_parse).
        selections = copy.deepcopy(detection["selections"])
    else:
        for key, value in detection.items():
            if key in ("condition", "timeframe"):
                continue
            selections[key] = copy.deepcopy(value)

    normalized: dict[str, Any] = {
        "title": title.strip(),
        "id": str(rule["id"]).strip() if rule.get("id") is not None else "",
        "status": status,
        "description": str(rule.get("description", "") or "").strip(),
        "author": str(rule.get("author", "") or "").strip(),
        "date": str(rule.get("date", "") or "").strip(),
        "modified": str(rule.get("modified", "") or "").strip(),
        "level": level,
        "tags": [str(t) for t in _dedup_list(rule.get("tags"))],
        "references": [str(r) for r in _dedup_list(rule.get("references"))],
        "falsepositives": [str(f) for f in _dedup_list(rule.get("falsepositives"))],
        "logsource": copy.deepcopy(logsource),
        "detection": {
            "selections": selections,
            "condition": condition.strip(),
            **({"timeframe": str(detection["timeframe"])}
               if detection.get("timeframe") is not None else {}),
        },
        "fields": [str(f) for f in _dedup_list(rule.get("fields"))],
        "related": copy.deepcopy(rule.get("related", [])) if rule.get("related") is not None else [],
        "raw": copy.deepcopy(rule),
    }
    return normalized


# ---------------------------------------------------------------------------
# Renderização YAML canônica
# ---------------------------------------------------------------------------

def _yaml_needs_quotes(text: str) -> bool:
    """Diz se um escalar precisa de aspas para round-trip seguro em YAML."""
    if text == "":
        return True
    if text != text.strip() or text.startswith(("- ", ": ", "#", "&", "*", "!",
                                                "?", "|", ">", "%", "@", "`")):
        return True
    if ": " in text or " #" in text or text.endswith(":"):
        return True
    lowered = text.lower()
    if lowered in ("true", "false", "yes", "no", "on", "off", "null", "~", "none"):
        return True
    try:
        int(text)
        return True
    except ValueError:
        pass
    try:
        float(text)
        return True
    except ValueError:
        pass
    return False


def _yaml_scalar_dump(value: Any) -> str:
    """Serializa um escalar para YAML (com aspas quando necessário)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if _yaml_needs_quotes(text):
        return json.dumps(text, ensure_ascii=False)
    return text


def _yaml_dump(node: Any, indent: int = 0) -> list[str]:
    """Serializa dict/list/escalar para linhas YAML com indentação de 2."""
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(node, dict):
        if not node:
            return [pad + "{}"]
        for key, value in node.items():
            if isinstance(value, dict):
                if not value:
                    lines.append(f"{pad}{key}: {{}}")
                else:
                    lines.append(f"{pad}{key}:")
                    lines.extend(_yaml_dump(value, indent + 1))
            elif isinstance(value, list):
                if not value:
                    lines.append(f"{pad}{key}: []")
                else:
                    lines.append(f"{pad}{key}:")
                    lines.extend(_yaml_dump(value, indent + 1))
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar_dump(value)}")
        return lines
    if isinstance(node, list):
        for item in node:
            if isinstance(item, dict):
                if not item:
                    lines.append(pad + "- {}")
                    continue
                sub = _yaml_dump(item, indent + 1)
                first = sub[0]
                lines.append(pad + "- " + first[len("  " * (indent + 1)):])
                lines.extend(sub[1:])
            elif isinstance(item, list):
                lines.append(pad + "-")
                lines.extend(_yaml_dump(item, indent + 1))
            else:
                lines.append(f"{pad}- {_yaml_scalar_dump(item)}")
        return lines
    return [pad + _yaml_scalar_dump(node)]


def sigma_rule_render(rule: Any) -> str:
    """Reconstrói o YAML canônico de uma regra Sigma a partir da estrutura.

    Aceita a estrutura normalizada de :func:`sigma_rule_parse` ou uma regra
    bruta (dict/JSON/YAML). Campos vazios são omitidos, os demais saem na
    ordem canônica e com indentação de 2 espaços. Devolve o texto YAML.
    """
    normalized = sigma_rule_parse(rule)
    detection = dict(normalized["detection"]["selections"])
    detection["condition"] = normalized["detection"]["condition"]
    if "timeframe" in normalized["detection"]:
        detection["timeframe"] = normalized["detection"]["timeframe"]
    ordered: dict[str, Any] = {}
    values: dict[str, Any] = {
        "title": normalized["title"],
        "id": normalized["id"],
        "status": normalized["status"],
        "description": normalized["description"],
        "references": normalized["references"],
        "author": normalized["author"],
        "date": normalized["date"],
        "modified": normalized["modified"],
        "tags": normalized["tags"],
        "logsource": normalized["logsource"],
        "detection": detection,
        "falsepositives": normalized["falsepositives"],
        "level": normalized["level"],
        "fields": normalized["fields"],
        "related": normalized["related"],
    }
    for field in _FIELD_ORDER:
        value = values[field]
        if value in ("", [], {}, None):
            continue
        ordered[field] = value
    return "\n".join(_yaml_dump(ordered)) + "\n"


# ---------------------------------------------------------------------------
# Condições Sigma
# ---------------------------------------------------------------------------

_COND_TOKEN_RE = re.compile(
    r"\(|\)|\b\d+\b|[A-Za-z_][A-Za-z0-9_]*(?:\*)?", re.IGNORECASE)
_OPERATORS = {"AND", "OR", "NOT"}
_QUANTIFIERS = {"ALL", "ANY"}


class _ConditionIssue(Exception):
    """Falha interna do interpretador de condições."""


def _tokenize_condition(expression: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Divide a condição em tokens (parênteses, operadores, identificadores)."""
    tokens: list[dict[str, Any]] = []
    errors: list[str] = []
    index = 0
    while index < len(expression):
        char = expression[index]
        if char.isspace():
            index += 1
            continue
        if char in "()":
            tokens.append({"type": "LPAREN" if char == "(" else "RPAREN",
                           "value": char, "position": index})
            index += 1
            continue
        match = _COND_TOKEN_RE.match(expression, index)
        if match:
            word = match.group(0)
            upper = word.upper()
            if upper in _OPERATORS:
                kind = upper
            elif upper in _QUANTIFIERS:
                kind = upper
            elif word.isdigit():
                kind = "NUMBER"
            else:
                kind = "IDENT"
            tokens.append({"type": kind, "value": word, "position": index})
            index = match.end()
            continue
        errors.append(f"unexpected character {char!r} at position {index}")
        index += 1
    return tokens, errors


def sigma_condition_parse(expression: Any) -> dict[str, Any]:
    """Interpreta a condição de uma regra Sigma em árvore lógica.

    Suporta ``AND``/``OR``/``NOT`` (insensíveis a maiúsculas), parênteses,
    identificadores de seleção (ex.: ``selection``) e quantificadores Sigma
    (``all of selection*``, ``any of them``, ``1 of selection*``). Devolve
    ``valid``, ``expression``, ``ast``, ``identifiers`` e ``errors``; nunca
    levanta exceção para condição malformada (só para entrada não textual).
    """
    result: dict[str, Any] = {
        "valid": False,
        "expression": expression if isinstance(expression, str) else "",
        "ast": None,
        "identifiers": [],
        "errors": [],
    }
    if not isinstance(expression, str) or not expression.strip():
        result["errors"].append("condition must be a non-empty string")
        return result
    tokens, errors = _tokenize_condition(expression.strip())
    if errors or not tokens:
        result["errors"].extend(errors or ["condition is empty"])
        return result

    position = 0
    identifiers: list[str] = []

    def peek() -> str | None:
        return tokens[position]["type"] if position < len(tokens) else None

    def take() -> dict[str, Any]:
        nonlocal position
        token = tokens[position]
        position += 1
        return token

    def quantifier() -> dict[str, Any] | None:
        """Consome ``all|any|N of <padrão>`` se for o próximo token."""
        kind = peek()
        if kind not in ("ALL", "ANY", "NUMBER"):
            return None
        head = tokens[position]
        if position + 2 >= len(tokens) + 1:
            return None
        nxt = tokens[position + 1] if position + 1 < len(tokens) else None
        target = tokens[position + 2] if position + 2 < len(tokens) else None
        if nxt is None or nxt["value"].upper() != "OF":
            return None
        if target is None or target["type"] != "IDENT":
            raise _ConditionIssue(
                f"expected a selection name after 'of' at position {head['position']}")
        take()
        take()
        pattern = take()["value"]
        identifiers.append(pattern)
        if kind == "ALL":
            return {"type": "quantifier", "quantifier": "all", "count": None,
                    "pattern": pattern}
        if kind == "ANY":
            return {"type": "quantifier", "quantifier": "any", "count": None,
                    "pattern": pattern}
        return {"type": "quantifier", "quantifier": "count",
                "count": int(head["value"]), "pattern": pattern}

    def factor() -> dict[str, Any]:
        kind = peek()
        if kind == "NOT":
            take()
            return {"type": "not", "operand": factor()}
        if kind == "LPAREN":
            take()
            node = disjunction()
            if peek() != "RPAREN":
                raise _ConditionIssue("missing closing parenthesis")
            take()
            return node
        if kind in ("ALL", "ANY", "NUMBER"):
            node = quantifier()
            if node is not None:
                return node
            raise _ConditionIssue(
                f"unexpected token {take()['value']!r}: expected 'of <selection>'")
        if kind == "IDENT":
            token = take()
            identifiers.append(token["value"])
            return {"type": "identifier", "name": token["value"]}
        if kind is None:
            raise _ConditionIssue("expected an identifier, NOT or '(' before end")
        raise _ConditionIssue(
            f"unexpected token {take()['value']!r}: expected an operand")

    def conjunction() -> dict[str, Any]:
        node = factor()
        operands = [node]
        while peek() == "AND":
            take()
            operands.append(factor())
        if len(operands) == 1:
            return node
        return {"type": "and", "operands": operands}

    def disjunction() -> dict[str, Any]:
        node = conjunction()
        operands = [node]
        while peek() == "OR":
            take()
            operands.append(conjunction())
        if len(operands) == 1:
            return node
        return {"type": "or", "operands": operands}

    try:
        ast = disjunction()
        if position != len(tokens):
            raise _ConditionIssue(
                f"unexpected trailing token {tokens[position]['value']!r} "
                f"at position {tokens[position]['position']}")
    except _ConditionIssue as exc:
        errors.append(str(exc))
    else:
        result["ast"] = ast
    result["identifiers"] = sorted(set(identifiers))
    result["valid"] = not errors
    result["errors"] = errors
    return result


def _ast_to_string(node: dict[str, Any]) -> str:
    """Serializa uma AST de condição para a forma textual canônica."""
    kind = node.get("type")
    if kind == "identifier":
        return str(node["name"])
    if kind == "quantifier":
        quantifier = node["quantifier"]
        if quantifier == "all":
            return f"all of {node['pattern']}"
        if quantifier == "any":
            return f"any of {node['pattern']}"
        return f"{node['count']} of {node['pattern']}"
    if kind == "not":
        operand = node["operand"]
        text = _ast_to_string(operand)
        if operand.get("type") in ("and", "or"):
            text = f"({text})"
        return f"not {text}"
    if kind in ("and", "or"):
        joiner = " and " if kind == "and" else " or "
        parts: list[str] = []
        for operand in node.get("operands", []):
            text = _ast_to_string(operand)
            if operand.get("type") in ("and", "or") and operand["type"] != kind:
                text = f"({text})"
            parts.append(text)
        return joiner.join(parts)
    return ""


def _normalize_ast(node: dict[str, Any]) -> dict[str, Any]:
    """Normaliza uma AST: achata, ordena operandos, remove duplicados e ``not not``."""
    kind = node.get("type")
    if kind in ("and", "or"):
        operands: list[dict[str, Any]] = []
        seen: set[str] = set()
        for operand in node.get("operands", []):
            flat = _normalize_ast(operand)
            if flat.get("type") == kind:
                candidates = flat.get("operands", [])
            else:
                candidates = [flat]
            for candidate in candidates:
                key = json.dumps(candidate, sort_keys=True, ensure_ascii=False)
                if key not in seen:
                    seen.add(key)
                    operands.append(candidate)
        operands.sort(key=lambda o: _ast_to_string(o))
        if len(operands) == 1:
            return operands[0]
        return {"type": kind, "operands": operands}
    if kind == "not":
        operand = _normalize_ast(node["operand"])
        if operand.get("type") == "not":
            return operand["operand"]
        return {"type": "not", "operand": operand}
    if kind == "quantifier":
        return {"type": "quantifier", "quantifier": str(node["quantifier"]),
                "count": node.get("count"), "pattern": str(node["pattern"])}
    if kind == "identifier":
        return {"type": "identifier", "name": str(node["name"])}
    raise ValidationError(f"unknown condition AST node type: {kind!r}")


def _collect_identifiers(node: dict[str, Any]) -> list[str]:
    """Coleta os identificadores/padrões de uma AST."""
    kind = node.get("type")
    if kind == "identifier":
        return [str(node["name"])]
    if kind == "quantifier":
        return [str(node["pattern"])]
    if kind == "not":
        return _collect_identifiers(node["operand"])
    if kind in ("and", "or"):
        found: list[str] = []
        for operand in node.get("operands", []):
            found.extend(_collect_identifiers(operand))
        return found
    return []


def sigma_condition_normalize(expression: Any) -> dict[str, Any]:
    """Normaliza a condição Sigma para forma canônica comparável.

    Aceita a condição como texto ou como AST (de :func:`sigma_condition_parse`).
    Aplica: operadores em minúsculas, achatamento de ``and``/``or`` aninhados,
    ordenação alfabética dos operandos, remoção de duplicados e eliminação de
    dupla negação. Devolve ``expression`` (texto canônico), ``ast`` e
    ``identifiers``. Levanta :class:`ValidationError` se a condição for inválida.
    """
    if isinstance(expression, dict):
        ast = copy.deepcopy(expression)
        if ast.get("type") not in ("and", "or", "not", "identifier", "quantifier"):
            raise ValidationError("invalid condition AST")
    elif isinstance(expression, str):
        parsed = sigma_condition_parse(expression)
        if not parsed["valid"]:
            raise ValidationError(
                "invalid Sigma condition: " + "; ".join(parsed["errors"]))
        ast = parsed["ast"]
    else:
        raise ValidationError("condition must be a string or an AST dict")
    normalized = _normalize_ast(ast)
    return {"expression": _ast_to_string(normalized), "ast": normalized,
            "identifiers": sorted(set(_collect_identifiers(normalized)))}


# ---------------------------------------------------------------------------
# Expansão de seleções e modificadores
# ---------------------------------------------------------------------------

def _split_field(field: str) -> tuple[str, list[str]]:
    """Separa ``campo|modificador|...`` em nome base e modificadores."""
    parts = field.split("|")
    return parts[0], [p for p in parts[1:] if p]


def _wildcard_operator(value: str) -> tuple[str, str]:
    """Classifica um valor com curingas Sigma no operador correspondente."""
    if value.startswith("*") and value.endswith("*") and len(value) >= 2:
        return "contains", value[1:-1]
    if value.endswith("*"):
        return "startswith", value[:-1]
    if value.startswith("*"):
        return "endswith", value[1:]
    if "*" in value or "?" in value:
        return "wildcard", value
    return "exact", value


def sigma_selection_expand(selection: Any) -> dict[str, Any]:
    """Expande seleções Sigma com curingas e listas em predicados explícitos.

    ``selection`` é um dict ``{campo: valor}`` onde o valor pode ser escalar
    ou lista (lista = OU entre os itens) e o campo pode trazer modificadores
    (``CommandLine|contains``). Cada valor vira um predicado
    ``{field, operator, value, modifiers}``; curingas ``*`` viram
    ``contains``/``startswith``/``endswith``/``wildcard``. Devolve
    ``predicates`` e ``fields``. Levanta :class:`ValidationError` se a
    seleção não for um dict não vazio.
    """
    if not isinstance(selection, dict) or not selection:
        raise ValidationError("selection must be a non-empty dict")
    predicates: list[dict[str, Any]] = []
    fields: list[str] = []
    for raw_field, raw_value in selection.items():
        if not isinstance(raw_field, str) or not raw_field.strip():
            raise ValidationError("selection field names must be non-empty strings")
        field, modifiers = _split_field(raw_field.strip())
        if field not in fields:
            fields.append(field)
        values = raw_value if isinstance(raw_value, list) else [raw_value]
        if isinstance(raw_value, list) and not raw_value:
            raise ValidationError(f"selection field {field!r} must not be an empty list")
        for value in values:
            if isinstance(value, bool) or value is None:
                operator, clean = "exact", value
            elif isinstance(value, (int, float)):
                operator, clean = "exact", value
            elif isinstance(value, str):
                operator, clean = _wildcard_operator(value)
            else:
                raise ValidationError(
                    f"unsupported selection value type for {field!r}: {type(value).__name__}")
            predicate: dict[str, Any] = {
                "field": field, "operator": operator, "value": clean,
                "modifiers": list(modifiers),
                "group": "or" if isinstance(raw_value, list) else "single",
            }
            if modifiers:
                applied = sigma_modifier_apply(clean, modifiers)
                predicate["operator"] = applied["operator"]
                predicate["value"] = applied["value"]
                if applied.get("pattern") is not None:
                    predicate["pattern"] = applied["pattern"]
                if applied.get("variants") is not None:
                    predicate["variants"] = applied["variants"]
            predicates.append(predicate)
    return {"predicates": predicates, "fields": fields,
            "predicate_count": len(predicates)}


def sigma_modifier_apply(value: Any, modifiers: Any) -> dict[str, Any]:
    """Aplica modificadores Sigma (contains, startswith, re, base64 etc.) a valores.

    ``modifiers`` é um nome ou lista de nomes. Modificadores suportados:
    ``contains``, ``startswith``, ``endswith``, ``re`` (valida a regex),
    ``base64`` (codifica em base64), ``base64offset`` (variantes com os 3
    deslocamentos), ``windash`` (variantes de traço), ``utf16le``/``utf16be``/
    ``utf16`` e comparadores ``lt``/``lte``/``gt``/``gte``. Devolve
    ``value`` (transformado), ``operator``, ``modifiers``, ``pattern``
    (para ``re``) e ``variants`` (quando o modificador gera alternativas).
    Levanta :class:`ValidationError` para modificador desconhecido ou valor
    incompatível.
    """
    if isinstance(modifiers, str):
        modifiers = [modifiers]
    if not isinstance(modifiers, (list, tuple)) or not modifiers:
        raise ValidationError("modifiers must be a non-empty string or list")
    clean_modifiers: list[str] = []
    for modifier in modifiers:
        if not isinstance(modifier, str) or not modifier.strip():
            raise ValidationError("modifier names must be non-empty strings")
        name = modifier.strip().lower()
        if name not in _MODIFIERS:
            raise ValidationError(f"unknown Sigma modifier: {modifier}")
        clean_modifiers.append(name)
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    elif isinstance(value, (int, float, bool)) or value is None:
        text = "" if value is None else str(value)
    else:
        raise ValidationError(
            f"unsupported value type for modifiers: {type(value).__name__}")

    result: dict[str, Any] = {"value": text, "operator": "exact",
                              "modifiers": clean_modifiers, "pattern": None,
                              "variants": None}
    for modifier in clean_modifiers:
        if modifier == "contains":
            result["operator"] = "contains"
        elif modifier == "startswith":
            result["operator"] = "startswith"
        elif modifier == "endswith":
            result["operator"] = "endswith"
        elif modifier in ("lt", "lte", "gt", "gte"):
            result["operator"] = modifier
        elif modifier == "re":
            try:
                re.compile(text)
            except re.error as exc:
                raise ValidationError(f"invalid regex for 're' modifier: {exc}") from exc
            result["operator"] = "regex"
            result["pattern"] = text
        elif modifier == "base64":
            result["value"] = base64.b64encode(text.encode("utf-8")).decode("ascii")
            result["operator"] = "exact"
        elif modifier == "base64offset":
            variants = []
            for offset in range(3):
                padded = " " * offset + text
                encoded = base64.b64encode(padded.encode("utf-8")).decode("ascii")
                variants.append(encoded[offset:].rstrip("=") if offset else encoded)
            result["variants"] = variants
            result["value"] = variants
            result["operator"] = "exact"
        elif modifier == "windash":
            variants = sorted({text.replace("-", dash) for dash in ("-", "/", "–", "—")})
            result["variants"] = variants
            result["value"] = variants
            result["operator"] = "exact"
        elif modifier in ("utf16le", "utf16be", "utf16"):
            if modifier == "utf16":
                variants = ["\x00".join(text), "\x00" + "\x00".join(text)]
                result["variants"] = variants
                result["value"] = variants
            elif modifier == "utf16le":
                result["value"] = "\x00".join(text)
            else:
                result["value"] = "\x00" + "\x00".join(text)
            result["operator"] = "exact"
        elif modifier == "all":
            result["operator"] = "all"
    return result
