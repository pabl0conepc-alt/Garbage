"""Padrões STIX 2.1 (grupo F, lote F04) — candidatas.

Conversão de padrões STIX 2.1 em árvore sintática, reconstrução do texto
canônico, validação de sintaxe/operadores/tipos, tradução para consulta
genérica, extração de observáveis, simplificação e medição de sobreposição.

Tudo aqui é offline e só biblioteca padrão; nenhuma função faz requisição
de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só analisa padrões de detecção fornecidos pelo
operador. Não resolve pessoas, não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_stix_pattern",
    "render_stix_pattern",
    "validate_stix_pattern",
    "stix_pattern_to_query",
    "extract_stix_observables",
    "stix_pattern_simplify",
    "stix_pattern_overlap",
]

_MAX_PATTERN_LEN = 100_000

# Tipos de objetos observáveis STIX 2.1 (SCOs) com propriedades comuns.
_SCO_TYPES: dict[str, set[str]] = {
    "artifact": {"mime_type", "payload_bin", "url", "hashes", "extensions"},
    "autonomous-system": {"number", "name", "rir", "extensions"},
    "directory": {"path", "created", "modified", "accessed", "extensions"},
    "domain-name": {"value", "resolves_to_refs", "extensions"},
    "email-addr": {"value", "display_name", "belongs_to_ref", "extensions"},
    "email-message": {"subject", "body", "from_ref", "to_refs", "cc_refs",
                      "bcc_refs", "date", "is_multipart", "extensions"},
    "file": {"name", "size", "hashes", "mime_type", "extensions", "parent_directory_ref",
             "is_encrypted", "magic_number_hex", "created", "modified", "accessed"},
    "ipv4-addr": {"value", "resolves_to_refs", "belongs_to_refs", "extensions"},
    "ipv6-addr": {"value", "resolves_to_refs", "belongs_to_refs", "extensions"},
    "mac-addr": {"value", "extensions"},
    "mutex": {"name", "extensions"},
    "network-traffic": {"src_ref", "dst_ref", "src_port", "dst_port", "protocols",
                        "start", "end", "is_active", "extensions"},
    "process": {"pid", "name", "command_line", "created", "cwd", "extensions",
                "parent_ref", "child_refs", "image_ref"},
    "software": {"name", "version", "vendor", "cpe", "languages", "extensions"},
    "url": {"value", "extensions"},
    "user-account": {"user_id", "account_login", "display_name", "extensions",
                     "account_type"},
    "windows-registry-key": {"key", "modified", "number_of_subkeys", "extensions"},
    "windows-registry-value": {"name", "data", "data_type", "extensions"},
    "x509-certificate": {"issuer", "subject", "serial_number", "validity_not_before",
                         "validity_not_after", "extensions"},
}

_COMPARISON_OPS = {"=", "!=", ">", "<", ">=", "<=", "IN", "LIKE", "MATCHES",
                   "ISSUBSET", "ISSUPERSET"}
_STRING_OPS = {"LIKE", "MATCHES"}
_LIST_OPS = {"IN", "ISSUBSET", "ISSUPERSET"}

_TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<timestamp>t'(?:[^']|'')*')
  | (?P<string>'(?:[^']|'')*')
  | (?P<number>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
  | (?P<op>!=|>=|<=|=|>|<)
  | (?P<punct>[\[\](),:.])
  | (?P<ident>[A-Za-z_][A-Za-z0-9_-]*)
  | (?P<star>\*)
""", re.VERBOSE)

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")

# Identificador de segmento de propriedade STIX: sem hífen (a gramática de
# padrões só aceita letras, dígitos e "_" sem aspas; com hífen exige aspas).
_PROP_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class _Token:
    """Um token do padrão STIX (tipo, valor, posição)."""

    __slots__ = ("kind", "value")

    def __init__(self, kind: str, value: Any) -> None:
        self.kind = kind
        self.value = value

    def __repr__(self) -> str:  # pragma: no cover - depuração
        return f"_Token({self.kind!r}, {self.value!r})"


def _tokenize(pattern: str) -> list[_Token]:
    """Divide um padrão STIX em tokens."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValidationError("pattern must be a non-empty string")
    if len(pattern) > _MAX_PATTERN_LEN:
        raise ValidationError(f"pattern too long: max {_MAX_PATTERN_LEN} characters")
    tokens: list[_Token] = []
    pos = 0
    for match in _TOKEN_RE.finditer(pattern):
        if match.start() != pos:
            raise ValidationError(f"unexpected character at position {pos}: {pattern[pos]!r}")
        pos = match.end()
        kind = match.lastgroup or ""
        text = match.group()
        if kind == "ws":
            continue
        if kind == "string":
            tokens.append(_Token("string", text[1:-1].replace("''", "'")))
        elif kind == "timestamp":
            tokens.append(_Token("timestamp", text[2:-1].replace("''", "'")))
        elif kind == "number":
            value: int | float = float(text) if any(c in text for c in ".eE") else int(text)
            tokens.append(_Token("number", value))
        elif kind == "op":
            tokens.append(_Token("op", text))
        elif kind == "punct":
            tokens.append(_Token("punct", text))
        elif kind == "ident":
            tokens.append(_Token("ident", text))
        elif kind == "star":
            tokens.append(_Token("star", "*"))
    if pos != len(pattern):
        raise ValidationError(f"unexpected character at position {pos}: {pattern[pos]!r}")
    tokens.append(_Token("eof", None))
    return tokens


class _Parser:
    """Parser recursivo-descendente de padrões STIX 2.1."""

    def __init__(self, tokens: list[_Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> _Token:
        return self.tokens[self.pos]

    def next(self) -> _Token:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def expect(self, kind: str, value: Any = None) -> _Token:
        token = self.next()
        if token.kind != kind or (value is not None and token.value != value):
            raise ValidationError(
                f"expected {value or kind}, got {token.value!r}")
        return token

    def accept_keyword(self, keyword: str) -> bool:
        token = self.peek()
        if token.kind == "ident" and token.value.upper() == keyword:
            self.pos += 1
            return True
        return False

    def parse_pattern(self) -> dict[str, Any]:
        """Padrão: observações ligadas por AND/OR/FOLLOWEDBY."""
        left = self.parse_observation()
        while True:
            if self.accept_keyword("AND"):
                right = self.parse_observation()
                left = {"op": "and", "operands": self._flatten(left, "and") + [right]}
            elif self.accept_keyword("OR"):
                right = self.parse_observation()
                left = {"op": "or", "operands": self._flatten(left, "or") + [right]}
            elif self.accept_keyword("FOLLOWEDBY"):
                right = self.parse_observation()
                left = {"op": "followedby", "operands": self._flatten(left, "followedby") + [right]}
            else:
                break
        if self.peek().kind != "eof":
            raise ValidationError(f"unexpected token: {self.peek().value!r}")
        return left

    @staticmethod
    def _flatten(node: dict[str, Any], op: str) -> list[dict[str, Any]]:
        if node.get("op") == op:
            return list(node["operands"])
        return [node]

    def parse_observation(self) -> dict[str, Any]:
        """Observação: ``[ expr ]`` com qualificadores opcionais."""
        self.expect("punct", "[")
        expression = self.parse_or()
        self.expect("punct", "]")
        qualifiers: dict[str, Any] = {}
        if self.accept_keyword("START"):
            token = self.next()
            if token.kind != "timestamp":
                raise ValidationError("START requires a timestamp t'...'")
            qualifiers["start"] = token.value
            if not self.accept_keyword("STOP"):
                raise ValidationError("START requires a matching STOP")
            token = self.next()
            if token.kind != "timestamp":
                raise ValidationError("STOP requires a timestamp t'...'")
            qualifiers["stop"] = token.value
        if self.accept_keyword("WITHIN"):
            token = self.next()
            if token.kind != "number":
                raise ValidationError("WITHIN requires a number of seconds")
            qualifiers["within"] = token.value
            if not self.accept_keyword("SECONDS"):
                raise ValidationError("WITHIN requires 'SECONDS'")
        return {"op": "observation", "expression": expression, "qualifiers": qualifiers}

    def parse_or(self) -> dict[str, Any]:
        left = self.parse_and()
        while self.accept_keyword("OR"):
            right = self.parse_and()
            left = {"op": "or", "operands": self._flatten(left, "or") + [right]}
        return left

    def parse_and(self) -> dict[str, Any]:
        left = self.parse_followedby()
        while self.accept_keyword("AND"):
            right = self.parse_followedby()
            left = {"op": "and", "operands": self._flatten(left, "and") + [right]}
        return left

    def parse_followedby(self) -> dict[str, Any]:
        left = self.parse_unary()
        while self.accept_keyword("FOLLOWEDBY"):
            right = self.parse_unary()
            left = {"op": "followedby", "operands": self._flatten(left, "followedby") + [right]}
        return left

    def parse_unary(self) -> dict[str, Any]:
        if self.accept_keyword("NOT"):
            return {"op": "not", "operand": self.parse_unary()}
        return self.parse_primary()

    def parse_primary(self) -> dict[str, Any]:
        if self.peek().kind == "punct" and self.peek().value == "(":
            self.next()
            expression = self.parse_or()
            self.expect("punct", ")")
            return expression
        return self.parse_comparison()

    def parse_comparison(self) -> dict[str, Any]:
        obj_token = self.next()
        if obj_token.kind != "ident":
            raise ValidationError(f"expected an object type, got {obj_token.value!r}")
        self.expect("punct", ":")
        prop = self.parse_property_path()
        operator = self.parse_operator()
        value = self.parse_value(operator)
        return {"op": "comparison", "object": obj_token.value.lower(),
                "property": prop, "operator": operator, "value": value}

    def parse_property_path(self) -> list[str]:
        """Caminho de propriedade: segmentos separados por ``.``."""
        segments: list[str] = []
        while True:
            token = self.next()
            if token.kind == "ident":
                segments.append(token.value)
            elif token.kind == "string":
                segments.append(token.value)
            elif token.kind == "punct" and token.value == "[":
                star = self.next()
                if star.kind != "star":
                    raise ValidationError("only [*] is supported in property paths")
                self.expect("punct", "]")
                segments.append("*")
            else:
                raise ValidationError(f"invalid property path segment: {token.value!r}")
            if self.peek().kind == "punct" and self.peek().value == ".":
                self.next()
                continue
            break
        return segments

    def parse_operator(self) -> str:
        token = self.next()
        if token.kind == "op":
            return token.value
        if token.kind == "ident" and token.value.upper() in _COMPARISON_OPS:
            return token.value.upper()
        raise ValidationError(f"expected a comparison operator, got {token.value!r}")

    def parse_value(self, operator: str) -> Any:
        if operator in _LIST_OPS:
            self.expect("punct", "(")
            values = [self.parse_scalar()]
            while self.peek().kind == "punct" and self.peek().value == ",":
                self.next()
                values.append(self.parse_scalar())
            self.expect("punct", ")")
            return values
        return self.parse_scalar()

    def parse_scalar(self) -> Any:
        token = self.next()
        if token.kind in ("string", "number", "timestamp"):
            return token.value
        if token.kind == "ident" and token.value.lower() in ("true", "false"):
            return token.value.lower() == "true"
        raise ValidationError(f"expected a value, got {token.value!r}")


def parse_stix_pattern(pattern: str) -> dict[str, Any]:
    """Converte um padrão STIX 2.1 em árvore sintática estruturada.

    Devolve a AST (``{"op": ...}``) com observações, comparações e
    qualificadores (START/STOP/WITHIN). Levanta ``ValidationError`` em
    erro de sintaxe.
    """
    tokens = _tokenize(pattern)
    return _Parser(tokens).parse_pattern()


def _quote(value: str) -> str:
    """Escapa uma string para o formato STIX (aspas simples duplicadas)."""
    return "'" + value.replace("'", "''") + "'"


def _render_property(segments: list[str]) -> str:
    """Reconstrói um caminho de propriedade (segmentos com ``.``)."""
    rendered: list[str] = []
    for segment in segments:
        if segment == "*":
            rendered.append("[*]")
        elif _PROP_IDENT_RE.match(segment):
            rendered.append(segment)
        else:
            rendered.append(_quote(segment))
    text = ""
    for part in rendered:
        if part == "[*]":
            text += part
        elif text:
            text += "." + part
        else:
            text = part
    return text


def _render_value(value: Any) -> str:
    """Reconstrói um valor STIX (string, número, booleano, lista)."""
    if isinstance(value, list):
        return "(" + ", ".join(_render_value(v) for v in value) + ")"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return _quote(str(value))


def _render_node(node: dict[str, Any], parent_op: str | None = None) -> str:
    """Reconstrói o texto de um nó da AST, com parênteses quando preciso."""
    op = node.get("op")
    if op == "comparison":
        return (f"{node['object']}:{_render_property(node['property'])} "
                f"{node['operator']} {_render_value(node['value'])}")
    if op == "not":
        return "NOT " + _render_node(node["operand"], "not")
    if op in ("and", "or", "followedby"):
        keyword = {"and": " AND ", "or": " OR ", "followedby": " FOLLOWEDBY "}[op]
        text = keyword.join(_render_node(child, op) for child in node["operands"])
        if parent_op is not None and parent_op != op and parent_op != "observation":
            return "(" + text + ")"
        return text
    if op == "observation":
        text = "[" + _render_node(node["expression"], "observation") + "]"
        qualifiers = node.get("qualifiers", {})
        if "start" in qualifiers:
            text += f" START t'{qualifiers['start']}' STOP t'{qualifiers['stop']}'"
        if "within" in qualifiers:
            text += f" WITHIN {qualifiers['within']} SECONDS"
        return text
    raise ValidationError(f"unknown AST node: {op!r}")


def render_stix_pattern(ast: Any) -> str:
    """Reconstrói o texto canônico de um padrão STIX a partir da árvore sintática.

    Aceita a AST de :func:`parse_stix_pattern` ou o próprio padrão string
    (que é re-interpretado e re-renderizado de forma canônica).
    """
    if isinstance(ast, str):
        ast = parse_stix_pattern(ast)
    if not isinstance(ast, dict):
        raise ValidationError("ast must be a dict or a pattern string")
    return _render_node(copy.deepcopy(ast))


def _walk(node: Any) -> list[dict[str, Any]]:
    """Percorre a AST devolvendo todas as comparações."""
    comparisons: list[dict[str, Any]] = []
    if isinstance(node, dict):
        if node.get("op") == "comparison":
            comparisons.append(node)
        for key in ("operands", "expression", "operand"):
            value = node.get(key)
            if isinstance(value, list):
                for child in value:
                    comparisons.extend(_walk(child))
            elif isinstance(value, dict):
                comparisons.extend(_walk(value))
    return comparisons


def _validate_timestamp(value: str, field: str) -> str | None:
    """Valida um timestamp ISO 8601; devolve o erro ou None."""
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return f"invalid {field} timestamp: {value!r}"
    return None


def validate_stix_pattern(pattern: str) -> dict[str, Any]:
    """Valida sintaxe, operadores e tipos de objetos observáveis de um padrão STIX.

    Devolve ``valid``, ``errors``, ``observables`` (tipos usados) e a AST
    quando válida.
    """
    errors: list[str] = []
    try:
        ast = parse_stix_pattern(pattern)
    except ValidationError as exc:
        return {"valid": False, "errors": [str(exc)], "observables": [],
                "ast": None}
    observables: set[str] = set()
    for comparison in _walk(ast):
        obj = comparison["object"]
        observables.add(obj)
        known = _SCO_TYPES.get(obj)
        if known is None:
            errors.append(f"unknown observable type: {obj}")
            continue
        prop = comparison["property"][0] if comparison["property"] else ""
        if prop != "*" and prop not in known:
            errors.append(f"unknown property {prop!r} for {obj}")
        operator = comparison["operator"]
        value = comparison["value"]
        if operator in _STRING_OPS and not isinstance(value, str):
            errors.append(f"operator {operator} requires a string value ({obj})")
        if operator in _LIST_OPS and not isinstance(value, list):
            errors.append(f"operator {operator} requires a list value ({obj})")
        if operator in (">", "<", ">=", "<=") and isinstance(value, bool):
            errors.append(f"operator {operator} cannot compare booleans ({obj})")
    for node in _iter_observations(ast):
        qualifiers = node.get("qualifiers", {})
        if "start" in qualifiers:
            error = _validate_timestamp(qualifiers["start"], "START")
            if error:
                errors.append(error)
        if "stop" in qualifiers:
            error = _validate_timestamp(qualifiers["stop"], "STOP")
            if error:
                errors.append(error)
        if "within" in qualifiers and qualifiers["within"] <= 0:
            errors.append("WITHIN must be a positive number of seconds")
    return {"valid": not errors, "errors": errors,
            "observables": sorted(observables),
            "ast": ast if not errors else None}


def _iter_observations(node: Any) -> list[dict[str, Any]]:
    """Lista as observações (nós ``observation``) de uma AST."""
    found: list[dict[str, Any]] = []
    if isinstance(node, dict):
        if node.get("op") == "observation":
            found.append(node)
        for key in ("operands", "expression", "operand"):
            value = node.get(key)
            if isinstance(value, list):
                for child in value:
                    found.extend(_iter_observations(child))
            elif isinstance(value, dict):
                found.extend(_iter_observations(value))
    return found


def _comparison_to_query(comparison: dict[str, Any]) -> dict[str, Any]:
    """Converte uma comparação em condição de consulta genérica."""
    field = comparison["object"] + "." + _render_property(comparison["property"])
    return {"field": field, "operator": comparison["operator"],
            "value": copy.deepcopy(comparison["value"])}


def _node_to_query(node: dict[str, Any]) -> dict[str, Any]:
    """Converte um nó da AST em consulta genérica aninhada."""
    op = node.get("op")
    if op == "comparison":
        return _comparison_to_query(node)
    if op == "not":
        return {"logic": "not", "conditions": [_node_to_query(node["operand"])]}
    if op in ("and", "or", "followedby"):
        return {"logic": op, "conditions": [_node_to_query(c) for c in node["operands"]]}
    if op == "observation":
        query = _node_to_query(node["expression"])
        qualifiers = node.get("qualifiers", {})
        if qualifiers:
            query = dict(query)
            query["qualifiers"] = copy.deepcopy(qualifiers)
        return query
    raise ValidationError(f"unknown AST node: {op!r}")


def stix_pattern_to_query(pattern: Any) -> dict[str, Any]:
    """Traduz um padrão STIX para um dicionário de consulta genérico aplicável a eventos locais.

    Aceita o padrão string ou a AST. Devolve ``{"logic": ..., "conditions":
    [...]}`` com condições ``{field, operator, value}``.
    """
    ast = parse_stix_pattern(pattern) if isinstance(pattern, str) else pattern
    if not isinstance(ast, dict):
        raise ValidationError("pattern must be a string or an AST dict")
    return _node_to_query(copy.deepcopy(ast))


def extract_stix_observables(pattern: Any) -> dict[str, Any]:
    """Extrai os tipos e propriedades de observáveis referenciados por um padrão STIX.

    Devolve ``object_types`` (ordenados) e ``properties`` (tipo -> lista de
    propriedades) e a contagem de comparações.
    """
    ast = parse_stix_pattern(pattern) if isinstance(pattern, str) else pattern
    if not isinstance(ast, dict):
        raise ValidationError("pattern must be a string or an AST dict")
    properties: dict[str, set[str]] = {}
    for comparison in _walk(ast):
        properties.setdefault(comparison["object"], set()).add(
            _render_property(comparison["property"]))
    return {"object_types": sorted(properties),
            "properties": {obj: sorted(props) for obj, props in sorted(properties.items())},
            "comparison_count": len(_walk(ast))}


def _dedupe_operands(operands: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Remove operandos duplicados (por forma canônica) de uma lista."""
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    removed = 0
    for operand in operands:
        key = json.dumps(operand, sort_keys=True, default=str)
        if key in seen:
            removed += 1
            continue
        seen.add(key)
        unique.append(operand)
    return unique, removed


def _simplify_node(node: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Simplifica recursivamente um nó removendo condições redundantes."""
    op = node.get("op")
    if op in ("and", "or", "followedby"):
        removed = 0
        simplified = []
        for child in node["operands"]:
            new_child, child_removed = _simplify_node(child)
            removed += child_removed
            if new_child.get("op") == op:
                simplified.extend(new_child["operands"])
            else:
                simplified.append(new_child)
        unique, dup_removed = _dedupe_operands(simplified)
        removed += dup_removed
        if len(unique) == 1:
            return unique[0], removed
        return {"op": op, "operands": unique}, removed
    if op == "not":
        simplified, removed = _simplify_node(node["operand"])
        return {"op": "not", "operand": simplified}, removed
    if op == "observation":
        simplified, removed = _simplify_node(node["expression"])
        return {"op": "observation", "expression": simplified,
                "qualifiers": copy.deepcopy(node.get("qualifiers", {}))}, removed
    return copy.deepcopy(node), 0


def stix_pattern_simplify(pattern: Any) -> dict[str, Any]:
    """Simplifica um padrão STIX removendo condições redundantes sem mudar o sentido.

    Remove comparações duplicadas e achata operadores aninhados iguais.
    Devolve a AST simplificada, o padrão re-renderizado e a contagem de
    condições removidas.
    """
    ast = parse_stix_pattern(pattern) if isinstance(pattern, str) else pattern
    if not isinstance(ast, dict):
        raise ValidationError("pattern must be a string or an AST dict")
    simplified, removed = _simplify_node(copy.deepcopy(ast))
    return {"ast": simplified, "pattern": render_stix_pattern(simplified),
            "removed": removed}


def _comparison_key(comparison: dict[str, Any]) -> str:
    """Chave canônica de uma comparação para medir sobreposição."""
    return json.dumps({
        "object": comparison["object"],
        "property": comparison["property"],
        "operator": comparison["operator"],
        "value": comparison["value"],
    }, sort_keys=True, default=str)


def stix_pattern_overlap(pattern_a: Any, pattern_b: Any) -> dict[str, Any]:
    """Mede a sobreposição entre dois padrões STIX para detectar detecções duplicadas.

    Compara as comparações (Jaccard sobre as chaves canônicas) e os tipos
    de observáveis. Devolve ``overlap`` (0-1), as comparações compartilhadas
    e as exclusivas de cada padrão.
    """
    ast_a = parse_stix_pattern(pattern_a) if isinstance(pattern_a, str) else pattern_a
    ast_b = parse_stix_pattern(pattern_b) if isinstance(pattern_b, str) else pattern_b
    if not isinstance(ast_a, dict) or not isinstance(ast_b, dict):
        raise ValidationError("patterns must be strings or AST dicts")
    keys_a = {_comparison_key(c) for c in _walk(ast_a)}
    keys_b = {_comparison_key(c) for c in _walk(ast_b)}
    shared = sorted(keys_a & keys_b)
    union = keys_a | keys_b
    overlap = len(shared) / len(union) if union else 1.0
    types_a = {c["object"] for c in _walk(ast_a)}
    types_b = {c["object"] for c in _walk(ast_b)}
    return {
        "overlap": round(overlap, 4),
        "shared_comparisons": shared,
        "only_a": sorted(keys_a - keys_b),
        "only_b": sorted(keys_b - keys_a),
        "shared_object_types": sorted(types_a & types_b),
        "comparison_count_a": len(keys_a),
        "comparison_count_b": len(keys_b),
    }
