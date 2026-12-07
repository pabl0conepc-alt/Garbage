"""Validação e teste offline de regras Sigma e YARA (grupo G, lote G02).

As regras são validadas e testadas apenas contra eventos e amostras já
fornecidos pelo operador, em memória. Nada aqui executa código, consulta
rede ou toca em produção: é lint e casamento de padrões determinístico.

Só biblioteca padrão. YARA é avaliado por um subconjunto implementado
aqui (strings literais e hexadecimais, condições ``any/all/N of``);
Sigma, por casamento de seleções com modificadores ``contains``,
``startswith`` e ``endswith``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from ..errors import ValidationError

__all__ = [
    "validate_sigma_rule_syntax",
    "test_sigma_rule_offline",
    "lint_yara_rule_metadata",
    "test_yara_rule_on_samples",
]

_MAX_ITEMS = 10_000
_MAX_RULE_BYTES = 1_000_000
_MAX_SAMPLE_BYTES = 10_000_000

_SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}
_SIGMA_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}

_YARA_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# ---------------------------------------------------------------------------
# Utilitários
# ---------------------------------------------------------------------------

def _rule_text(value: Any, field: str = "rule") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    if not value.strip():
        raise ValidationError(f"{field} must not be empty")
    if len(value.encode("utf-8")) > _MAX_RULE_BYTES:
        raise ValidationError(f"{field} exceeds the size limit")
    return value


def _load_rule(value: Any) -> dict[str, Any]:
    """Aceita regra Sigma como mapeamento ou texto YAML (subconjunto)."""
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, str):
        return _parse_simple_yaml(_rule_text(value))
    raise ValidationError("rule must be a mapping or a YAML string")


# ---------------------------------------------------------------------------
# Parser YAML mínimo (mapeamentos, listas e escalares)
# ---------------------------------------------------------------------------

def _scalar(text: str) -> Any:
    text = text.strip()
    if text in ("", "~", "null", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if (len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"')):
        inner = text[1:-1]
        return inner.replace("''", "'") if text[0] == "'" else inner
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    return text


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parser YAML mínimo: mapeamentos aninhados por indentação e listas ``-``."""
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, raw.strip()))
    if not lines:
        raise ValidationError("rule YAML is empty")

    def parse_block(pos: int, indent: int) -> tuple[Any, int]:
        if lines[pos][1].startswith("- ") or lines[pos][1] == "-":
            items: list[Any] = []
            while pos < len(lines) and lines[pos][0] == indent and (
                lines[pos][1].startswith("- ") or lines[pos][1] == "-"
            ):
                content = lines[pos][1][1:].strip()
                if not content:
                    pos += 1
                    continue
                if ":" in content and not content.startswith(('"', "'")):
                    key, _, rest = content.partition(":")
                    item: dict[str, Any] = {}
                    if rest.strip():
                        item[key.strip()] = _scalar(rest)
                        pos += 1
                    else:
                        pos += 1
                        if pos < len(lines) and lines[pos][0] > indent:
                            value, pos = parse_block(pos, lines[pos][0])
                            item[key.strip()] = value
                        else:
                            item[key.strip()] = None
                    # Continuação do mesmo item em linhas mais indentadas
                    while pos < len(lines) and lines[pos][0] > indent and not lines[pos][1].startswith("- "):
                        sub_indent = lines[pos][0]
                        sub, pos = parse_block(pos, sub_indent)
                        if isinstance(sub, dict):
                            item.update(sub)
                        else:
                            raise ValidationError("invalid YAML structure in rule")
                    items.append(item)
                else:
                    items.append(_scalar(content))
                    pos += 1
            return items, pos
        result: dict[str, Any] = {}
        while pos < len(lines):
            line_indent, content = lines[pos]
            if line_indent < indent:
                break
            if line_indent > indent:
                raise ValidationError("invalid YAML indentation in rule")
            if content.startswith("- "):
                raise ValidationError("invalid YAML structure in rule")
            if ":" not in content:
                raise ValidationError(f"invalid YAML line in rule: {content!r}")
            key, _, rest = content.partition(":")
            key = key.strip()
            if not key:
                raise ValidationError("empty key in rule YAML")
            rest = rest.strip()
            pos += 1
            if rest:
                result[key] = _scalar(rest)
            elif pos < len(lines) and lines[pos][0] > indent:
                value, pos = parse_block(pos, lines[pos][0])
                result[key] = value
            else:
                result[key] = None
        return result, pos

    parsed, _ = parse_block(0, lines[0][0])
    if not isinstance(parsed, dict):
        raise ValidationError("rule YAML must be a mapping at the top level")
    return parsed


# ---------------------------------------------------------------------------
# Sigma: validação de sintaxe
# ---------------------------------------------------------------------------

def _selection_names(detection: Mapping[str, Any]) -> set[str]:
    return {str(key) for key in detection if key != "condition"}


def _condition_identifiers(condition: str) -> list[str]:
    return re.findall(r"[A-Za-z_][A-Za-z0-9_]*", condition)


def validate_sigma_rule_syntax(rule: Any) -> dict[str, Any]:
    """Valida a sintaxe de uma regra Sigma antes de registrá-la.

    Devolve ``valid`` com as listas de ``errors`` e ``warnings``; a regra
    inválida não levanta exceção, para que o chamador possa exibir todos
    os problemas de uma vez. Só levanta :class:`ValidationError` quando a
    entrada nem é uma regra (tipo errado ou YAML inválido).
    """
    parsed = _load_rule(rule)
    errors: list[str] = []
    warnings: list[str] = []
    title = parsed.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("missing or empty 'title'")
    logsource = parsed.get("logsource")
    if not isinstance(logsource, Mapping):
        errors.append("missing or invalid 'logsource'")
    elif not any(
        isinstance(logsource.get(field), str) and logsource.get(field)
        for field in ("product", "category", "service")
    ):
        errors.append("'logsource' needs at least one of product/category/service")
    detection = parsed.get("detection")
    if not isinstance(detection, Mapping):
        errors.append("missing or invalid 'detection'")
        return {
            "valid": False,
            "errors": errors,
            "warnings": warnings,
            "title": title if isinstance(title, str) else None,
            "level": None,
        }
    condition = detection.get("condition")
    selections = _selection_names(detection)
    if not selections:
        errors.append("'detection' needs at least one selection")
    if not isinstance(condition, str) or not condition.strip():
        errors.append("missing or empty 'detection.condition'")
    else:
        for identifier in _condition_identifiers(condition):
            lowered = identifier.lower()
            if lowered in ("and", "or", "not", "of", "all", "them"):
                continue
            if identifier.endswith("*"):
                continue
            if identifier not in selections and not any(
                sel.startswith(identifier.rstrip("*")) for sel in selections
            ):
                # "1 of selection*" usa prefixo; identificador exato é exigido
                if "*" not in condition:
                    errors.append(f"condition references unknown selection '{identifier}'")
    for name in selections:
        selection = detection[name]
        if not isinstance(selection, Mapping):
            errors.append(f"selection '{name}' must be a mapping")
            continue
        if not selection:
            errors.append(f"selection '{name}' must not be empty")
        for field in selection:
            if not isinstance(field, str) or not field:
                errors.append(f"selection '{name}' has an empty field name")
    level = parsed.get("level")
    if level is not None:
        if not isinstance(level, str) or level.lower() not in _SIGMA_LEVELS:
            errors.append(f"invalid 'level': {level!r}")
    status = parsed.get("status")
    if status is not None and (not isinstance(status, str) or status.lower() not in _SIGMA_STATUSES):
        errors.append(f"invalid 'status': {status!r}")
    if "description" not in parsed:
        warnings.append("missing 'description'")
    if "author" not in parsed:
        warnings.append("missing 'author'")
    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "title": title if isinstance(title, str) else None,
        "level": level.lower() if isinstance(level, str) else None,
    }


# ---------------------------------------------------------------------------
# Sigma: avaliação offline
# ---------------------------------------------------------------------------

def _field_value(event: Mapping[str, Any], field: str) -> Any:
    """Busca o campo no evento (exato, depois insensível a maiúsculas)."""
    if field in event:
        return event[field]
    lowered = field.lower()
    for key, value in event.items():
        if isinstance(key, str) and key.lower() == lowered:
            return value
    return None


def _value_matches(actual: Any, expected: Any, modifier: str | None) -> bool:
    if actual is None:
        return False
    actual_text = str(actual)
    expected_text = str(expected)
    if modifier is None:
        if isinstance(actual, bool) or isinstance(expected, bool):
            return actual is expected
        if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
            return actual == expected
        return actual_text == expected_text
    haystack = actual_text.lower()
    needle = expected_text.lower()
    if modifier == "contains":
        return needle in haystack
    if modifier == "startswith":
        return haystack.startswith(needle)
    if modifier == "endswith":
        return haystack.endswith(needle)
    return False


def _selection_matches(selection: Mapping[str, Any], event: Mapping[str, Any]) -> bool:
    """Todas as chaves da seleção precisam casar (AND implícito do Sigma)."""
    for raw_field, expected in selection.items():
        field, _, modifier = raw_field.partition("|")
        modifier = modifier or None
        if modifier is not None and modifier not in ("contains", "startswith", "endswith"):
            raise ValidationError(f"unsupported Sigma modifier: |{modifier}")
        actual = _field_value(event, field)
        expected_list = expected if isinstance(expected, list) else [expected]
        if not any(_value_matches(actual, item, modifier) for item in expected_list):
            return False
    return True


def _tokenize_condition(condition: str) -> list[str]:
    tokens = re.findall(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*\*?|\d+|of", condition)
    return tokens


class _ConditionParser:
    """Descida recursiva para condições Sigma: not > and > or, com 'N of X'."""

    def __init__(self, tokens: list[str], selections: dict[str, bool]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.selections = selections

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self, expected: str | None = None) -> str:
        token = self.peek()
        if token is None:
            raise ValidationError("unexpected end of condition")
        if expected is not None and token.lower() != expected.lower():
            raise ValidationError(f"expected '{expected}' in condition, got '{token}'")
        self.pos += 1
        return token

    def parse(self) -> bool:
        result = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValidationError(f"unexpected token in condition: {self.peek()!r}")
        return result

    def parse_or(self) -> bool:
        result = self.parse_and()
        while self.peek() and self.peek().lower() == "or":
            self.consume()
            rhs = self.parse_and()
            result = result or rhs
        return result

    def parse_and(self) -> bool:
        result = self.parse_not()
        while self.peek() and self.peek().lower() == "and":
            self.consume()
            rhs = self.parse_not()
            result = result and rhs
        return result

    def parse_not(self) -> bool:
        if self.peek() and self.peek().lower() == "not":
            self.consume()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self) -> bool:
        token = self.peek()
        if token == "(":
            self.consume("(")
            result = self.parse_or()
            self.consume(")")
            return result
        if token is None:
            raise ValidationError("unexpected end of condition")
        lowered = token.lower()
        if lowered in ("all", "1") or token.isdigit():
            count_token = self.consume()
            self.consume("of")
            target = self.consume()
            names = self._expand_target(target)
            values = [self.selections[name] for name in names]
            if lowered == "all":
                return all(values)
            wanted = 1 if lowered == "1" else int(count_token)
            return sum(values) >= wanted
        self.consume()
        if token not in self.selections:
            raise ValidationError(f"unknown selection in condition: {token}")
        return self.selections[token]

    def _expand_target(self, target: str) -> list[str]:
        if target.lower() == "them":
            return sorted(self.selections)
        if target.endswith("*"):
            prefix = target[:-1]
            names = sorted(name for name in self.selections if name.startswith(prefix))
            if not names:
                raise ValidationError(f"no selections match '{target}'")
            return names
        if target not in self.selections:
            raise ValidationError(f"unknown selection in condition: {target}")
        return [target]


def _evaluate_sigma_condition(condition: str, results: dict[str, bool]) -> bool:
    parser = _ConditionParser(_tokenize_condition(condition), results)
    return parser.parse()


def test_sigma_rule_offline(rule: Any, events: Any) -> dict[str, Any]:
    """Testa regra Sigma contra eventos locais sem tocar em produção.

    Avalia cada seleção contra cada evento e aplica a condição. Devolve os
    índices dos eventos que casaram e a contagem.
    """
    validation = validate_sigma_rule_syntax(rule)
    if not validation["valid"]:
        raise ValidationError(
            "invalid Sigma rule: " + "; ".join(validation["errors"])
        )
    parsed = _load_rule(rule)
    detection = parsed["detection"]
    selections = {
        name: detection[name]
        for name in _selection_names(detection)
    }
    if isinstance(events, (str, bytes, Mapping)) or not isinstance(events, Iterable):
        raise ValidationError("events must be a sequence of mappings")
    event_list = list(events)
    if len(event_list) > _MAX_ITEMS:
        raise ValidationError(f"events exceeds the {_MAX_ITEMS} item limit")
    matched: list[int] = []
    for index, event in enumerate(event_list):
        if not isinstance(event, Mapping):
            raise ValidationError("each event must be a mapping")
        results = {
            name: _selection_matches(selection, event)
            for name, selection in selections.items()
        }
        if _evaluate_sigma_condition(str(detection["condition"]), results):
            matched.append(index)
    return {
        "rule_title": validation["title"],
        "total": len(event_list),
        "match_count": len(matched),
        "matched_indexes": matched,
        "matched_events": [event_list[i] for i in matched],
    }


# ---------------------------------------------------------------------------
# YARA: lint de metadados e teste offline
# ---------------------------------------------------------------------------

def _parse_yara_rule(rule_text: str) -> dict[str, Any]:
    """Extrai nome, meta, strings e condição de uma regra YARA (subconjunto)."""
    text = _rule_text(rule_text)
    match = re.search(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", text)
    if not match:
        raise ValidationError("YARA rule must start with 'rule <Name> {'")
    name = match.group(1)
    body = text[match.end():]
    # O corpo deve ter exatamente uma chave de fechamento a mais que de
    # abertura: a que fecha a regra (strings hex usam { } balanceadas).
    if body.count("}") != body.count("{") + 1:
        raise ValidationError("unbalanced braces in YARA rule")
    meta: dict[str, Any] = {}
    meta_match = re.search(
        r"\bmeta\s*:(.*?)(?=^\s*strings\s*:|^\s*condition\s*:|^\s*\})",
        body, re.S | re.M)
    if meta_match:
        for line in meta_match.group(1).splitlines():
            line = line.strip()
            if not line or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip(",")
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            else:
                try:
                    value = int(value)
                except ValueError:
                    try:
                        value = float(value)
                    except ValueError:
                        pass
            meta[key] = value
    strings: dict[str, dict[str, Any]] = {}
    strings_match = re.search(
        r"\bstrings\s*:(.*?)(?=^\s*condition\s*:|^\s*\})", body, re.S | re.M)
    if strings_match:
        for line in strings_match.group(1).splitlines():
            line = line.strip()
            if not line.startswith("$"):
                continue
            name_match = re.match(r"(\$[A-Za-z0-9_]+)\s*=\s*(.+)$", line)
            if not name_match:
                raise ValidationError(f"invalid YARA string definition: {line!r}")
            var, definition = name_match.groups()
            definition = definition.strip()
            modifiers = [m.strip().lower() for m in re.split(r"\s+", definition) if m]
            string_match = re.match(r'^"((?:[^"\\]|\\.)*)"\s*(.*)$', definition)
            hex_match = re.match(r"^\{\s*([0-9A-Fa-f?\s]+)\}\s*(.*)$", definition)
            if string_match:
                raw = string_match.group(1)
                raw = raw.replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n").replace("\\t", "\t")
                rest = string_match.group(2)
                mods = set(re.findall(r"[a-z]+", rest.lower()))
                strings[var] = {"kind": "text", "value": raw, "modifiers": mods}
            elif hex_match:
                tokens = hex_match.group(1).split()
                pattern: list[int | None] = []
                for token in tokens:
                    if token in ("??", "?"):
                        pattern.append(None)
                    elif re.fullmatch(r"[0-9A-Fa-f]{2}", token):
                        pattern.append(int(token, 16))
                    else:
                        raise ValidationError(f"invalid hex byte in YARA string: {token!r}")
                strings[var] = {"kind": "hex", "value": pattern, "modifiers": set()}
            else:
                raise ValidationError(f"unsupported YARA string definition: {line!r}")
    condition_match = re.search(r"\bcondition\s*:(.*?)(?=^\s*\})", body, re.S | re.M)
    condition = condition_match.group(1).strip() if condition_match else ""
    return {"name": name, "meta": meta, "strings": strings, "condition": condition}


def lint_yara_rule_metadata(rule_text: Any) -> dict[str, Any]:
    """Verifica metadados e boas práticas de uma regra YARA sem executá-la."""
    parsed = _parse_yara_rule(rule_text)
    errors: list[str] = []
    warnings: list[str] = []
    name = parsed["name"]
    if not _YARA_NAME_RE.match(name):
        errors.append(f"invalid rule name: {name!r}")
    meta = parsed["meta"]
    for field in ("description", "author", "date"):
        if field not in meta or not str(meta[field]).strip():
            errors.append(f"missing meta field: {field}")
    description = str(meta.get("description", ""))
    if description and len(description) < 10:
        warnings.append("description is very short")
    date = str(meta.get("date", ""))
    if date:
        if not _DATE_RE.match(date):
            errors.append(f"invalid meta date (expected YYYY-MM-DD): {date!r}")
        else:
            try:
                datetime.strptime(date, "%Y-%m-%d")
            except ValueError:
                errors.append(f"invalid meta date: {date!r}")
    if "reference" not in meta:
        warnings.append("missing meta field: reference")
    if not parsed["strings"]:
        errors.append("rule has no strings defined")
    if not parsed["condition"]:
        errors.append("rule has no condition")
    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "name": name,
        "meta": meta,
        "string_count": len(parsed["strings"]),
    }


def _yara_string_matches(spec: dict[str, Any], data: bytes) -> bool:
    """Casa uma string YARA (texto ou hex) contra os bytes da amostra."""
    modifiers = spec["modifiers"]
    if spec["kind"] == "hex":
        pattern: list[int | None] = spec["value"]
        if not pattern:
            return False
        width = len(pattern)
        for offset in range(0, len(data) - width + 1):
            if all(
                expected is None or data[offset + i] == expected
                for i, expected in enumerate(pattern)
            ):
                return True
        return False
    text = spec["value"]
    candidates = [text.encode("utf-8", errors="ignore")]
    if "wide" in modifiers:
        candidates.append(text.encode("utf-16-le", errors="ignore"))
    if "nocase" in modifiers:
        lowered_data = data.lower()
        return any(candidate.lower() in lowered_data for candidate in candidates)
    return any(candidate in data for candidate in candidates)


def _evaluate_yara_condition(condition: str, matches: dict[str, bool]) -> bool:
    """Avalia condição YARA: any/all/N of them, $vars, and/or/not, parênteses."""
    normalized = condition.strip()
    if not normalized:
        raise ValidationError("YARA rule has no condition")
    tokens = re.findall(r"\(|\)|\$[A-Za-z0-9_*]+|\d+|[A-Za-z]+", normalized)
    parser = _YaraConditionParser(tokens, matches)
    return parser.parse()


class _YaraConditionParser:
    def __init__(self, tokens: list[str], matches: dict[str, bool]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.matches = matches

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self, expected: str | None = None) -> str:
        token = self.peek()
        if token is None:
            raise ValidationError("unexpected end of YARA condition")
        if expected is not None and token.lower() != expected.lower():
            raise ValidationError(f"expected '{expected}' in YARA condition, got '{token}'")
        self.pos += 1
        return token

    def parse(self) -> bool:
        result = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValidationError(f"unexpected token in YARA condition: {self.peek()!r}")
        return result

    def parse_or(self) -> bool:
        result = self.parse_and()
        while self.peek() and self.peek().lower() == "or":
            self.consume()
            rhs = self.parse_and()
            result = result or rhs
        return result

    def parse_and(self) -> bool:
        result = self.parse_not()
        while self.peek() and self.peek().lower() == "and":
            self.consume()
            rhs = self.parse_not()
            result = result and rhs
        return result

    def parse_not(self) -> bool:
        if self.peek() and self.peek().lower() == "not":
            self.consume()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self) -> bool:
        token = self.peek()
        if token == "(":
            self.consume("(")
            result = self.parse_or()
            self.consume(")")
            return result
        if token is None:
            raise ValidationError("unexpected end of YARA condition")
        lowered = token.lower()
        if lowered in ("any", "all") or token.isdigit():
            count_token = self.consume()
            self.consume("of")
            target = self.consume()
            if target == "(":
                names: list[str] = []
                while self.peek() != ")":
                    names.append(self.consume())
                    if self.peek() == ",":
                        self.consume(",")
                self.consume(")")
                values = [self._var_value(name) for name in names]
            else:
                values = [self._var_value(name) for name in self._expand(target)]
            if lowered == "any":
                return any(values)
            if lowered == "all":
                return all(values)
            return sum(values) >= int(count_token)
        self.consume()
        return self._var_value(token)

    def _expand(self, target: str) -> list[str]:
        if target.lower() == "them":
            return sorted(self.matches)
        if target.endswith("*"):
            prefix = target[:-1]
            names = sorted(name for name in self.matches if name.startswith(prefix))
            if not names:
                raise ValidationError(f"no YARA strings match '{target}'")
            return names
        return [target]

    def _var_value(self, name: str) -> bool:
        if name not in self.matches:
            raise ValidationError(f"unknown YARA string in condition: {name}")
        return self.matches[name]


def test_yara_rule_on_samples(rule_text: Any, samples: Any) -> dict[str, Any]:
    """Testa regra YARA contra amostras locais em quarentena de análise.

    ``samples`` é uma lista de bytes ou de mapeamentos com ``name`` e
    ``data`` (bytes). A regra é validada antes do teste; regras inválidas
    levantam :class:`ValidationError`.
    """
    parsed = _parse_yara_rule(rule_text)
    if not parsed["strings"]:
        raise ValidationError("YARA rule has no strings defined")
    if not parsed["condition"]:
        raise ValidationError("YARA rule has no condition")
    if isinstance(samples, (str, bytes, Mapping)) or not isinstance(samples, Iterable):
        raise ValidationError("samples must be a sequence of bytes or mappings")
    sample_list = list(samples)
    if len(sample_list) > _MAX_ITEMS:
        raise ValidationError(f"samples exceeds the {_MAX_ITEMS} item limit")
    results: list[dict[str, Any]] = []
    for index, sample in enumerate(sample_list):
        if isinstance(sample, (bytes, bytearray)):
            name = f"sample-{index}"
            data = bytes(sample)
        elif isinstance(sample, Mapping):
            name = str(sample.get("name", f"sample-{index}"))
            data = sample.get("data")
            if not isinstance(data, (bytes, bytearray)):
                raise ValidationError("each sample needs bytes in 'data'")
            data = bytes(data)
        else:
            raise ValidationError("each sample must be bytes or a mapping")
        if len(data) > _MAX_SAMPLE_BYTES:
            raise ValidationError(f"sample {name!r} exceeds the size limit")
        matches = {
            var: _yara_string_matches(spec, data)
            for var, spec in parsed["strings"].items()
        }
        matched = _evaluate_yara_condition(parsed["condition"], matches)
        results.append({
            "name": name,
            "matched": matched,
            "matched_strings": sorted(var for var, hit in matches.items() if hit),
        })
    return {
        "rule_name": parsed["name"],
        "total": len(results),
        "match_count": sum(1 for item in results if item["matched"]),
        "results": results,
    }
