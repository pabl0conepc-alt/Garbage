"""Validador local de regras Sigma, fixação de repositórios e histórico.

Este módulo é complementar a ``garbage_intel.modules.sigma``: não baixa nada,
 não clona repositórios e não altera o catálogo carregado por aquele módulo.
Toda a entrada vem do operador (dict/JSON/texto YAML simplificado ou arquivos
locais). ``pin_ruleset`` apenas registra a fixação declarada pelo operador;
``rule_history`` apenas lê arquivos versionáveis locais.

Limites deliberados: sem PyYAML (o leitor cobre apenas o subconjunto de YAML
usado nos campos obrigatórios de uma regra Sigma), sem expressões de agregação
(``1 of ...``, ``| count()``) e sem curingas em condições.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUPPORTED_SPEC_VERSIONS = ("2.0",)
DEFAULT_SPEC_VERSION = "2.0"
REQUIRED_FIELDS = ("title", "id", "status", "logsource", "detection")
VALID_STATUSES = frozenset(
    {"stable", "test", "experimental", "deprecated", "unsupported"}
)
LOGSOURCE_HINTS = ("product", "category", "service")
DETECTION_NON_SELECTIONS = frozenset({"condition", "timeframe"})
DEFAULT_REGISTRY = Path(".garbage") / "sigma_validator" / "pins.json"
MAX_HISTORY_BYTES = 2 * 1024 * 1024
HISTORY_SUFFIXES = frozenset({".json", ".jsonl", ".md", ".txt"})

_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)
_COMMIT = re.compile(r"^[0-9a-f]{7,40}$", re.I)
_HASH = re.compile(r"^(?:sha256:)?[0-9a-f]{32,128}$", re.I)
_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_|.-]*):(?:\s+(.*))?$")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_OPERATORS = frozenset({"AND", "OR", "NOT"})
_ACTION_ALIASES = {
    "new": "added",
    "create": "added",
    "created": "added",
    "updated": "modified",
    "change": "modified",
    "changed": "modified",
    "delete": "removed",
    "deleted": "removed",
}


class SigmaValidatorError(ValueError):
    """Invalid validator input or an unreadable local artifact."""


class SigmaPinError(SigmaValidatorError):
    """Invalid or unwritable local ruleset pin."""


class SigmaHistoryError(SigmaValidatorError):
    """Invalid or unreadable local history source."""


class _ParseIssue(Exception):
    """Internal condition-parser failure."""


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float, bool)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return ""


def _scalar(text: str) -> str:
    value = text.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        inner = value[1:-1]
        if value[0] == "'":
            return inner.replace("''", "'")
        try:
            decoded = json.loads(value)
        except ValueError:
            return inner
        return decoded if isinstance(decoded, str) else inner
    return re.sub(r"\s+#.*$", "", value).strip()


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Read the small YAML subset used by the required Sigma header fields.

    Supported: indentation-based mappings, lists of scalars, quoted/plain
    scalars and literal/folded blocks. Anchors, flow collections, nested lists
    of mappings and document separators are intentionally not interpreted.
    """
    rows: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.expandtabs(4).rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        rows.append(line)
    if not rows:
        return {}

    position = 0

    def indent(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def block(level: int) -> Any:
        nonlocal position
        node: Any = None
        while position < len(rows):
            line = rows[position]
            current = indent(line)
            if current < level:
                break
            if current > level:
                # Deeper line with no parent key: ignore instead of guessing.
                position += 1
                continue
            body = line[current:]
            if body.startswith("- "):
                if node is None:
                    node = []
                if not isinstance(node, list):
                    break
                node.append(_scalar(body[2:]))
                position += 1
                continue
            match = _KEY.match(body)
            if not match:
                position += 1
                continue
            if node is None:
                node = {}
            if not isinstance(node, dict):
                break
            key, rest = match.group(1), (match.group(2) or "").strip()
            position += 1
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                collected: list[str] = []
                while position < len(rows) and indent(rows[position]) > current:
                    offset = min(current + 1, len(rows[position]))
                    collected.append(rows[position][offset:])
                    position += 1
                joined = "\n".join(collected)
                node[key] = (
                    joined
                    if rest.startswith("|")
                    else re.sub(r"(?<!\n)\n(?!\n)", " ", joined)
                )
            elif not rest:
                if position < len(rows) and indent(rows[position]) > current:
                    node[key] = block(indent(rows[position]))
                else:
                    node[key] = ""
            else:
                node[key] = _scalar(rest)
        return node if node is not None else {}

    return block(indent(rows[0]))


def _load_rule(data: Any) -> dict[str, Any]:
    if isinstance(data, dict):
        return {str(key): value for key, value in data.items()}
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SigmaValidatorError("rule data must be UTF-8") from exc
    elif isinstance(data, str):
        text = data
    else:
        raise SigmaValidatorError(
            "data must be a mapping, JSON text or simple YAML text"
        )
    stripped = text.strip()
    if not stripped:
        raise SigmaValidatorError("rule data is empty")
    if stripped[0] in "[{":
        try:
            decoded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise SigmaValidatorError(f"invalid JSON rule: {exc.msg}") from exc
        if not isinstance(decoded, dict):
            raise SigmaValidatorError("a JSON rule must be an object")
        return decoded
    return _parse_simple_yaml(text)


def _condition_list(value: Any, errors: list[str]) -> list[str]:
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        items = [item for item in value if isinstance(item, str) and item.strip()]
        if len(items) != len(value):
            errors.append("condition must contain only non-empty strings")
        return items
    if value is None:
        return []
    errors.append("condition must be a string or a list of strings")
    return []


def _tokenize_condition(expression: str) -> tuple[list[dict[str, Any]], list[str]]:
    tokens: list[dict[str, Any]] = []
    errors: list[str] = []
    index = 0
    while index < len(expression):
        char = expression[index]
        if char.isspace():
            index += 1
            continue
        if char in "()":
            kind = "LPAREN" if char == "(" else "RPAREN"
            tokens.append({"type": kind, "value": char, "position": index})
            index += 1
            continue
        if char.isascii() and (char.isalpha() or char == "_"):
            end = index + 1
            while end < len(expression) and expression[end].isascii() and (
                expression[end].isalnum() or expression[end] == "_"
            ):
                end += 1
            word = expression[index:end]
            upper = word.upper()
            tokens.append(
                {
                    "type": upper if upper in _OPERATORS else "IDENT",
                    "value": word,
                    "position": index,
                }
            )
            index = end
            continue
        errors.append(f"unexpected character {char!r} at position {index}")
        index += 1
    return tokens, errors


def parse_condition(expression: Any) -> dict[str, Any]:
    """Validate a basic Sigma condition (AND/OR/NOT, parentheses, identifiers).

    Always returns a report: ``valid``, ``tokens``, ``identifiers``, ``ast`` and
    ``errors``. Keywords are case-insensitive; identifiers are case-sensitive.
    Aggregations, wildcards and field comparisons are outside this subset.
    """
    result: dict[str, Any] = {
        "valid": False,
        "expression": expression if isinstance(expression, str) else "",
        "tokens": [],
        "identifiers": [],
        "ast": None,
        "errors": [],
    }
    if not isinstance(expression, str) or not expression.strip():
        result["errors"].append("condition must be a non-empty string")
        return result

    tokens, errors = _tokenize_condition(expression)
    result["tokens"] = tokens
    if errors or not tokens:
        result["errors"].extend(errors or ["condition is empty"])
        result["identifiers"] = sorted(
            {token["value"] for token in tokens if token["type"] == "IDENT"}
        )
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

    def factor() -> dict[str, Any]:
        kind = peek()
        if kind == "NOT":
            take()
            return {"type": "not", "operand": factor()}
        if kind == "LPAREN":
            take()
            node = disjunction()
            if peek() != "RPAREN":
                raise _ParseIssue("missing closing parenthesis")
            take()
            return node
        if kind == "IDENT":
            token = take()
            identifiers.append(token["value"])
            return {"type": "identifier", "name": token["value"]}
        if kind is None:
            raise _ParseIssue("expected an identifier, NOT or '(' before end")
        raise _ParseIssue(f"unexpected token {take()['value']!r}: expected an operand")

    def conjunction() -> dict[str, Any]:
        node = factor()
        while peek() == "AND":
            take()
            node = {"type": "and", "left": node, "right": factor()}
        return node

    def disjunction() -> dict[str, Any]:
        node = conjunction()
        while peek() == "OR":
            take()
            node = {"type": "or", "left": node, "right": conjunction()}
        return node

    try:
        ast = disjunction()
        if position != len(tokens):
            raise _ParseIssue(
                f"unexpected trailing token {tokens[position]['value']!r} "
                f"at position {tokens[position]['position']}"
            )
    except _ParseIssue as exc:
        errors.append(str(exc))
    else:
        result["ast"] = ast

    result["identifiers"] = sorted(set(identifiers))
    result["valid"] = not errors
    result["errors"] = errors
    return result


def validate_rule(data: Any, spec_version: Any = None) -> dict[str, Any]:
    """Validate the required Sigma fields and the declared specification version.

    ``condition`` is read from ``detection.condition`` (a string or a list of
    strings), as in the Sigma specification. The report has ``valid``,
    ``errors``, ``warnings``, ``spec_version``, ``declared_spec_version``,
    ``spec_version_source``, ``fields``, ``identifiers`` and ``conditions``.
    """
    rule = _load_rule(data)
    errors: list[str] = []
    warnings: list[str] = []

    declared = _text(rule.get("spec_version"))
    requested = _text(spec_version) if spec_version is not None else ""
    if declared and requested and declared.lower() != requested.lower():
        errors.append(
            f"declared spec_version {declared!r} conflicts with requested {requested!r}"
        )
    if requested and not declared:
        effective, source = requested, "argument"
    elif declared:
        effective, source = declared, "rule"
    else:
        effective, source = DEFAULT_SPEC_VERSION, "default"
        warnings.append(
            f"spec_version is not declared; assuming {DEFAULT_SPEC_VERSION}"
        )
    if effective.lower() not in {item.lower() for item in SUPPORTED_SPEC_VERSIONS}:
        warnings.append(
            f"unsupported spec_version {effective!r}; supported: "
            + ", ".join(SUPPORTED_SPEC_VERSIONS)
        )

    for field in REQUIRED_FIELDS:
        value = rule.get(field)
        if field in ("logsource", "detection"):
            if not isinstance(value, dict) or not value:
                errors.append(f"missing required field: {field} (expected a mapping)")
        elif not _text(value):
            errors.append(f"missing required field: {field}")

    logsource = rule.get("logsource")
    if isinstance(logsource, dict) and logsource:
        if not any(_text(logsource.get(key)) for key in LOGSOURCE_HINTS):
            warnings.append(
                "logsource has no product, category or service hint"
            )

    rule_id = _text(rule.get("id"))
    if rule_id and not _UUID.fullmatch(rule_id):
        warnings.append("id is not a UUID as expected by the Sigma specification")

    status = _text(rule.get("status"))
    if status and status.lower() not in VALID_STATUSES:
        warnings.append(f"unrecognized status {status!r}")

    detection = rule.get("detection")
    identifiers: list[str] = []
    conditions: list[dict[str, Any]] = []
    if isinstance(detection, dict):
        for name in detection:
            if name in DETECTION_NON_SELECTIONS:
                continue
            if not _IDENTIFIER.fullmatch(str(name)):
                errors.append(f"invalid detection identifier name: {name!r}")
            else:
                identifiers.append(str(name))
        if not identifiers:
            errors.append(
                "detection must declare at least one named selection identifier"
            )
        raw_conditions = _condition_list(detection.get("condition"), errors)
    else:
        raw_conditions = []
    if not raw_conditions:
        errors.append("missing required field: condition (detection.condition)")

    for expression in raw_conditions:
        parsed = parse_condition(expression)
        conditions.append(
            {
                "expression": expression,
                "valid": parsed["valid"],
                "tokens": parsed["tokens"],
                "identifiers": parsed["identifiers"],
                "errors": parsed["errors"],
            }
        )
        for message in parsed["errors"]:
            errors.append(f"condition {expression!r}: {message}")
        for name in parsed["identifiers"]:
            if name not in identifiers:
                errors.append(
                    f"condition references undefined detection identifier: {name}"
                )

    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "spec_version": effective,
        "declared_spec_version": declared or None,
        "spec_version_source": source,
        "fields": {
            "title": _text(rule.get("title")),
            "id": rule_id,
            "status": status,
            "logsource": logsource if isinstance(logsource, dict) else {},
        },
        "identifiers": sorted(set(identifiers)),
        "conditions": conditions,
    }


def _local_path(value: Any, field: str) -> Path:
    if isinstance(value, os.PathLike):
        text = os.fspath(value)
    elif isinstance(value, str):
        text = value
    else:
        raise SigmaValidatorError(f"{field} must be a path")
    if not isinstance(text, str) or not text.strip():
        raise SigmaValidatorError(f"{field} must not be empty")
    path = Path(os.path.abspath(os.path.expanduser(text)))
    if path.is_symlink():
        raise SigmaValidatorError(f"{field} must not be a symbolic link: {path}")
    return path


def _read_registry(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"version": 1, "pins": {}}
    if path.is_symlink() or not path.is_file():
        raise SigmaPinError(f"pin registry must be a regular file: {path}")
    try:
        decoded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SigmaPinError(f"invalid pin registry: {exc}") from exc
    if not isinstance(decoded, dict) or not isinstance(decoded.get("pins"), dict):
        raise SigmaPinError("invalid pin registry: expected an object with 'pins'")
    return decoded


def _write_registry(path: Path, payload: dict[str, Any]) -> None:
    temporary = ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle_fd, temporary = tempfile.mkstemp(
            dir=str(path.parent), prefix=".pins-", suffix=".tmp"
        )
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
        os.replace(temporary, path)
    except OSError as exc:
        raise SigmaPinError(f"could not write pin registry: {exc}") from exc
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)


def pin_ruleset(path: Any, commit: Any, hash: Any, *, registry: Any = None) -> dict[str, Any]:
    """Register a local ruleset pin (declarative, no verification or network).

    ``commit`` must be a 7-40 character hexadecimal revision and ``hash`` a
    32-128 character hexadecimal checksum, optionally prefixed with ``sha256:``.
    Pins are keyed by absolute path in a local JSON registry; an optional
    ``registry`` path overrides ``.garbage/sigma_validator/pins.json``.
    """
    target = _local_path(path, "ruleset path")
    if not target.exists() or not (target.is_dir() or target.is_file()):
        raise SigmaPinError(f"ruleset path is not a local file or directory: {target}")
    commit_text = _text(commit).lower()
    if not _COMMIT.fullmatch(commit_text):
        raise SigmaPinError("commit must be 7 to 40 hexadecimal characters")
    digest = _text(hash).lower()
    if not _HASH.fullmatch(digest):
        raise SigmaPinError(
            "hash must be 32 to 128 hexadecimal characters, optionally prefixed "
            "with 'sha256:'"
        )

    registry_path = (
        _local_path(registry, "registry path")
        if registry is not None
        else Path(os.path.abspath(DEFAULT_REGISTRY))
    )
    payload = _read_registry(registry_path)
    key = str(target)
    previous = payload["pins"].get(key)
    payload["version"] = 1
    payload["pins"][key] = {
        "path": key,
        "commit": commit_text,
        "hash": digest,
        "pinned_at": datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z"),
    }
    _write_registry(registry_path, payload)
    return {
        "path": key,
        "commit": commit_text,
        "hash": digest,
        "registry": str(registry_path),
        "previous": previous,
        "pinned": True,
    }


def _normalize_entry(item: dict[str, Any], source: str, order: int) -> dict[str, Any]:
    revision = _text(
        item.get("revision") or item.get("commit") or item.get("rev")
    )
    date = _text(item.get("date") or item.get("timestamp"))
    rule_id = _text(item.get("rule_id") or item.get("id") or item.get("rule"))
    action = _text(
        item.get("action") or item.get("change") or item.get("type") or "modified"
    ).lower()
    action = _ACTION_ALIASES.get(action, action)
    message = _text(
        item.get("message") or item.get("description") or item.get("summary")
    )
    changes: Any = item.get("changes") or item.get("diff") or ""
    if isinstance(changes, (list, tuple)):
        changes = [str(value) for value in changes]
    elif isinstance(changes, dict):
        changes = {str(key): str(value) for key, value in changes.items()}
    else:
        changes = _text(changes)
    return {
        "revision": revision,
        "date": date,
        "rule_id": rule_id,
        "action": action,
        "message": message,
        "changes": changes,
        "source": source,
        "order": order,
    }


def _entries_from_json(
    text: str, source: str, errors: list[str]
) -> list[dict[str, Any]]:
    try:
        decoded = json.loads(text)
    except json.JSONDecodeError as exc:
        errors.append(f"{source}: invalid JSON ({exc.msg})")
        return []
    if isinstance(decoded, dict):
        for key in ("revisions", "history", "entries", "changes"):
            if isinstance(decoded.get(key), list):
                decoded = decoded[key]
                break
        else:
            if any(key in decoded for key in ("revision", "commit", "rule_id", "id")):
                decoded = [decoded]
            else:
                errors.append(f"{source}: JSON object has no revision list")
                return []
    if not isinstance(decoded, list):
        errors.append(f"{source}: expected a JSON list of revisions")
        return []
    entries = []
    for index, item in enumerate(decoded):
        if not isinstance(item, dict):
            errors.append(f"{source}: revision {index} is not an object")
            continue
        entries.append(_normalize_entry(item, source, index))
    return entries


def _entries_from_jsonl(
    text: str, source: str, errors: list[str]
) -> list[dict[str, Any]]:
    entries = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            decoded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            errors.append(f"{source}:{number}: invalid JSON ({exc.msg})")
            continue
        if not isinstance(decoded, dict):
            errors.append(f"{source}:{number}: expected an object")
            continue
        entries.append(_normalize_entry(decoded, source, number))
    return entries


def _entries_from_text(text: str, source: str) -> list[dict[str, Any]]:
    """Read ``revision <id> [<date>]`` / ``rule <id> <action>: <message>``."""
    entries = []
    revision = ""
    date = ""
    known_actions = {"added", "modified", "removed", *set(_ACTION_ALIASES)}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lowered = line.lower()
        if lowered.startswith("revision "):
            parts = line.split()
            revision = parts[1] if len(parts) > 1 else ""
            date = parts[2] if len(parts) > 2 else ""
            continue
        if lowered.startswith("rule "):
            rest = line[5:].strip()
            rule_id, _, remainder = rest.partition(" ")
            action, message = "modified", remainder.strip()
            head, separator, tail = remainder.partition(":")
            candidate = head.strip().lower()
            if separator and candidate in known_actions:
                action, message = _ACTION_ALIASES.get(candidate, candidate), tail.strip()
            entries.append(
                _normalize_entry(
                    {
                        "revision": revision,
                        "date": date,
                        "rule_id": rule_id,
                        "action": action,
                        "message": message,
                    },
                    source,
                    number,
                )
            )
    return entries


def rule_history(path: Any, *, max_bytes: int = MAX_HISTORY_BYTES) -> dict[str, Any]:
    """Read local, version-control-friendly history files supplied by the operator.

    ``path`` may be a single ``.json``/``.jsonl``/``.md``/``.txt`` file or a
    directory containing them. The report has ``entries``, ``revisions``,
    ``transitions`` (added/modified/removed per consecutive revision),
    ``sources``, ``count`` and non-fatal ``errors``.
    """
    target = _local_path(path, "history path")
    if not target.exists():
        raise SigmaHistoryError(f"history path does not exist: {target}")
    if target.is_dir():
        sources = sorted(
            (
                item
                for item in target.iterdir()
                if item.is_file()
                and not item.name.startswith(".")
                and item.suffix.lower() in HISTORY_SUFFIXES
            ),
            key=lambda item: item.name,
        )
    elif target.is_file():
        sources = [target]
    else:
        raise SigmaHistoryError(f"history path is not a local file or directory: {target}")

    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise SigmaHistoryError("max_bytes must be a positive integer")

    entries: list[dict[str, Any]] = []
    errors: list[str] = []
    source_names: list[str] = []
    for source in sources:
        try:
            size = source.stat().st_size
        except OSError as exc:
            errors.append(f"{source.name}: could not stat file: {exc}")
            continue
        if size > max_bytes:
            errors.append(f"{source.name} exceeds {max_bytes} bytes; skipped")
            continue
        try:
            text = source.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{source.name}: could not read file: {exc}")
            continue
        source_names.append(source.name)
        suffix = source.suffix.lower()
        if suffix == ".json":
            entries.extend(_entries_from_json(text, source.name, errors))
        elif suffix == ".jsonl":
            entries.extend(_entries_from_jsonl(text, source.name, errors))
        else:
            entries.extend(_entries_from_text(text, source.name))

    entries.sort(
        key=lambda item: (
            item["date"],
            item["revision"],
            item["order"],
            item["source"],
        )
    )
    grouped: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        grouped.setdefault(entry["revision"], []).append(entry)

    revisions = []
    for revision, items in grouped.items():
        dates = sorted({item["date"] for item in items if item["date"]})
        revisions.append(
            {
                "revision": revision,
                "date": dates[0] if dates else "",
                "count": len(items),
                "rules": sorted({item["rule_id"] for item in items if item["rule_id"]}),
                "actions": sorted({item["action"] for item in items}),
            }
        )

    transitions = []
    order = list(grouped)
    for before, after in zip(order, order[1:]):
        items = grouped[after]
        changes = {
            action: sorted(
                {
                    item["rule_id"]
                    for item in items
                    if item["action"] == action and item["rule_id"]
                }
            )
            for action in ("added", "modified", "removed")
        }
        transitions.append(
            {
                "from": before,
                "to": after,
                "added": changes["added"],
                "modified": changes["modified"],
                "removed": changes["removed"],
                "entry_count": len(items),
            }
        )

    return {
        "path": str(target),
        "sources": source_names,
        "count": len(entries),
        "entries": entries,
        "revisions": revisions,
        "transitions": transitions,
        "errors": errors,
    }


__all__ = [
    "DEFAULT_REGISTRY",
    "REQUIRED_FIELDS",
    "SUPPORTED_SPEC_VERSIONS",
    "SigmaHistoryError",
    "SigmaPinError",
    "SigmaValidatorError",
    "parse_condition",
    "pin_ruleset",
    "rule_history",
    "validate_rule",
]
