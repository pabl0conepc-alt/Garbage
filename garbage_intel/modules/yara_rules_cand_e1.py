"""Geração de regras YARA a partir de amostras (lote E05, grupo E).

Funções puras e offline: gera regras a partir das strings ou dos imports
mais distintivos de uma amostra, extrai strings candidatas a regra e mede
a similaridade entre duas regras. As regras geradas são texto YARA válido
para o subconjunto suportado pelo motor do projeto
(``garbage_intel.modules.yara_engine``); nada é executado e não há rede.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from ..errors import ValidationError
from . import yara_engine

__all__ = [
    "generate_yara_rule_from_strings",
    "generate_yara_rule_from_imports",
    "yara_rule_similarity",
    "extract_yara_strings_from_sample",
]

MAX_STRINGS = 200
MAX_SAMPLE_BYTES = 64 * 1024 * 1024
MAX_RULE_STRINGS = 100

_RULE_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_STRING_RE = re.compile(rb"[\x20-\x7e]{4,300}")
_STRING16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,300}")

_COMMON_STRINGS = frozenset({
    "kernel32.dll", "user32.dll", "msvcrt.dll", "ntdll.dll", "advapi32.dll",
    "the", "and", "for", "with", "this", "that", "from", "error", "failed",
    "success", "warning", "info", "version", "copyright", "microsoft",
    "windows", "program", "file", "path", "system", "null", "true", "false",
})


def _validate_rule_name(name: Any) -> str:
    """Valida um nome de regra YARA (identificador)."""
    if not isinstance(name, str) or not _RULE_NAME_RE.match(name):
        raise ValidationError("rule_name deve ser um identificador YARA válido (letra/_ + letras, dígitos, _)")
    return name


def _escape_yara_string(value: str) -> str:
    """Escapa uma string para dentro de aspas YARA."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


def _normalize_strings(strings: Any, *, label: str = "strings") -> list[str]:
    """Normaliza uma lista de strings (str ou dict com 'value')."""
    if isinstance(strings, (str, bytes)):
        raise ValidationError(f"{label} deve ser uma lista de strings")
    if not isinstance(strings, (list, tuple)):
        raise ValidationError(f"{label} deve ser uma lista de strings")
    if not strings:
        raise ValidationError(f"{label} não pode estar vazia")
    if len(strings) > MAX_STRINGS:
        raise ValidationError(f"{label} excede {MAX_STRINGS} entradas")
    out: list[str] = []
    for item in strings:
        if isinstance(item, dict):
            value = item.get("value")
        else:
            value = item
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(f"{label} deve conter só strings não vazias")
        cleaned = value.strip()
        if len(cleaned) > 300:
            raise ValidationError(f"string demasiado longa em {label} (teto 300 caracteres)")
        if cleaned not in out:
            out.append(cleaned)
    if not out:
        raise ValidationError(f"{label} não pode estar vazia")
    return out


def _render_rule(name: str, string_defs: list[str], condition: str, *, description: str = "", tags: list[str] | None = None) -> str:
    """Monta o texto de uma regra YARA com meta, strings e condição."""
    lines = [f"rule {name}"]
    if tags:
        lines[0] += " : " + " ".join(tags)
    lines.append("{")
    if description:
        lines.append("    meta:")
        lines.append(f'        description = "{_escape_yara_string(description)}"')
        lines.append('        generated_by = "Garbeige"')
    lines.append("    strings:")
    lines.extend(f"        {definition}" for definition in string_defs)
    lines.append("    condition:")
    lines.append(f"        {condition}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def generate_yara_rule_from_strings(
    strings: list[str | dict[str, Any]],
    rule_name: str = "generated_rule",
    *,
    min_matches: int = 1,
    description: str = "",
) -> dict[str, Any]:
    """Gera regra YARA a partir das strings mais distintivas da amostra.

    Cada string vira uma definição ``$sN = "..."`` (com ``nocase`` quando
    a string tem letras minúsculas e maiúsculas misturadas, e ``wide`` em
    alternativa quando for caso disso — aqui usa-se ``ascii`` por omissão).
    A condição é ``N of them`` (``min_matches``) ou ``any of them`` quando
    ``min_matches`` é 1. A regra gerada é compilada pelo motor do projeto
    para garantir que é válida.
    """
    name = _validate_rule_name(rule_name)
    values = _normalize_strings(strings)[:MAX_RULE_STRINGS]
    if isinstance(min_matches, bool) or not isinstance(min_matches, int) or not 1 <= min_matches <= len(values):
        raise ValidationError("min_matches deve ser um inteiro entre 1 e o número de strings")
    definitions: list[str] = []
    for index, value in enumerate(values):
        escaped = _escape_yara_string(value)
        modifiers = " ascii"
        if value != value.lower() and value != value.upper():
            modifiers += " nocase"
        definitions.append(f'$s{index} = "{escaped}"{modifiers}')
    condition = "any of them" if min_matches == 1 else f"{min_matches} of them"
    source = _render_rule(name, definitions, condition, description=description or "Regra gerada a partir das strings da amostra")
    try:
        yara_engine.compile_rules(source)
        valid = True
        compile_error = ""
    except yara_engine.YaraError as exc:
        valid = False
        compile_error = str(exc)
    return {
        "rule_name": name,
        "source": source,
        "valid": valid,
        "compile_error": compile_error,
        "string_count": len(values),
        "condition": condition,
    }


def generate_yara_rule_from_imports(
    imports: list[str | dict[str, Any]],
    rule_name: str = "generated_import_rule",
    *,
    min_matches: int = 1,
    description: str = "",
) -> dict[str, Any]:
    """Gera regra YARA a partir da tabela de imports da amostra.

    Aceita imports como ``"dll!funcao"``, ``"dll"`` ou dicts com
    ``dll``/``function``. Cada import vira uma string de texto (o nome da
    DLL e, quando houver, da função) e a condição é ``N of them``. Os
    imports são normalizados em minúsculas com ``nocase``, porque os
    nomes aparecem no binário com a caixa original do linker.
    """
    name = _validate_rule_name(rule_name)
    if isinstance(imports, (str, bytes)):
        raise ValidationError("imports deve ser uma lista")
    if not isinstance(imports, (list, tuple)) or not imports:
        raise ValidationError("imports não pode estar vazia")
    if len(imports) > MAX_STRINGS:
        raise ValidationError(f"imports excede {MAX_STRINGS} entradas")
    values: list[str] = []
    for item in imports:
        if isinstance(item, dict):
            dll = item.get("dll") or item.get("library") or ""
            func = item.get("function") or item.get("name") or ""
            label = f"{dll}!{func}" if dll and func else (dll or func)
        else:
            label = item
        if not isinstance(label, str) or not label.strip():
            raise ValidationError("imports deve conter só strings não vazias")
        cleaned = label.strip()
        if cleaned not in values:
            values.append(cleaned)
    values = values[:MAX_RULE_STRINGS]
    if isinstance(min_matches, bool) or not isinstance(min_matches, int) or not 1 <= min_matches <= len(values):
        raise ValidationError("min_matches deve ser um inteiro entre 1 e o número de imports")
    definitions = [
        f'$i{index} = "{_escape_yara_string(value)}" ascii nocase'
        for index, value in enumerate(values)
    ]
    condition = "any of them" if min_matches == 1 else f"{min_matches} of them"
    source = _render_rule(name, definitions, condition, description=description or "Regra gerada a partir dos imports da amostra")
    try:
        yara_engine.compile_rules(source)
        valid = True
        compile_error = ""
    except yara_engine.YaraError as exc:
        valid = False
        compile_error = str(exc)
    return {
        "rule_name": name,
        "source": source,
        "valid": valid,
        "compile_error": compile_error,
        "import_count": len(values),
        "condition": condition,
    }


def _rule_strings(source: str) -> tuple[set[str], set[str]]:
    """Extrai literais de strings e tokens da condição de uma regra.

    Usa o compilador do projeto quando possível; se a regra não compilar,
    cai para regex sobre as strings entre aspas e a secção ``condition``.
    """
    literals: set[str] = set()
    condition_tokens: set[str] = set()
    try:
        ruleset = yara_engine.compile_rules(source)
        for rule in ruleset.rules:
            for string in rule.strings:
                if string.literal is not None:
                    literals.add(string.literal.decode("latin-1", errors="replace").lower())
                else:
                    literals.add(string.pattern.pattern.decode("latin-1", errors="replace").lower())
        condition_text = str(ruleset.rules[0].condition) if ruleset.rules else ""
        condition_tokens = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", condition_text.lower()))
        return literals, condition_tokens
    except (yara_engine.YaraError, ValueError, TypeError):
        pass
    for match in re.finditer(r'"((?:[^"\\]|\\.)*)"', source):
        literals.add(match.group(1).lower())
    condition_match = re.search(r"condition\s*:(.*)\}", source, re.DOTALL | re.IGNORECASE)
    if condition_match:
        condition_tokens = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", condition_match.group(1).lower()))
    return literals, condition_tokens


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return round(len(left & right) / len(left | right), 4)


def yara_rule_similarity(rule_a: str, rule_b: str) -> dict[str, Any]:
    """Calcula similaridade entre duas regras YARA (strings e condições).

    Similaridade de Jaccard sobre os literais das strings (normalizados
    em minúsculas) e sobre os tokens da condição; o valor global é a
    média dos dois. Regras que não compilam são comparadas por regex, com
    o facto assinalado em ``notes``.
    """
    if not isinstance(rule_a, str) or not rule_a.strip():
        raise ValidationError("rule_a deve ser uma string não vazia")
    if not isinstance(rule_b, str) or not rule_b.strip():
        raise ValidationError("rule_b deve ser uma string não vazia")
    notes: list[str] = []
    for label, source in (("rule_a", rule_a), ("rule_b", rule_b)):
        try:
            yara_engine.compile_rules(source)
        except yara_engine.YaraError:
            notes.append(f"{label} não compila no motor do projeto; comparação por regex")
    strings_a, cond_a = _rule_strings(rule_a)
    strings_b, cond_b = _rule_strings(rule_b)
    string_similarity = _jaccard(strings_a, strings_b)
    condition_similarity = _jaccard(cond_a, cond_b)
    overall = round((string_similarity + condition_similarity) / 2, 4)
    return {
        "string_similarity": string_similarity,
        "condition_similarity": condition_similarity,
        "similarity": overall,
        "shared_strings": sorted(strings_a & strings_b),
        "only_in_a": sorted(strings_a - strings_b),
        "only_in_b": sorted(strings_b - strings_a),
        "string_count_a": len(strings_a),
        "string_count_b": len(strings_b),
        "notes": notes,
    }


def _string_score(value: str, count: int) -> float:
    """Pontua a distintividade de uma string candidata a regra YARA.

    Strings longas, com caracteres raros (não alfanuméricos comuns) e
    pouco repetidas pontuam mais; strings genéricas e muito comuns
    pontuam menos. O score é só uma ordenação heurística.
    """
    length = len(value)
    score = min(length, 40) * 0.5
    charset = len(set(value))
    score += min(charset, 20) * 0.5
    rare = sum(1 for ch in value if not ch.isalnum() and ch not in " _-.")
    score += rare * 2.0
    if value.lower() in _COMMON_STRINGS:
        score -= 10.0
    if count > 1:
        score -= (count - 1) * 1.0
    if re.search(r"(https?://|\\\\[A-Za-z0-9_.-]+\\|\.exe|\.dll|cmd\.exe|powershell)", value, re.IGNORECASE):
        score += 5.0
    return round(max(0.0, score), 2)


def extract_yara_strings_from_sample(
    data: bytes,
    *,
    min_length: int = 6,
    max_strings: int = 20,
) -> dict[str, Any]:
    """Extrai strings candidatas para compor uma regra YARA.

    Lê strings ASCII e UTF-16LE da amostra, descarta as muito curtas e as
    genéricas, e ordena as restantes por um score de distintividade
    (comprimento, variedade de caracteres, raridade e sinais de
    indicador). Devolve as candidatas com offset, codificação e score.
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes) or not data:
        raise ValidationError("data deve ser bytes não vazios")
    if len(data) > MAX_SAMPLE_BYTES:
        raise ValidationError(f"data excede {MAX_SAMPLE_BYTES} bytes")
    if isinstance(min_length, bool) or not isinstance(min_length, int) or not 4 <= min_length <= 64:
        raise ValidationError("min_length deve ser um inteiro entre 4 e 64")
    if isinstance(max_strings, bool) or not isinstance(max_strings, int) or not 1 <= max_strings <= 100:
        raise ValidationError("max_strings deve ser um inteiro entre 1 e 100")
    counts: Counter[str] = Counter()
    found: dict[str, dict[str, Any]] = {}
    for match in _STRING_RE.finditer(data):
        value = match.group().decode("latin-1")
        if len(value) < min_length:
            continue
        counts[value] += 1
        found.setdefault(value, {"offset": match.start(), "encoding": "ascii", "value": value})
    for match in _STRING16_RE.finditer(data):
        value = match.group().decode("utf-16-le", errors="replace")
        if len(value) < min_length:
            continue
        counts[value] += 1
        found.setdefault(value, {"offset": match.start(), "encoding": "utf-16le", "value": value})
    ranked: list[dict[str, Any]] = []
    for value, item in found.items():
        if value.lower() in _COMMON_STRINGS:
            continue
        score = _string_score(value, counts[value])
        ranked.append({
            "value": value,
            "offset": item["offset"],
            "encoding": item["encoding"],
            "occurrences": counts[value],
            "score": score,
        })
    ranked.sort(key=lambda item: (-item["score"], item["offset"]))
    return {
        "candidates": ranked[:max_strings],
        "candidate_count": min(len(ranked), max_strings),
        "total_strings": len(found),
        "sample_bytes": len(data),
    }
