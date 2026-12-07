"""Regras YARA para CTI (grupo F, lote F02) — análise offline de regras.

Interpretação, lint, validação de metadados e strings, análise de condição,
estimativa de desempenho, índices por tag/autor/família, versionamento,
deduplicação e cobertura por família de malware e técnica ATT&CK.

Tudo aqui é offline e só biblioteca padrão: nenhuma função faz requisição de
rede nem executa o conteúdo analisado. As regras entram como texto YARA (ou
como a estrutura devolvida por :func:`yara_rule_parse`) e as amostras de
:func:`yara_rule_test_samples` entram como bytes já fornecidos pelo operador.
Nada aqui coleta dado restrito, faz doxxing ou burla autenticação.

Limitação LGPD: este módulo só trata de regras e amostras fornecidas pelo
operador a partir de fontes públicas. Metadados de autoria são os que já
constam na própria regra; nada aqui busca dados pessoais.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import date, datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "yara_rule_parse",
    "yara_rule_lint",
    "yara_meta_validate",
    "yara_string_extract",
    "yara_condition_analyze",
    "yara_rule_performance_estimate",
    "yara_imports_list",
    "yara_rule_set_build",
    "yara_rule_test_samples",
    "yara_rule_provenance",
    "yara_rule_version_diff",
    "yara_string_entropy",
    "yara_hex_string_validate",
    "yara_regex_validate",
    "yara_rule_tag_index",
    "yara_rule_author_index",
    "yara_rule_family_group",
    "yara_rule_expire",
    "yara_rule_supersede",
    "yara_module_usage_map",
    "yara_condition_complexity",
    "yara_rule_render",
    "yara_rule_deduplicate",
    "yara_rule_coverage_map",
]

_MAX_TEXT = 1_048_576
_MAX_RULES = 10_000
_MAX_STRINGS = 10_000
_MAX_SAMPLES = 1_000
_MAX_SAMPLE_BYTES = 10_485_760

_RULE_RE = re.compile(
    r"(?m)^\s*(private\s+)?(global\s+)?rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?::\s*([^\{]*?))?\s*\{(.*?)\}\s*\Z",
    re.DOTALL,
)
_IMPORT_RE = re.compile(r'(?m)^\s*import\s+"([A-Za-z0-9_]+)"')
_META_RE = re.compile(r'(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|(-?\d+)|(true|false))\s*$')
_STRING_RE = re.compile(
    r'(?m)^\s*(\$[A-Za-z0-9_*]+)\s*=\s*'
    r'(?:"((?:[^"\\]|\\.)*)"|(\{(?:[0-9A-Fa-f\? \t\-\(\)\[\]\|]+)\})|(/((?:[^/\\]|\\.)*)/))[ \t]*([^\n]*)$'
)
_MOD_RE = re.compile(r"\b(ascii|wide|nocase|fullword|private|xor(?:\s*\(\s*\d+\s*-\s*\d+\s*\))?|base64(?:wide)?)\b")
_HEX_TOKEN_RE = re.compile(r"[0-9A-Fa-f\?]{2}|\[\s*\d+\s*-\s*\d+\s*\]|\[\s*\d+\s*\]|\||\(|\)")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")
_KNOWN_MODULES = ("pe", "elf", "dotnet", "macho", "cuckoo", "magic", "hash", "math", "string", "time", "console")


def _require_text(value: Any, name: str = "text") -> str:
    """Valida que ``value`` é texto não vazio dentro do limite."""
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be a string")
    if not value.strip():
        raise ValidationError(f"{name} must not be empty")
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{name} exceeds {_MAX_TEXT} characters")
    return value


def _section(body: str, name: str) -> str:
    """Extrai o texto de uma seção (``meta:``/``strings:``/``condition:``)."""
    pattern = re.compile(
        r"(?m)^\s*" + name + r"\s*:\s*(.*?)(?=^\s*(?:meta|strings|condition)\s*:|\Z)",
        re.DOTALL,
    )
    match = pattern.search(body)
    return match.group(1) if match else ""


def _parse_meta(section: str) -> dict[str, Any]:
    """Interpreta as linhas ``chave = valor`` da seção meta."""
    meta: dict[str, Any] = {}
    for match in _META_RE.finditer(section):
        key = match.group(1)
        if match.group(2) is not None:
            meta[key] = match.group(2).encode().decode("unicode_escape", errors="replace")
        elif match.group(3) is not None:
            meta[key] = int(match.group(3))
        else:
            meta[key] = match.group(4) == "true"
    return meta


def _parse_strings(section: str) -> list[dict[str, Any]]:
    """Interpreta as definições de strings de uma regra."""
    strings: list[dict[str, Any]] = []
    for match in _STRING_RE.finditer(section):
        name, text, hex_body, regex_body, modifiers = (
            match.group(1), match.group(2), match.group(3), match.group(5), match.group(6) or ""
        )
        mods = _MOD_RE.findall(modifiers)
        if text is not None:
            kind, value = "text", text.encode().decode("unicode_escape", errors="replace")
        elif hex_body is not None:
            kind, value = "hex", " ".join(hex_body.strip("{}").split())
        else:
            kind, value = "regex", regex_body or ""
        strings.append({
            "name": name, "type": kind, "value": value,
            "modifiers": mods, "ascii": "ascii" in mods or kind != "text" or not mods,
            "wide": "wide" in mods, "nocase": "nocase" in mods,
            "fullword": "fullword" in mods,
        })
    return strings


def _parse_rule_text(text: str) -> dict[str, Any]:
    """Interpreta o texto de uma regra YARA numa estrutura."""
    text = _require_text(text, "rule text")
    imports = _IMPORT_RE.findall(text)
    match = _RULE_RE.search(text)
    if not match:
        raise ValidationError("invalid YARA rule: expected 'rule <name> { ... }'")
    private, glob, name, tags_raw, body = match.groups()
    tags = [t.strip() for t in (tags_raw or "").split() if t.strip()]
    meta = _parse_meta(_section(body, "meta"))
    strings = _parse_strings(_section(body, "strings"))
    condition = _section(body, "condition").strip()
    if not condition:
        raise ValidationError(f"rule '{name}' has no condition")
    return {
        "name": name, "tags": tags, "private": bool(private), "global": bool(glob),
        "meta": meta, "strings": strings, "condition": condition,
        "imports": imports, "source": text,
    }


def _coerce_rule(rule: Any) -> dict[str, Any]:
    """Aceita texto YARA ou estrutura de :func:`yara_rule_parse`."""
    if isinstance(rule, str):
        return _parse_rule_text(rule)
    if isinstance(rule, dict) and isinstance(rule.get("name"), str):
        parsed = dict(rule)
        parsed.setdefault("tags", [])
        parsed.setdefault("meta", {})
        parsed.setdefault("strings", [])
        parsed.setdefault("condition", "")
        parsed.setdefault("imports", [])
        return parsed
    raise ValidationError("rule must be YARA text or a parsed rule dict")


def _coerce_rules(rules: Any) -> list[dict[str, Any]]:
    """Valida uma lista de regras (texto ou estrutura)."""
    if not isinstance(rules, (list, tuple)):
        raise ValidationError("rules must be a list")
    if len(rules) > _MAX_RULES:
        raise ValidationError(f"too many rules: max {_MAX_RULES}")
    return [_coerce_rule(rule) for rule in rules]


def _entropy(data: bytes) -> float:
    """Entropia de Shannon (bits por byte) de ``data``."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _string_bytes(entry: dict[str, Any]) -> bytes:
    """Bytes literais de uma string de texto/hex (regex devolve vazio)."""
    if entry.get("type") == "text":
        value = str(entry.get("value", ""))
        raw = value.encode("utf-8", errors="ignore")
        if entry.get("wide"):
            return raw.decode("utf-8", errors="ignore").encode("utf-16-le", errors="ignore")
        return raw
    if entry.get("type") == "hex":
        out = bytearray()
        for token in str(entry.get("value", "")).split():
            if re.fullmatch(r"[0-9A-Fa-f]{2}", token):
                out.append(int(token, 16))
        return bytes(out)
    return b""


def _string_matches(entry: dict[str, Any], data: bytes) -> bool:
    """Verifica se uma string YARA ocorre em ``data`` (sem executar nada)."""
    kind = entry.get("type")
    nocase = bool(entry.get("nocase"))
    haystack = data.lower() if nocase else data
    if kind == "text":
        needle = _string_bytes(entry)
        if nocase:
            needle = needle.lower()
        found = needle in haystack if needle else False
        if entry.get("wide"):
            wide = str(entry.get("value", "")).encode("utf-16-le", errors="ignore")
            if nocase:
                wide = wide.lower()
            found = found or (wide in haystack if wide else False)
        if entry.get("fullword") and found:
            return _fullword_hit(entry, data)
        return found
    if kind == "hex":
        return _hex_matches(entry, data)
    if kind == "regex":
        try:
            flags = re.IGNORECASE if nocase else 0
            return re.search(str(entry.get("value", "")), data.decode("utf-8", errors="ignore"), flags) is not None
        except re.error:
            return False
    return False


def _fullword_hit(entry: dict[str, Any], data: bytes) -> bool:
    """Confere se a ocorrência de texto é uma palavra inteira."""
    needle = _string_bytes(entry)
    if not needle:
        return False
    start = 0
    while True:
        pos = data.find(needle, start)
        if pos < 0:
            return False
        before_ok = pos == 0 or not (chr(data[pos - 1]).isalnum() or data[pos - 1:pos] == b"_")
        after = pos + len(needle)
        after_ok = after >= len(data) or not (chr(data[after]).isalnum() or data[after:after + 1] == b"_")
        if before_ok and after_ok:
            return True
        start = pos + 1


def _hex_matches(entry: dict[str, Any], data: bytes) -> bool:
    """Casa uma string hex (com curingas e saltos) contra ``data``."""
    tokens = str(entry.get("value", "")).split()
    pattern = bytearray()
    mask = bytearray()
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if re.fullmatch(r"[0-9A-Fa-f]{2}", token):
            pattern.append(int(token, 16))
            mask.append(1)
        elif token == "??":
            pattern.append(0)
            mask.append(0)
        elif token.startswith("["):
            return _hex_with_jump(tokens, data)
        elif token in ("|", "(", ")"):
            return _hex_with_jump(tokens, data)
        i += 1
    if not pattern:
        return False
    for pos in range(0, len(data) - len(pattern) + 1):
        if all(m == 0 or data[pos + j] == pattern[j] for j, m in enumerate(mask)):
            return True
    return False


def _hex_with_jump(tokens: list[str], data: bytes) -> bool:
    """Casa hex com saltos/alternativas via regex de bytes."""
    parts: list[str] = []
    for token in tokens:
        if re.fullmatch(r"[0-9A-Fa-f]{2}", token):
            parts.append(re.escape(bytes([int(token, 16)])))
        elif token == "??":
            parts.append(b".")
        elif token.startswith("["):
            jump = re.match(r"\[\s*(\d+)\s*-\s*(\d+)\s*\]", token)
            single = re.match(r"\[\s*(\d+)\s*\]", token)
            if jump:
                parts.append(b".{%s,%s}" % (jump.group(1).encode(), jump.group(2).encode()))
            elif single:
                parts.append(b".{%s}" % single.group(1).encode())
            else:
                return False
        elif token == "|":
            parts.append(b"|")
        elif token in ("(", ")"):
            parts.append(token.encode())
        else:
            return False
    try:
        return re.search(b"".join(parts), data, re.DOTALL) is not None
    except re.error:
        return False


def _eval_condition(condition: str, hits: dict[str, bool], total: int) -> bool:
    """Avalia uma condição YARA simplificada sobre os acertos de strings."""
    expr = condition.strip()
    expr = re.sub(r"\bfilesize\b", "0", expr)
    expr = re.sub(r"\bany\s+of\s+them\b", "ANY", expr, flags=re.IGNORECASE)
    expr = re.sub(r"\ball\s+of\s+them\b", "ALL", expr, flags=re.IGNORECASE)
    expr = re.sub(r"\b(\d+)\s+of\s+them\b", r"COUNT\1", expr, flags=re.IGNORECASE)
    expr = re.sub(r"\b(\d+)\s+of\s+\(([^)]+)\)", r"COUNTSET\1:\2", expr, flags=re.IGNORECASE)
    expr = re.sub(r"\$([A-Za-z0-9_*]+)", lambda m: f" HIT_{m.group(1).replace('*', 'STAR')} ", expr)
    expr = re.sub(r"\bthem\b", "ALL", expr, flags=re.IGNORECASE)
    tokens = re.split(r"(\bAND\b|\bOR\b|\bNOT\b|\(|\))", expr, flags=re.IGNORECASE)
    out: list[str] = []
    for token in tokens:
        upper = token.strip().upper()
        if upper == "AND":
            out.append(" and ")
        elif upper == "OR":
            out.append(" or ")
        elif upper == "NOT":
            out.append(" not ")
        elif upper in ("(", ")"):
            out.append(upper)
        elif upper == "ANY":
            out.append("any(hits.values())")
        elif upper == "ALL":
            out.append("all(hits.values())" if hits else "False")
        elif upper.startswith("COUNT"):
            n = int(upper[5:])
            out.append(f"(sum(1 for v in hits.values() if v) >= {n})")
        elif upper.startswith("COUNTSET"):
            body = upper[len("COUNTSET"):]
            n_str, names = body.split(":", 1)
            names = [n.strip().lstrip("$").removeprefix("HIT_") for n in names.split(",")]
            checks = " or ".join(f"hits.get('${n}', False)" for n in names) or "False"
            out.append(f"(sum(1 for v in [{checks}] if v) >= {int(n_str)})")
        elif token.strip().startswith("HIT_"):
            name = token.strip()[4:].replace("STAR", "*")
            out.append(f"hits.get('${name}', False)")
        elif token.strip() == "":
            continue
        else:
            out.append("False")
    try:
        return bool(eval(" ".join(out), {"__builtins__": {"any": any, "all": all, "sum": sum}}, {"hits": hits}))  # noqa: S307 - expressão gerada internamente
    except Exception:
        return False

# ---------------------------------------------------------------------------
# Funções públicas
# ---------------------------------------------------------------------------


def yara_rule_parse(text: str) -> dict[str, Any]:
    """Interpreta uma regra YARA e devolve meta, strings e condição estruturadas.

    Devolve ``name``, ``tags``, ``private``, ``global``, ``meta`` (dict),
    ``strings`` (lista com ``name``/``type``/``value``/``modifiers``),
    ``condition`` (texto), ``imports`` e ``source``. Levanta
    :class:`ValidationError` se o texto não tiver regra válida ou condição.
    """
    return _parse_rule_text(text)


def yara_rule_lint(text: str) -> list[dict[str, Any]]:
    """Aponta problemas de estilo e boas práticas numa regra YARA.

    Devolve uma lista de achados ``{"severity", "code", "message"}``; lista
    vazia significa regra sem problemas detectados.
    """
    parsed = _parse_rule_text(text)
    issues: list[dict[str, Any]] = []
    meta = parsed["meta"]
    if not meta.get("author"):
        issues.append({"severity": "warning", "code": "missing-author", "message": "meta 'author' ausente"})
    if not meta.get("description"):
        issues.append({"severity": "warning", "code": "missing-description", "message": "meta 'description' ausente"})
    if not meta.get("date"):
        issues.append({"severity": "info", "code": "missing-date", "message": "meta 'date' ausente"})
    if not parsed["tags"]:
        issues.append({"severity": "info", "code": "missing-tags", "message": "regra sem tags"})
    if not parsed["name"].islower() and not parsed["name"].isupper():
        issues.append({"severity": "info", "code": "mixed-case-name", "message": "nome da regra mistura maiúsculas e minúsculas"})
    if len(parsed["name"]) > 64:
        issues.append({"severity": "warning", "code": "name-too-long", "message": "nome da regra com mais de 64 caracteres"})
    if not parsed["strings"]:
        issues.append({"severity": "error", "code": "no-strings", "message": "regra sem strings definidas"})
    defined = {s["name"] for s in parsed["strings"]}
    referenced = set(re.findall(r"\$[A-Za-z0-9_*]+", parsed["condition"]))
    for ref in sorted(referenced - defined):
        if "*" not in ref:
            issues.append({"severity": "error", "code": "undefined-string", "message": f"condição referencia string não definida: {ref}"})
    for name in sorted(defined - referenced):
        # "any/all/N of them" usa todas as strings sem nomeá-las.
        if re.search(r"\bof\s+them\b", parsed["condition"], flags=re.IGNORECASE):
            continue
        if "$" + name.split("*")[0] not in parsed["condition"] and "*" not in parsed["condition"]:
            issues.append({"severity": "warning", "code": "unused-string", "message": f"string definida mas não usada na condição: {name}"})
    for entry in parsed["strings"]:
        if entry["type"] == "text" and len(str(entry["value"])) < 4:
            issues.append({"severity": "warning", "code": "short-string", "message": f"string muito curta (falso positivo provável): {entry['name']}"})
        if entry["type"] == "text" and entry.get("wide") and not entry.get("ascii"):
            issues.append({"severity": "info", "code": "wide-only", "message": f"string só wide pode perder ocorrências ASCII: {entry['name']}"})
        if entry["type"] == "regex":
            check = yara_regex_validate(str(entry["value"]))
            if not check["valid"]:
                issues.append({"severity": "error", "code": "invalid-regex", "message": f"regex inválida em {entry['name']}: {'; '.join(check['errors'])}"})
            elif check["risky"]:
                issues.append({"severity": "warning", "code": "risky-regex", "message": f"regex com risco de custo alto em {entry['name']}"})
        if entry["type"] == "hex":
            check = yara_hex_string_validate(str(entry["value"]))
            if not check["valid"]:
                issues.append({"severity": "error", "code": "invalid-hex", "message": f"hex inválido em {entry['name']}: {'; '.join(check['errors'])}"})
    if "any of them" in parsed["condition"].lower() and len(parsed["strings"]) == 1:
        issues.append({"severity": "info", "code": "any-of-single", "message": "'any of them' com uma única string é redundante"})
    return issues


def yara_meta_validate(meta: Any, required: tuple[str, ...] | list[str] = ("author", "description")) -> dict[str, Any]:
    """Valida campos de metadados obrigatórios de uma regra YARA.

    Aceita o dict de meta ou o texto da regra. ``required`` lista os campos
    obrigatórios (padrão: author e description). Devolve ``valid``,
    ``missing`` e ``errors``; ``date``, quando presente, deve ser AAAA-MM-DD
    e ``reference``/``hash`` devem ser não vazios quando presentes.
    """
    if isinstance(meta, str):
        meta = _parse_rule_text(meta)["meta"]
    if not isinstance(meta, dict):
        raise ValidationError("meta must be a dict or YARA rule text")
    missing = [field for field in required if not str(meta.get(field, "")).strip()]
    errors: list[str] = []
    if "date" in meta and meta["date"]:
        value = str(meta["date"])
        if not _DATE_RE.match(value):
            errors.append("date deve estar no formato AAAA-MM-DD")
        else:
            try:
                date.fromisoformat(value)
            except ValueError:
                errors.append("date inválida")
    for field in ("reference", "hash", "author"):
        if field in meta and isinstance(meta[field], str) and not meta[field].strip():
            errors.append(f"{field} vazio")
    if "severity" in meta and str(meta["severity"]).lower() not in ("low", "medium", "high", "critical", "baixa", "média", "alta", "crítica"):
        errors.append("severity fora dos valores esperados (low/medium/high/critical)")
    return {"valid": not missing and not errors, "missing": missing, "errors": errors}


def yara_string_extract(text: str) -> list[dict[str, Any]]:
    """Extrai todas as strings de uma regra YARA com tipo e modificadores.

    Devolve a lista de ``{"name", "type", "value", "modifiers", ...}`` onde
    ``type`` é ``text``, ``hex`` ou ``regex``.
    """
    return _parse_rule_text(text)["strings"]


def yara_condition_analyze(text: str) -> dict[str, Any]:
    """Analisa a condição de uma regra YARA e lista strings referenciadas.

    Devolve a condição, as strings referenciadas e as indefinidas, os
    operadores lógicos usados, quantificadores (``any``/``all``/``N of``),
    uso de ``filesize`` e de ``for``/``of``.
    """
    parsed = _parse_rule_text(text)
    condition = parsed["condition"]
    defined = {s["name"] for s in parsed["strings"]}
    referenced = sorted(set(re.findall(r"\$[A-Za-z0-9_*]+", condition)))
    operators = sorted({op.lower() for op in re.findall(r"\b(and|or|not)\b", condition, flags=re.IGNORECASE)})
    quantifiers: list[str] = []
    if re.search(r"\bany\s+of\b", condition, flags=re.IGNORECASE):
        quantifiers.append("any of")
    if re.search(r"\ball\s+of\b", condition, flags=re.IGNORECASE):
        quantifiers.append("all of")
    quantifiers += sorted(set(re.findall(r"\b(\d+)\s+of\b", condition, flags=re.IGNORECASE)))
    return {
        "condition": condition,
        "referenced": referenced,
        "undefined": [ref for ref in referenced if ref not in defined and "*" not in ref],
        "unused": sorted(defined - set(referenced)),
        "operators": operators,
        "quantifiers": quantifiers,
        "uses_filesize": "filesize" in condition.lower(),
        "uses_for": bool(re.search(r"\bfor\b", condition, flags=re.IGNORECASE)),
        "uses_at": bool(re.search(r"\bat\b", condition, flags=re.IGNORECASE)),
        "uses_in": bool(re.search(r"\bin\b", condition, flags=re.IGNORECASE)),
        "string_count": len(parsed["strings"]),
    }


def yara_rule_performance_estimate(text: str) -> dict[str, Any]:
    """Estima o custo de avaliação de uma regra YARA por número e tipo de strings.

    Devolve ``total_cost`` (unidades arbitrárias), ``level`` (baixo/médio/alto),
    custo por string e avisos. Regex e hex com saltos custam mais que texto
    literal; strings curtas e ``nocase`` também pesam.
    """
    parsed = _parse_rule_text(text)
    costs = {"text": 1.0, "hex": 2.0, "regex": 5.0}
    per_string: list[dict[str, Any]] = []
    total = 0.0
    for entry in parsed["strings"]:
        cost = costs.get(entry["type"], 1.0)
        reasons: list[str] = []
        if entry.get("nocase"):
            cost *= 1.5
            reasons.append("nocase")
        if entry.get("wide"):
            cost *= 1.5
            reasons.append("wide")
        if entry["type"] == "text" and len(str(entry["value"])) < 6:
            cost *= 2.0
            reasons.append("string curta")
        if entry["type"] == "hex" and "[" in str(entry["value"]):
            cost *= 2.0
            reasons.append("salto em hex")
        if entry["type"] == "regex":
            check = yara_regex_validate(str(entry["value"]))
            if check["risky"]:
                cost *= 2.0
                reasons.append("regex de risco")
        total += cost
        per_string.append({"name": entry["name"], "type": entry["type"], "cost": round(cost, 2), "reasons": reasons})
    level = "baixo" if total <= 10 else "médio" if total <= 30 else "alto"
    warnings: list[str] = []
    if len(parsed["strings"]) > 50:
        warnings.append("muitas strings (mais de 50)")
    if total > 30:
        warnings.append("custo estimado alto; considere dividir a regra")
    if not parsed["strings"]:
        warnings.append("regra sem strings")
    return {"total_cost": round(total, 2), "level": level, "per_string": per_string,
            "string_count": len(parsed["strings"]), "warnings": warnings}


def yara_imports_list(text: str) -> list[dict[str, Any]]:
    """Lista os módulos YARA importados por uma regra e os recursos que usam.

    Devolve ``{"module", "used", "features"}`` por import, onde ``features``
    são os atributos ``modulo.atributo`` encontrados na condição.
    """
    parsed = _parse_rule_text(text)
    condition = parsed["condition"]
    result = []
    for module in parsed["imports"]:
        features = sorted(set(re.findall(re.escape(module) + r"\.([A-Za-z_][A-Za-z0-9_\.]*)", condition)))
        result.append({"module": module, "used": bool(features), "features": features,
                       "known": module in _KNOWN_MODULES})
    return result


def yara_rule_set_build(rules: Any, *, tag: str | None = None, author: str | None = None,
                        family: str | None = None) -> dict[str, Any]:
    """Monta um conjunto de regras YARA filtrado por tag, autor ou família.

    ``rules`` é uma lista de textos YARA ou de regras já interpretadas.
    Filtros ausentes não restringem. Devolve ``rules`` (estruturas),
    ``count`` e os ``filters`` aplicados. Família vem de ``meta.family``
    ou de uma tag.
    """
    parsed = _coerce_rules(rules)
    filters: dict[str, Any] = {}
    if tag:
        filters["tag"] = tag
    if author:
        filters["author"] = author
    if family:
        filters["family"] = family
    kept = []
    for rule in parsed:
        if tag and tag not in rule["tags"]:
            continue
        if author and str(rule["meta"].get("author", "")).lower() != author.lower():
            continue
        if family:
            rule_family = str(rule["meta"].get("family", "") or (rule["tags"][0] if rule["tags"] else ""))
            if rule_family.lower() != family.lower():
                continue
        kept.append(rule)
    return {"rules": kept, "count": len(kept), "total": len(parsed), "filters": filters}


def yara_rule_test_samples(rule: Any, samples: Any) -> dict[str, Any]:
    """Testa uma regra YARA contra amostras locais e registra acertos e erros.

    ``samples`` é uma lista de bytes, str ou dicts ``{"name", "data"}``.
    Devolve por amostra ``matched`` e as strings que casaram, além de
    ``matches``/``total``. A avaliação é local e simplificada (não executa
    a amostra): texto, wide, hex e regex sobre os bytes.
    """
    parsed = _coerce_rule(rule)
    if not isinstance(samples, (list, tuple)):
        raise ValidationError("samples must be a list")
    if len(samples) > _MAX_SAMPLES:
        raise ValidationError(f"too many samples: max {_MAX_SAMPLES}")
    results: list[dict[str, Any]] = []
    for index, sample in enumerate(samples):
        if isinstance(sample, dict):
            name = str(sample.get("name", f"sample-{index}"))
            data = sample.get("data", b"")
        elif isinstance(sample, (bytes, bytearray)):
            name, data = f"sample-{index}", bytes(sample)
        elif isinstance(sample, str):
            name, data = f"sample-{index}", sample.encode("utf-8")
        else:
            raise ValidationError("sample must be bytes, str or {'name','data'}")
        if len(data) > _MAX_SAMPLE_BYTES:
            raise ValidationError("sample exceeds size limit")
        hits = {entry["name"]: _string_matches(entry, data) for entry in parsed["strings"]}
        matched = _eval_condition(parsed["condition"], hits, len(parsed["strings"]))
        results.append({"name": name, "matched": matched,
                        "strings_matched": sorted(n for n, hit in hits.items() if hit),
                        "strings_total": len(parsed["strings"])})
    matches = sum(1 for r in results if r["matched"])
    return {"rule": parsed["name"], "results": results, "matches": matches,
            "total": len(results), "match_rate": (matches / len(results)) if results else 0.0}


def yara_rule_provenance(rule: Any, *, source: str | None = None, author: str | None = None,
                         history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Registra origem, autor e histórico de uma regra YARA.

    Devolve o registro de proveniência com nome, origem, autor (da meta
    quando não informado), data de registro e o histórico fornecido.
    """
    parsed = _coerce_rule(rule)
    if history is not None and not isinstance(history, list):
        raise ValidationError("history must be a list")
    return {
        "rule": parsed["name"], "source": source or str(parsed["meta"].get("reference", "")),
        "author": author or str(parsed["meta"].get("author", "")),
        "created": str(parsed["meta"].get("date", "")),
        "tags": list(parsed["tags"]),
        "history": list(history or []),
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }


def yara_rule_version_diff(old: Any, new: Any) -> dict[str, Any]:
    """Compara duas versões de uma regra YARA e mostra o que mudou.

    Devolve mudanças de meta, strings adicionadas/removidas/alteradas,
    se a condição mudou e se o nome mudou.
    """
    old_rule, new_rule = _coerce_rule(old), _coerce_rule(new)
    meta_changed = {k: {"old": old_rule["meta"].get(k), "new": new_rule["meta"].get(k)}
                    for k in set(old_rule["meta"]) | set(new_rule["meta"])
                    if old_rule["meta"].get(k) != new_rule["meta"].get(k)}
    old_strings = {s["name"]: s for s in old_rule["strings"]}
    new_strings = {s["name"]: s for s in new_rule["strings"]}
    added = sorted(set(new_strings) - set(old_strings))
    removed = sorted(set(old_strings) - set(new_strings))
    changed = sorted(n for n in set(old_strings) & set(new_strings)
                     if old_strings[n] != new_strings[n])
    condition_changed = old_rule["condition"] != new_rule["condition"]
    return {"name_changed": old_rule["name"] != new_rule["name"],
            "old_name": old_rule["name"], "new_name": new_rule["name"],
            "meta_changed": meta_changed, "strings_added": added,
            "strings_removed": removed, "strings_changed": changed,
            "condition_changed": condition_changed,
            "changed": bool(meta_changed or added or removed or changed or condition_changed
                            or old_rule["name"] != new_rule["name"])}


def yara_string_entropy(text: str) -> dict[str, Any]:
    """Calcula a entropia das strings de uma regra YARA para estimar especificidade.

    Devolve a entropia por string (bits por byte), a média e a string de
    maior entropia. Strings de alta entropia tendem a ser mais específicas.
    """
    parsed = _parse_rule_text(text)
    per_string = []
    for entry in parsed["strings"]:
        raw = _string_bytes(entry)
        ent = _entropy(raw) if raw else 0.0
        per_string.append({"name": entry["name"], "type": entry["type"],
                           "length": len(raw), "entropy": round(ent, 3)})
    entropies = [item["entropy"] for item in per_string]
    best = max(per_string, key=lambda item: item["entropy"]) if per_string else None
    return {"per_string": per_string,
            "average_entropy": round(sum(entropies) / len(entropies), 3) if entropies else 0.0,
            "max_entropy": (best["entropy"] if best else 0.0),
            "most_specific": (best["name"] if best else "")}

def yara_hex_string_validate(value: Any) -> dict[str, Any]:
    """Valida strings hexadecimais YARA com curingas e saltos.

    Aceita o corpo hex (``"4D 5A ?? [0-10]"``) ou o texto da regra (usa a
    primeira string hex). Devolve ``valid``, ``errors``, contagem de bytes,
    de curingas e de saltos.
    """
    if isinstance(value, str) and "rule" in value:
        parsed = _parse_rule_text(value)
        hexes = [s for s in parsed["strings"] if s["type"] == "hex"]
        if not hexes:
            return {"valid": False, "errors": ["regra sem string hex"], "bytes": 0, "wildcards": 0, "jumps": 0}
        value = str(hexes[0]["value"])
    if not isinstance(value, str):
        raise ValidationError("hex value must be a string")
    body = value.strip().strip("{}").strip()
    errors: list[str] = []
    if not body:
        errors.append("string hex vazia")
        return {"valid": False, "errors": errors, "bytes": 0, "wildcards": 0, "jumps": 0}
    tokens = body.split()
    byte_count = wildcard_count = jump_count = 0
    depth = 0
    for token in tokens:
        if re.fullmatch(r"[0-9A-Fa-f]{2}", token):
            byte_count += 1
        elif token == "??":
            wildcard_count += 1
        elif re.fullmatch(r"\[\s*\d+\s*-\s*\d+\s*\]", token):
            jump_count += 1
            low, high = (int(n) for n in re.findall(r"\d+", token))
            if low > high:
                errors.append(f"salto inválido (mínimo maior que máximo): {token}")
            if high - low > 1000:
                errors.append(f"salto muito amplo: {token}")
        elif re.fullmatch(r"\[\s*\d+\s*\]", token):
            jump_count += 1
        elif token in ("(", ")"):
            depth += 1 if token == "(" else -1
            if depth < 0:
                errors.append("parêntese de fechamento sem abertura")
        elif token == "|":
            pass
        else:
            errors.append(f"token hex inválido: {token}")
    if depth != 0:
        errors.append("parênteses desbalanceados")
    if byte_count == 0 and wildcard_count == 0:
        errors.append("string hex sem bytes nem curingas")
    return {"valid": not errors, "errors": errors, "bytes": byte_count,
            "wildcards": wildcard_count, "jumps": jump_count}


def yara_regex_validate(value: Any) -> dict[str, Any]:
    """Valida expressões regulares de uma regra YARA quanto a sintaxe e risco.

    Aceita o padrão ou o texto da regra (valida a primeira regex). Devolve
    ``valid``, ``errors`` e ``risky`` (quantificadores aninhados, ``.*`` com
    repetição e alternâncias amplas, que indicam custo alto).
    """
    if isinstance(value, str) and "rule" in value:
        parsed = _parse_rule_text(value)
        regexes = [s for s in parsed["strings"] if s["type"] == "regex"]
        if not regexes:
            return {"valid": False, "errors": ["regra sem regex"], "risky": False}
        value = str(regexes[0]["value"])
    if not isinstance(value, str):
        raise ValidationError("regex must be a string")
    errors: list[str] = []
    try:
        re.compile(value)
    except re.error as exc:
        errors.append(f"regex inválida: {exc}")
        return {"valid": False, "errors": errors, "risky": False}
    risky = False
    if re.search(r"(\([^()]*[+*][^()]*\)[+*]|\([^()]*\)[+*]\s*[+*])", value):
        risky = True
    if re.search(r"(\.\*|\.\+){2,}", value):
        risky = True
    if re.search(r"(\([^()]*\|[^()]*\|[^()]*\))[+*]", value):
        risky = True
    if len(value) > 500:
        risky = True
    return {"valid": True, "errors": errors, "risky": risky}


def yara_rule_tag_index(rules: Any) -> dict[str, list[str]]:
    """Indexa regras YARA por tag para busca rápida.

    Devolve ``{tag: [nomes de regras]}`` com os nomes ordenados.
    """
    index: dict[str, list[str]] = {}
    for rule in _coerce_rules(rules):
        for tag in rule["tags"]:
            index.setdefault(tag, []).append(rule["name"])
    return {tag: sorted(names) for tag, names in sorted(index.items())}


def yara_rule_author_index(rules: Any) -> dict[str, dict[str, Any]]:
    """Indexa regras YARA por autor com contagem e famílias cobertas.

    Devolve ``{autor: {"count", "rules", "families"}}``; regras sem autor
    caem em ``"unknown"``.
    """
    index: dict[str, dict[str, Any]] = {}
    for rule in _coerce_rules(rules):
        author = str(rule["meta"].get("author", "")).strip() or "unknown"
        family = str(rule["meta"].get("family", "") or (rule["tags"][0] if rule["tags"] else ""))
        entry = index.setdefault(author, {"count": 0, "rules": [], "families": set()})
        entry["count"] += 1
        entry["rules"].append(rule["name"])
        if family:
            entry["families"].add(family)
    return {author: {"count": entry["count"], "rules": sorted(entry["rules"]),
                     "families": sorted(entry["families"])}
            for author, entry in sorted(index.items())}


def yara_rule_family_group(rules: Any) -> dict[str, list[str]]:
    """Agrupa regras YARA por família de malware indicada nas tags.

    A família vem de ``meta.family`` ou da primeira tag; regras sem
    família caem em ``"unknown"``.
    """
    groups: dict[str, list[str]] = {}
    for rule in _coerce_rules(rules):
        family = str(rule["meta"].get("family", "")).strip()
        if not family and rule["tags"]:
            family = rule["tags"][0]
        groups.setdefault(family or "unknown", []).append(rule["name"])
    return {family: sorted(names) for family, names in sorted(groups.items())}


def yara_rule_expire(rules: Any, *, max_age_days: int = 365,
                     reference_date: Any = None,
                     extinct_families: tuple[str, ...] | list[str] = ()) -> list[dict[str, Any]]:
    """Marca regras YARA vencidas por idade ou por família extinta.

    A idade usa ``meta.date`` (AAAA-MM-DD) contra ``reference_date``
    (padrão: hoje, UTC). Devolve por regra ``expired`` e ``reason``.
    """
    if not isinstance(max_age_days, int) or max_age_days < 0:
        raise ValidationError("max_age_days must be a non-negative integer")
    if reference_date is None:
        ref = datetime.now(timezone.utc).date()
    elif isinstance(reference_date, datetime):
        ref = reference_date.date()
    elif isinstance(reference_date, date):
        ref = reference_date
    elif isinstance(reference_date, str):
        try:
            ref = date.fromisoformat(reference_date)
        except ValueError as exc:
            raise ValidationError("reference_date must be YYYY-MM-DD") from exc
    else:
        raise ValidationError("reference_date must be a date, datetime or YYYY-MM-DD string")
    extinct = {str(f).lower() for f in extinct_families}
    result = []
    for rule in _coerce_rules(rules):
        family = str(rule["meta"].get("family", "") or (rule["tags"][0] if rule["tags"] else "")).lower()
        expired, reason = False, ""
        if family and family in extinct:
            expired, reason = True, f"família extinta: {family}"
        else:
            raw_date = str(rule["meta"].get("date", "")).strip()
            if raw_date and _DATE_RE.match(raw_date):
                try:
                    age = (ref - date.fromisoformat(raw_date)).days
                except ValueError:
                    age = 0
                if age > max_age_days:
                    expired, reason = True, f"idade {age} dias > {max_age_days} dias"
            elif not raw_date:
                expired, reason = True, "sem meta.date (idade desconhecida)"
        result.append({"rule": rule["name"], "expired": expired, "reason": reason})
    return result


def yara_rule_supersede(old_name: str, new_name: str, registry: Any) -> dict[str, Any]:
    """Registra que uma regra YARA substitui outra mantendo o histórico.

    ``registry`` é uma lista de dicts ``{"rule", "superseded_by", "history"}``
    (ou nomes de regras); devolve o registro atualizado e o ``registry``
    resultante. Levanta :class:`ValidationError` para nomes inválidos.
    """
    if not isinstance(old_name, str) or not old_name.strip():
        raise ValidationError("old_name must be a non-empty string")
    if not isinstance(new_name, str) or not new_name.strip():
        raise ValidationError("new_name must be a non-empty string")
    if old_name == new_name:
        raise ValidationError("a rule cannot supersede itself")
    if not isinstance(registry, list):
        raise ValidationError("registry must be a list")
    entries: list[dict[str, Any]] = []
    for item in registry:
        if isinstance(item, str):
            entries.append({"rule": item, "superseded_by": "", "history": []})
        elif isinstance(item, dict) and isinstance(item.get("rule"), str):
            entry = dict(item)
            entry.setdefault("superseded_by", "")
            entry.setdefault("history", [])
            entries.append(entry)
        else:
            raise ValidationError("registry entries must be rule names or dicts with 'rule'")
    now = datetime.now(timezone.utc).isoformat()
    record = None
    for entry in entries:
        if entry["rule"] == old_name:
            entry["superseded_by"] = new_name
            entry["history"] = list(entry["history"]) + [{"action": "superseded", "by": new_name, "at": now}]
            record = entry
    if record is None:
        record = {"rule": old_name, "superseded_by": new_name,
                  "history": [{"action": "superseded", "by": new_name, "at": now}]}
        entries.append(record)
    return {"record": record, "registry": entries}


def yara_module_usage_map(rules: Any) -> dict[str, dict[str, Any]]:
    """Mapeia o uso de módulos YARA (pe, elf, dotnet etc.) no conjunto de regras.

    Devolve ``{módulo: {"count", "rules"}}``.
    """
    usage: dict[str, dict[str, Any]] = {}
    for rule in _coerce_rules(rules):
        for module in rule["imports"]:
            entry = usage.setdefault(module, {"count": 0, "rules": []})
            entry["count"] += 1
            entry["rules"].append(rule["name"])
    return {m: {"count": e["count"], "rules": sorted(e["rules"])} for m, e in sorted(usage.items())}


def yara_condition_complexity(text: str) -> dict[str, Any]:
    """Mede a complexidade lógica da condição de uma regra YARA.

    Conta operadores, parênteses (profundidade máxima), quantificadores e
    referências a strings; devolve ``score`` e ``level`` (simples/moderada/complexa).
    """
    parsed = _parse_rule_text(text)
    condition = parsed["condition"]
    operators = len(re.findall(r"\b(and|or|not)\b", condition, flags=re.IGNORECASE))
    depth = max_depth = 0
    for char in condition:
        if char == "(":
            depth += 1
            max_depth = max(max_depth, depth)
        elif char == ")":
            depth -= 1
    refs = len(re.findall(r"\$[A-Za-z0-9_*]+", condition))
    quantifiers = len(re.findall(r"\b(any|all|\d+)\s+of\b", condition, flags=re.IGNORECASE))
    comparisons = len(re.findall(r"(==|!=|>=|<=|>|<)", condition))
    score = operators * 2 + max_depth * 3 + refs + quantifiers * 2 + comparisons
    level = "simples" if score <= 8 else "moderada" if score <= 20 else "complexa"
    return {"score": score, "level": level, "operators": operators,
            "max_depth": max_depth, "references": refs,
            "quantifiers": quantifiers, "comparisons": comparisons}


def yara_rule_render(parsed: Any) -> str:
    """Reconstrói o texto canônico de uma regra YARA a partir da estrutura.

    Aceita a estrutura de :func:`yara_rule_parse` ou o texto da regra
    (que é re-interpretado e reemitido de forma canônica).
    """
    rule = _coerce_rule(parsed)
    lines: list[str] = []
    for module in rule["imports"]:
        lines.append(f'import "{module}"')
    if lines:
        lines.append("")
    prefix = ("private " if rule.get("private") else "") + ("global " if rule.get("global") else "")
    header = f"{prefix}rule {rule['name']}"
    if rule["tags"]:
        header += " : " + " ".join(rule["tags"])
    lines.append(header + " {")
    if rule["meta"]:
        lines.append("    meta:")
        for key in sorted(rule["meta"]):
            value = rule["meta"][key]
            if isinstance(value, bool):
                rendered = "true" if value else "false"
            elif isinstance(value, int):
                rendered = str(value)
            else:
                rendered = '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'
            lines.append(f"        {key} = {rendered}")
    if rule["strings"]:
        lines.append("    strings:")
        for entry in rule["strings"]:
            mods = (" " + " ".join(entry.get("modifiers", []))) if entry.get("modifiers") else ""
            if entry["type"] == "text":
                value = '"' + str(entry["value"]).replace("\\", "\\\\").replace('"', '\\"') + '"'
            elif entry["type"] == "hex":
                value = "{ " + str(entry["value"]) + " }"
            else:
                value = "/" + str(entry["value"]) + "/"
            lines.append(f"        {entry['name']} = {value}{mods}")
    lines.append("    condition:")
    lines.append(f"        {rule['condition']}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def yara_rule_deduplicate(rules: Any) -> dict[str, Any]:
    """Remove regras YARA duplicadas mantendo a de melhor qualidade.

    Duplicadas são regras com mesmo nome e mesmo conjunto de strings
    (nome/tipo/valor). Qualidade: mais metadados, mais strings e condição
    mais longa. Devolve ``rules`` (únicas), ``removed`` e ``duplicates``.
    """
    parsed = _coerce_rules(rules)

    def quality(rule: dict[str, Any]) -> tuple[int, int, int]:
        return (len(rule["meta"]), len(rule["strings"]), len(rule["condition"]))

    def key(rule: dict[str, Any]) -> tuple[str, tuple[tuple[str, str, str], ...]]:
        strings = tuple(sorted((s["name"], s["type"], str(s["value"])) for s in rule["strings"]))
        return (rule["name"], strings)

    best: dict[tuple, dict[str, Any]] = {}
    removed = 0
    duplicates: list[str] = []
    for rule in parsed:
        k = key(rule)
        if k not in best or quality(rule) > quality(best[k]):
            if k in best:
                removed += 1
                duplicates.append(rule["name"])
            best[k] = rule
        else:
            removed += 1
            duplicates.append(rule["name"])
    return {"rules": list(best.values()), "removed": removed, "duplicates": duplicates}


def yara_rule_coverage_map(rules: Any) -> dict[str, dict[str, Any]]:
    """Mapeia regras YARA a famílias de malware e técnicas ATT&CK.

    A família vem de ``meta.family`` ou da primeira tag; técnicas vêm de
    ``meta.mitre_attack``/``meta.technique`` ou de tags ``T####``.
    Devolve ``{família: {"rules", "techniques"}}``.
    """
    coverage: dict[str, dict[str, Any]] = {}
    for rule in _coerce_rules(rules):
        family = str(rule["meta"].get("family", "")).strip()
        if not family and rule["tags"]:
            family = rule["tags"][0]
        family = family or "unknown"
        techniques: set[str] = set()
        for field in ("mitre_attack", "technique", "techniques", "attack"):
            raw = rule["meta"].get(field, "")
            if isinstance(raw, str):
                techniques.update(_TECHNIQUE_RE.findall(raw))
            elif isinstance(raw, (list, tuple)):
                for item in raw:
                    techniques.update(_TECHNIQUE_RE.findall(str(item)))
        for tag in rule["tags"]:
            techniques.update(_TECHNIQUE_RE.findall(tag))
        entry = coverage.setdefault(family, {"rules": [], "techniques": set()})
        entry["rules"].append(rule["name"])
        entry["techniques"].update(techniques)
    return {family: {"rules": sorted(entry["rules"]), "techniques": sorted(entry["techniques"])}
            for family, entry in sorted(coverage.items())}
