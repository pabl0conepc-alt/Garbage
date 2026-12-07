"""Qualidade e teste de regras YARA (lote E05, grupo E).

Funções offline que usam o motor YARA do projeto
(``garbage_intel.modules.yara_engine``): pontuam a qualidade de uma regra
(cobertura e risco de falso positivo) e testam-na contra um corpus de
amostras benignas e maliciosas fornecidas pelo operador, medindo precisão,
recall e F1. As amostras ficam em memória; nada é executado.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError
from . import yara_engine

__all__ = [
    "yara_rule_quality_score",
    "yara_rule_test_against_corpus",
]

MAX_SOURCE_BYTES = 256 * 1024
MAX_SAMPLES = 500
MAX_SAMPLE_BYTES = 16 * 1024 * 1024


def _compile(source: Any) -> yara_engine.RuleSet:
    """Compila uma regra; erro de sintaxe vira ValidationError."""
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("rule_source deve ser uma string não vazia")
    if len(source) > MAX_SOURCE_BYTES:
        raise ValidationError(f"rule_source excede {MAX_SOURCE_BYTES} bytes")
    try:
        return yara_engine.compile_rules(source)
    except yara_engine.YaraError as exc:
        raise ValidationError(f"regra YARA inválida: {exc}") from exc


def _condition_text(source: str) -> str:
    """Texto da secção condition (em minúsculas) para análise heurística."""
    match = re.search(r"condition\s*:(.*)\}", source, re.DOTALL | re.IGNORECASE)
    return match.group(1).lower() if match else ""


def yara_rule_quality_score(rule_source: str) -> dict[str, Any]:
    """Pontua a qualidade de uma regra YARA (cobertura e falso positivo).

    Score de 0 a 100: regras válidas partem de 20 pontos; somam pontos
    por número e comprimento das strings, modificadores restritivos
    (``fullword``, hex, regex), condição específica (``all of them`` ou
    ``N of them``, limites de ``filesize``, testes ``uint``) e meta
    descritiva. Perdem pontos por strings demasiado curtas ou genéricas,
    por poucas strings com ``any of them`` e por excesso de strings.
    O nível é ``excelente`` (>= 80), ``boa`` (>= 60), ``regular`` (>= 40)
    ou ``fraca``. É uma heurística de revisão, não um veredicto.
    """
    ruleset = _compile(rule_source)
    rules = ruleset.rules
    if not rules:
        raise ValidationError("a fonte não contém nenhuma regra")
    factors: list[str] = []
    score = 25
    factors.append("regra válida (+25)")
    total_strings = 0
    short_strings = 0
    long_strings = 0
    fullword_count = 0
    hex_count = 0
    regex_count = 0
    for rule in rules:
        total_strings += len(rule.strings)
        for string in rule.strings:
            literal = string.literal or b""
            length = len(literal)
            if 0 < length < 4:
                short_strings += 1
            if length >= 8:
                long_strings += 1
            if string.fullword:
                fullword_count += 1
            if string.kind == "hex":
                hex_count += 1
            elif string.kind == "regex":
                regex_count += 1
        if rule.meta:
            score += 5
            factors.append(f"regra {rule.name}: meta presente (+5)")
    string_points = min(total_strings, 10) * 2
    score += string_points
    factors.append(f"{total_strings} string(s) (+{string_points})")
    if total_strings == 0:
        score -= 20
        factors.append("sem strings: regra demasiado genérica (-20)")
    elif total_strings == 1:
        score -= 10
        factors.append("só 1 string: alto risco de falso positivo (-10)")
    if short_strings:
        penalty = min(short_strings * 5, 15)
        score -= penalty
        factors.append(f"{short_strings} string(s) curta(s) (< 4 bytes) (-{penalty})")
    if long_strings:
        bonus = min(long_strings * 3, 12)
        score += bonus
        factors.append(f"{long_strings} string(s) longa(s) (>= 8 bytes) (+{bonus})")
    if fullword_count:
        bonus = min(fullword_count * 3, 9)
        score += bonus
        factors.append(f"{fullword_count} string(s) fullword (+{bonus})")
    if hex_count:
        bonus = min(hex_count * 2, 6)
        score += bonus
        factors.append(f"{hex_count} string(s) hex (+{bonus})")
    if regex_count:
        bonus = min(regex_count * 2, 6)
        score += bonus
        factors.append(f"{regex_count} string(s) regex (+{bonus})")
    if total_strings > 50:
        score -= 5
        factors.append("mais de 50 strings: regra pesada (-5)")
    condition = _condition_text(rule_source)
    if re.search(r"\ball of them\b", condition):
        score += 12
        factors.append("condição 'all of them' (+12)")
    elif re.search(r"\b\d+ of them\b", condition):
        score += 10
        factors.append("condição 'N of them' (+10)")
    elif re.search(r"\bany of them\b", condition):
        score += 2
        factors.append("condição 'any of them' (+2)")
    if "filesize" in condition:
        score += 5
        factors.append("limite de filesize (+5)")
    if re.search(r"\b(uint|int)\d+(be)?\b", condition):
        score += 5
        factors.append("teste uint/int no cabeçalho (+5)")
    if condition.count(" and ") >= 1:
        score += 5
        factors.append("condição composta com 'and' (+5)")
    score = max(0, min(100, score))
    level = "excelente" if score >= 80 else "boa" if score >= 60 else "regular" if score >= 40 else "fraca"
    return {
        "score": score,
        "level": level,
        "rule_count": len(rules),
        "string_count": total_strings,
        "short_string_count": short_strings,
        "long_string_count": long_strings,
        "fullword_count": fullword_count,
        "hex_string_count": hex_count,
        "regex_string_count": regex_count,
        "factors": factors,
    }


def _normalize_samples(samples: Any, label: str) -> list[dict[str, Any]]:
    """Normaliza amostras do corpus: bytes ou dicts {name, data/bytes}."""
    if samples is None:
        return []
    if isinstance(samples, (bytes, bytearray, memoryview)):
        raise ValidationError(f"{label} deve ser uma lista de amostras")
    if not isinstance(samples, (list, tuple)):
        raise ValidationError(f"{label} deve ser uma lista de amostras")
    if len(samples) > MAX_SAMPLES:
        raise ValidationError(f"{label} excede {MAX_SAMPLES} amostras")
    out: list[dict[str, Any]] = []
    for index, item in enumerate(samples):
        if isinstance(item, (bytes, bytearray, memoryview)):
            data = bytes(item)
            name = f"{label}-{index}"
        elif isinstance(item, dict):
            data = item.get("data", item.get("bytes"))
            name = str(item.get("name") or f"{label}-{index}")
            if isinstance(data, (bytearray, memoryview)):
                data = bytes(data)
        else:
            raise ValidationError(f"{label}[{index}] deve ser bytes ou dict com 'data'")
        if not isinstance(data, bytes) or not data:
            raise ValidationError(f"{label}[{index}] deve ter bytes não vazios")
        if len(data) > MAX_SAMPLE_BYTES:
            raise ValidationError(f"{label}[{index}] excede {MAX_SAMPLE_BYTES} bytes")
        out.append({"name": name, "data": data})
    return out


def yara_rule_test_against_corpus(
    rule_source: str,
    benign_samples: list[Any],
    malicious_samples: list[Any],
) -> dict[str, Any]:
    """Testa uma regra YARA contra o corpus e mede precisão.

    Corre a regra (motor do projeto, em processo) sobre cada amostra
    benigna e maliciosa e conta TP (maliciosa que casa), FP (benigna que
    casa), TN e FN, com precisão, recall, F1 e exatidão. Devolve também o
    resultado por amostra. Um corpus pequeno só dá uma estimativa.
    """
    ruleset = _compile(rule_source)
    benign = _normalize_samples(benign_samples, "benign_samples")
    malicious = _normalize_samples(malicious_samples, "malicious_samples")
    if not benign and not malicious:
        raise ValidationError("o corpus não pode estar vazio (passe amostras benignas e/ou maliciosas)")
    results: list[dict[str, Any]] = []
    tp = fp = tn = fn = 0
    for label, samples, positive in (("benign", benign, False), ("malicious", malicious, True)):
        for sample in samples:
            scan = yara_engine.scan(ruleset, sample["data"])
            matched = [item["rule"] for item in scan["matches"]]
            hit = bool(matched)
            if positive and hit:
                tp += 1
            elif positive:
                fn += 1
            elif hit:
                fp += 1
            else:
                tn += 1
            results.append({
                "name": sample["name"],
                "label": label,
                "matched": hit,
                "rules": matched,
            })
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else None
    return {
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "benign_count": len(benign),
        "malicious_count": len(malicious),
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "accuracy": round(accuracy, 4) if accuracy is not None else None,
        "results": results,
    }
