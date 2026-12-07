"""Contexto de vulnerabilidades: CVSS 3.1/4.0 e CPE 2.3 (grupo F, lote F04).

Cálculo de escore CVSS 3.1 (base, temporal e ambiental, fórmulas oficiais da
especificação FIRST), CVSS 4.0 (macrovetor EQ1-EQ6 e escore por tabela de
consulta + interpolação, algoritmo oficial da calculadora de referência
FIRST — repositório FIRSTdotorg/cvss-v4-calculator, licença BSD-2-Clause,
tabelas ``cvss_lookup.js``, ``max_severity.js`` e ``max_composed.js``
transcritas), interpretação e comparação de vetores, correspondência CPE
2.3 com produtos e intervalos de versão, e divergência de escore CVSS
entre fontes para a mesma CVE.

Tudo aqui é offline e só biblioteca padrão; nenhuma função faz requisição
de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com metadados públicos de
vulnerabilidades (CVE, CVSS, CPE) fornecidos pelo operador. Não resolve
pessoas, não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import json
import math
import re
from decimal import ROUND_CEILING, Decimal
from typing import Any

from ..errors import ValidationError

__all__ = [
    "cvss31_calculate",
    "cvss40_calculate",
    "cvss_vector_parse",
    "cvss_vector_compare",
    "cvss_temporal_score",
    "cvss_environmental_score",
    "cpe_match_product",
    "cpe_version_range_match",
    "cve_cvss_discrepancy",
]

# ---------------------------------------------------------------------------
# Utilidades gerais
# ---------------------------------------------------------------------------

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


def _require_mapping(value: Any, name: str = "item") -> dict[str, Any]:
    """Valida que ``value`` é um dict (ou JSON dele) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or JSON text")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str = "items") -> list[Any]:
    """Valida que ``value`` é uma lista (ou JSON dela) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list or JSON text")
    return copy.deepcopy(value)


def _roundup(value: float) -> float:
    """Arredonda para cima com 1 casa decimal (regra ``roundup`` do CVSS).

    A entrada é primeiro arredondada para 5 casas decimais, como manda a
    especificação, para evitar artefatos de ponto flutuante.
    """
    rounded = Decimal(str(round(value, 5)))
    ceiled = rounded.quantize(Decimal("0.1"), rounding=ROUND_CEILING)
    return float(ceiled)


def _round1(value: float) -> float:
    """Arredonda para 1 casa decimal (meio para cima), como o JS Math.round."""
    return math.floor(value * 10 + 0.5) / 10.0


def _severity(score: float) -> str:
    """Faixa qualitativa de severidade CVSS (igual em 3.1 e 4.0)."""
    if score <= 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def _parse_vector_string(vector: str) -> tuple[str, dict[str, str]]:
    """Divide um vetor CVSS em (versão, {métrica: valor})."""
    text = vector.strip()
    match = re.match(r"^CVSS:(\d+\.\d+)/(.+)$", text)
    if not match:
        raise ValidationError("vector must start with 'CVSS:<version>/'")
    version, body = match.group(1), match.group(2)
    metrics: dict[str, str] = {}
    for part in body.split("/"):
        if ":" not in part:
            raise ValidationError(f"invalid vector part: {part!r}")
        key, value = part.split(":", 1)
        key, value = key.strip().upper(), value.strip().upper()
        if not key or not value:
            raise ValidationError(f"invalid vector part: {part!r}")
        if key in metrics:
            raise ValidationError(f"duplicate metric in vector: {key}")
        metrics[key] = value
    return version, metrics


def _metrics_from(vector_or_metrics: Any, name: str = "vector") -> tuple[str | None, dict[str, str]]:
    """Aceita vetor string ou dict de métricas; devolve (versão, métricas)."""
    if isinstance(vector_or_metrics, str):
        version, metrics = _parse_vector_string(vector_or_metrics)
        return version, metrics
    if isinstance(vector_or_metrics, dict):
        metrics = {}
        for key, value in vector_or_metrics.items():
            metrics[str(key).strip().upper()] = str(value).strip().upper()
        version = None
        raw_version = metrics.pop("VERSION", None)
        if raw_version:
            version = raw_version
        return version, metrics
    raise ValidationError(f"{name} must be a CVSS vector string or a dict of metrics")


# ---------------------------------------------------------------------------
# CVSS 3.1
# ---------------------------------------------------------------------------

_CVSS31_SCHEMA: dict[str, set[str]] = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "R"},
    "S": {"U", "C"},
    "C": {"N", "L", "H"},
    "I": {"N", "L", "H"},
    "A": {"N", "L", "H"},
    "E": {"X", "U", "P", "F", "H"},
    "RL": {"X", "O", "T", "W", "U"},
    "RC": {"X", "U", "R", "C"},
    "CR": {"X", "L", "M", "H"},
    "IR": {"X", "L", "M", "H"},
    "AR": {"X", "L", "M", "H"},
    "MAV": {"X", "N", "A", "L", "P"},
    "MAC": {"X", "L", "H"},
    "MPR": {"X", "N", "L", "H"},
    "MUI": {"X", "N", "R"},
    "MS": {"X", "U", "C"},
    "MC": {"X", "N", "L", "H"},
    "MI": {"X", "N", "L", "H"},
    "MA": {"X", "N", "L", "H"},
}
_CVSS31_BASE = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

_CVSS31_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS31_AC = {"L": 0.77, "H": 0.44}
_CVSS31_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS31_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS31_UI = {"N": 0.85, "R": 0.62}
_CVSS31_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
_CVSS31_E = {"X": 1.0, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1.0}
_CVSS31_RL = {"X": 1.0, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1.0}
_CVSS31_RC = {"X": 1.0, "U": 0.92, "R": 0.96, "C": 1.0}
_CVSS31_CR = {"X": 1.0, "L": 0.5, "M": 1.0, "H": 1.5}


def _cvss31_base(metrics: dict[str, str]) -> tuple[float, float, float]:
    """Calcula (base, impacto, explorabilidade) CVSS 3.1 das métricas base."""
    for metric in _CVSS31_BASE:
        if metric not in metrics:
            raise ValidationError(f"missing base metric: {metric}")
    scope_changed = metrics["S"] == "C"
    pr_table = _CVSS31_PR_C if scope_changed else _CVSS31_PR_U
    iss = 1 - (1 - _CVSS31_CIA[metrics["C"]]) * (1 - _CVSS31_CIA[metrics["I"]]) * (1 - _CVSS31_CIA[metrics["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * _CVSS31_AV[metrics["AV"]] * _CVSS31_AC[metrics["AC"]] * pr_table[metrics["PR"]] * _CVSS31_UI[metrics["UI"]]
    if impact <= 0:
        return 0.0, round(impact, 4), round(exploitability, 4)
    if scope_changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base = _roundup(min(impact + exploitability, 10.0))
    return base, round(impact, 4), round(exploitability, 4)


def _cvss31_temporal(base_score: float, metrics: dict[str, str]) -> float:
    """Escore temporal CVSS 3.1 a partir do base e de E/RL/RC."""
    factor = _CVSS31_E[metrics.get("E", "X")] * _CVSS31_RL[metrics.get("RL", "X")] * _CVSS31_RC[metrics.get("RC", "X")]
    return _roundup(base_score * factor)


def _cvss31_environmental(metrics: dict[str, str], base_score: float) -> tuple[float, float, float]:
    """Escore ambiental CVSS 3.1; devolve (ambiental, impacto_mod, expl_mod)."""
    scope = metrics.get("MS", metrics.get("S", "U"))
    if scope not in ("U", "C"):
        raise ValidationError("invalid modified scope")
    scope_changed = scope == "C"
    miss_c = _CVSS31_CIA[metrics.get("MC", metrics.get("C", "N"))] if metrics.get("MC", "X") != "X" else _CVSS31_CIA[metrics["C"]]
    miss_i = _CVSS31_CIA[metrics.get("MI", metrics.get("I", "N"))] if metrics.get("MI", "X") != "X" else _CVSS31_CIA[metrics["I"]]
    miss_a = _CVSS31_CIA[metrics.get("MA", metrics.get("A", "N"))] if metrics.get("MA", "X") != "X" else _CVSS31_CIA[metrics["A"]]
    cr = _CVSS31_CR[metrics.get("CR", "X")]
    ir = _CVSS31_CR[metrics.get("IR", "X")]
    ar = _CVSS31_CR[metrics.get("AR", "X")]
    miss = min(1 - (1 - miss_c * cr) * (1 - miss_i * ir) * (1 - miss_a * ar), 0.915)
    if scope_changed:
        modified_impact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
    else:
        modified_impact = 6.42 * miss
    pr_table = _CVSS31_PR_C if scope_changed else _CVSS31_PR_U
    mav = metrics.get("MAV", "X")
    mac = metrics.get("MAC", "X")
    mpr = metrics.get("MPR", "X")
    mui = metrics.get("MUI", "X")
    modified_exploitability = 8.22 * _CVSS31_AV[mav if mav != "X" else metrics["AV"]] \
        * _CVSS31_AC[mac if mac != "X" else metrics["AC"]] \
        * pr_table[mpr if mpr != "X" else metrics["PR"]] \
        * _CVSS31_UI[mui if mui != "X" else metrics["UI"]]
    if modified_impact <= 0:
        return 0.0, round(modified_impact, 4), round(modified_exploitability, 4)
    temporal_factor = _CVSS31_E[metrics.get("E", "X")] * _CVSS31_RL[metrics.get("RL", "X")] * _CVSS31_RC[metrics.get("RC", "X")]
    environmental = _roundup(_roundup(min(modified_impact + modified_exploitability, 10.0)) * temporal_factor)
    return environmental, round(modified_impact, 4), round(modified_exploitability, 4)


def cvss31_calculate(vector: Any) -> dict[str, Any]:
    """Calcula o escore CVSS 3.1 a partir do vetor e devolve base, temporal e severidade.

    Aceita o vetor string (``CVSS:3.1/...``) ou um dict de métricas. Quando
    o vetor traz métricas temporais (E/RL/RC) calcula o temporal; quando
    traz ambientais (CR/IR/AR ou métricas modificadas) calcula o ambiental.
    Devolve ``base_score``, ``temporal_score``, ``environmental_score``,
    ``severity`` e o vetor normalizado.
    """
    version, metrics = _metrics_from(vector)
    if version is not None and version not in ("3.0", "3.1"):
        raise ValidationError(f"cvss31_calculate expects a CVSS 3.x vector, got {version}")
    for metric, value in metrics.items():
        if metric not in _CVSS31_SCHEMA:
            raise ValidationError(f"unknown CVSS 3.1 metric: {metric}")
        if value not in _CVSS31_SCHEMA[metric]:
            raise ValidationError(f"invalid value {value!r} for metric {metric}")
    base, impact, exploitability = _cvss31_base(metrics)
    has_temporal = any(metrics.get(m, "X") != "X" for m in ("E", "RL", "RC"))
    temporal = _cvss31_temporal(base, metrics) if has_temporal else None
    has_env = any(metrics.get(m, "X") != "X" for m in
                  ("CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"))
    environmental = None
    modified_impact = modified_exploitability = None
    if has_env:
        environmental, modified_impact, modified_exploitability = _cvss31_environmental(metrics, base)
    canonical = "CVSS:3.1/" + "/".join(f"{m}:{metrics[m]}" for m in _CVSS31_BASE
                                       if m in metrics)
    return {
        "version": "3.1", "base_score": base, "temporal_score": temporal,
        "environmental_score": environmental, "severity": _severity(base),
        "impact_subscore": impact, "exploitability_subscore": exploitability,
        "modified_impact": modified_impact,
        "modified_exploitability": modified_exploitability,
        "vector": canonical, "metrics": copy.deepcopy(metrics),
    }


def cvss_temporal_score(base: Any, *, e: str = "X", rl: str = "X", rc: str = "X") -> dict[str, Any]:
    """Recalcula o escore temporal CVSS com maturidade de exploit e remediação.

    ``base`` é o escore base (número) ou um vetor/dict CVSS 3.1 (o base é
    extraído dele). ``e`` é a maturidade do exploit (U/P/F/H), ``rl`` o nível
    de remediação (O/T/W/U) e ``rc`` a confiança do relatório (U/R/C).
    """
    if isinstance(base, (int, float)) and not isinstance(base, bool):
        base_score = float(base)
        if not 0 <= base_score <= 10:
            raise ValidationError("base score must be between 0 and 10")
    else:
        base_score = cvss31_calculate(base)["base_score"]
    for name, value, table in (("E", e, _CVSS31_E), ("RL", rl, _CVSS31_RL), ("RC", rc, _CVSS31_RC)):
        if str(value).upper() not in table:
            raise ValidationError(f"invalid {name} value: {value!r}")
    metrics = {"E": str(e).upper(), "RL": str(rl).upper(), "RC": str(rc).upper()}
    temporal = _cvss31_temporal(base_score, metrics)
    return {"base_score": base_score, "temporal_score": temporal,
            "severity": _severity(temporal),
            "factors": {"E": metrics["E"], "RL": metrics["RL"], "RC": metrics["RC"]}}


def cvss_environmental_score(base: Any, *, cr: str = "X", ir: str = "X", ar: str = "X",
                             modified: dict[str, str] | None = None) -> dict[str, Any]:
    """Recalcula o escore ambiental CVSS com requisitos de confidencialidade e impacto.

    ``base`` é um vetor/dict CVSS 3.1 (ou o escore base numérico, caso em
    que as métricas base são assumidas como impacto máximo). ``cr``/``ir``/
    ``ar`` são os requisitos (L/M/H) e ``modified`` traz métricas
    modificadas (MAV, MAC, MPR, MUI, MS, MC, MI, MA).
    """
    if isinstance(base, (int, float)) and not isinstance(base, bool):
        if not 0 <= float(base) <= 10:
            raise ValidationError("base score must be between 0 and 10")
        metrics = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U",
                   "C": "H", "I": "H", "A": "H"}
        base_score = float(base)
    else:
        result = cvss31_calculate(base)
        metrics = result["metrics"]
        base_score = result["base_score"]
    for name, value in (("CR", cr), ("IR", ir), ("AR", ar)):
        if str(value).upper() not in _CVSS31_CR:
            raise ValidationError(f"invalid {name} value: {value!r}")
    metrics = dict(metrics)
    metrics["CR"], metrics["IR"], metrics["AR"] = str(cr).upper(), str(ir).upper(), str(ar).upper()
    if modified:
        for key, value in modified.items():
            key = str(key).strip().upper()
            if key not in _CVSS31_SCHEMA:
                raise ValidationError(f"unknown CVSS 3.1 metric: {key}")
            if str(value).upper() not in _CVSS31_SCHEMA[key]:
                raise ValidationError(f"invalid value {value!r} for metric {key}")
            metrics[key] = str(value).upper()
    environmental, modified_impact, modified_exploitability = _cvss31_environmental(metrics, base_score)
    return {"base_score": base_score, "environmental_score": environmental,
            "severity": _severity(environmental),
            "modified_impact": modified_impact,
            "modified_exploitability": modified_exploitability,
            "requirements": {"CR": metrics["CR"], "IR": metrics["IR"], "AR": metrics["AR"]}}

# ---------------------------------------------------------------------------
# CVSS 4.0 — algoritmo oficial FIRST (macrovetor + tabela de consulta)
# ---------------------------------------------------------------------------

_CVSS40_SCHEMA: dict[str, set[str]] = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
    "E": {"X", "A", "P", "U"},
    "CR": {"X", "H", "M", "L"},
    "IR": {"X", "H", "M", "L"},
    "AR": {"X", "H", "M", "L"},
    "MAV": {"X", "N", "A", "L", "P"},
    "MAC": {"X", "L", "H"},
    "MAT": {"X", "N", "P"},
    "MPR": {"X", "N", "L", "H"},
    "MUI": {"X", "N", "P", "A"},
    "MVC": {"X", "H", "L", "N"},
    "MVI": {"X", "H", "L", "N"},
    "MVA": {"X", "H", "L", "N"},
    "MSC": {"X", "H", "L", "N"},
    "MSI": {"X", "H", "L", "N", "S"},
    "MSA": {"X", "H", "L", "N", "S"},
}
_CVSS40_BASE = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
_CVSS40_BASE_ORDER = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]

# Tabela de consulta oficial FIRST (cvss_lookup.js): macrovetor -> escore.
_CVSS40_LOOKUP: dict[str, float] = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5,
    "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5,
    "010100": 9.5, "010101": 9.1, "010110": 9, "010111": 8.3, "010120": 8.4, "010121": 7.1,
    "010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
    "011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3,
    "011100": 9.2, "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9,
    "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5, "011221": 3,
    "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9,
    "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7,
    "110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3,
    "110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3,
    "111000": 8.9, "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8,
    "111100": 7.4, "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
    "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8, "112111": 2.6, "112121": 1.5,
    "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6, "210021": 5,
    "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4, "210120": 4.1, "210121": 2,
    "210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2, "210221": 1.1,
    "211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1,
    "211100": 6.1, "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9,
    "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
    "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5,
    "212201": 1, "212211": 0.3, "212221": 0.1,
}

# Distâncias máximas de severidade por EQ (max_severity.js).
_CVSS40_MAX_SEVERITY = {
    "eq1": {0: 1, 1: 4, 2: 5},
    "eq2": {0: 1, 1: 2},
    "eq3eq6": {0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
    "eq4": {0: 6, 1: 5, 2: 4},
    "eq5": {0: 1, 1: 1, 2: 1},
}

# Vetores de maior severidade por EQ (max_composed.js).
_CVSS40_MAX_COMPOSED = {
    "eq1": {
        0: ["AV:N/PR:N/UI:N/"],
        1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {
        0: ["AC:L/AT:N/"],
        1: ["AC:H/AT:N/", "AC:L/AT:P/"],
    },
    "eq3": {
        0: {"0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"]},
        1: {"0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
            "1": ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                  "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                  "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"]},
        2: {"1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]},
    },
    "eq4": {
        0: ["SC:H/SI:S/SA:S/"],
        1: ["SC:H/SI:H/SA:H/"],
        2: ["SC:L/SI:L/SA:L/"],
    },
    "eq5": {
        0: ["E:A/"],
        1: ["E:P/"],
        2: ["E:U/"],
    },
}

# Níveis de severidade por métrica (cvss_score.js): distância ao vetor máximo.
_CVSS40_LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "E": {"U": 0.2, "P": 0.1, "A": 0.0},
}


def _cvss40_m(metrics: dict[str, str], metric: str) -> str:
    """Valor efetivo de uma métrica 4.0 (padrões X e métricas modificadas).

    Segue a função ``m()`` da calculadora de referência: E:X vira A, CR/IR/
    AR:X viram H, e uma métrica modificada (``M<metric>``) diferente de X
    substitui a base.
    """
    selected = metrics.get(metric, "X")
    if metric == "E" and selected == "X":
        return "A"
    if metric in ("CR", "IR", "AR") and selected == "X":
        return "H"
    modified = metrics.get("M" + metric)
    if modified is not None and modified != "X":
        return modified
    return selected


def _cvss40_macrovector(metrics: dict[str, str]) -> str:
    """Macrovetor EQ1-EQ6 de um vetor CVSS 4.0 (função ``macroVector`` oficial)."""
    av, pr, ui = _cvss40_m(metrics, "AV"), _cvss40_m(metrics, "PR"), _cvss40_m(metrics, "UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and not (av == "N" and pr == "N" and ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"
    eq2 = "0" if (_cvss40_m(metrics, "AC") == "L" and _cvss40_m(metrics, "AT") == "N") else "1"
    vc, vi, va = _cvss40_m(metrics, "VC"), _cvss40_m(metrics, "VI"), _cvss40_m(metrics, "VA")
    if vc == "H" and vi == "H":
        eq3 = 0
    elif not (vc == "H" and vi == "H") and (vc == "H" or vi == "H" or va == "H"):
        eq3 = 1
    else:
        eq3 = 2
    msi, msa = _cvss40_m(metrics, "MSI"), _cvss40_m(metrics, "MSA")
    sc, si, sa = _cvss40_m(metrics, "SC"), _cvss40_m(metrics, "SI"), _cvss40_m(metrics, "SA")
    if msi == "S" or msa == "S":
        eq4 = 0
    elif not (msi == "S" or msa == "S") and (sc == "H" or si == "H" or sa == "H"):
        eq4 = 1
    else:
        eq4 = 2
    e = _cvss40_m(metrics, "E")
    eq5 = "0" if e == "A" else ("1" if e == "P" else "2")
    cr, ir, ar = _cvss40_m(metrics, "CR"), _cvss40_m(metrics, "IR"), _cvss40_m(metrics, "AR")
    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        eq6 = 0
    else:
        eq6 = 1
    return eq1 + eq2 + str(eq3) + str(eq4) + eq5 + str(eq6)


def _cvss40_extract(metric: str, vector: str) -> str:
    """Extrai o valor de uma métrica de um vetor parcial ``"AV:N/PR:N/..."``."""
    start = vector.find(metric) + len(metric) + 1
    rest = vector[start:]
    end = rest.find("/")
    return rest if end < 0 else rest[:end]


def _cvss40_score(metrics: dict[str, str], macro: str) -> float:
    """Escore CVSS 4.0 por interpolação (função ``cvss_score`` oficial)."""
    if all(_cvss40_m(metrics, m) == "N" for m in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    value = _CVSS40_LOOKUP.get(macro)
    if value is None:
        raise ValidationError(f"no CVSS 4.0 lookup entry for macrovector {macro}")
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(c) for c in macro)
    nan = float("nan")

    def _lookup(key: str) -> float:
        return _CVSS40_LOOKUP.get(key, nan)

    eq1_next = _lookup(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    eq2_next = _lookup(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")
    if eq3 == 1 and eq6 == 1:
        eq3eq6_next = _lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    elif eq3 == 0 and eq6 == 1:
        eq3eq6_next = _lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    elif eq3 == 1 and eq6 == 0:
        eq3eq6_next = _lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    elif eq3 == 0 and eq6 == 0:
        left = _lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        right = _lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        if math.isnan(left) and math.isnan(right):
            eq3eq6_next = nan
        elif math.isnan(left):
            eq3eq6_next = right
        elif math.isnan(right):
            eq3eq6_next = left
        else:
            eq3eq6_next = max(left, right)
    else:
        eq3eq6_next = _lookup(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}")
    eq4_next = _lookup(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    eq5_next = _lookup(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    eq1_maxes = _CVSS40_MAX_COMPOSED["eq1"][eq1]
    eq2_maxes = _CVSS40_MAX_COMPOSED["eq2"][eq2]
    eq3eq6_maxes = _CVSS40_MAX_COMPOSED["eq3"][eq3][str(eq6)]
    eq4_maxes = _CVSS40_MAX_COMPOSED["eq4"][eq4]
    eq5_maxes = _CVSS40_MAX_COMPOSED["eq5"][eq5]
    max_vectors = [a + b + c + d + e
                   for a in eq1_maxes for b in eq2_maxes for c in eq3eq6_maxes
                   for d in eq4_maxes for e in eq5_maxes]
    distances: dict[str, float] = {m: 0.0 for m in _CVSS40_LEVELS}
    for max_vector in max_vectors:
        distances = {}
        valid = True
        for metric in ("AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA",
                       "SC", "SI", "SA", "CR", "IR", "AR"):
            actual = _cvss40_m(metrics, metric)
            top = _cvss40_extract(metric, max_vector)
            levels = _CVSS40_LEVELS[metric]
            if actual not in levels or top not in levels:
                valid = False
                break
            distances[metric] = levels[actual] - levels[top]
        if valid and not any(d < 0 for d in distances.values()):
            break
    dist_eq1 = distances.get("AV", 0.0) + distances.get("PR", 0.0) + distances.get("UI", 0.0)
    dist_eq2 = distances.get("AC", 0.0) + distances.get("AT", 0.0)
    dist_eq3eq6 = sum(distances.get(m, 0.0) for m in ("VC", "VI", "VA", "CR", "IR", "AR"))
    dist_eq4 = sum(distances.get(m, 0.0) for m in ("SC", "SI", "SA"))
    step = 0.1
    max_sev_eq1 = _CVSS40_MAX_SEVERITY["eq1"][eq1] * step
    max_sev_eq2 = _CVSS40_MAX_SEVERITY["eq2"][eq2] * step
    max_sev_eq3eq6 = _CVSS40_MAX_SEVERITY["eq3eq6"][eq3][eq6] * step
    max_sev_eq4 = _CVSS40_MAX_SEVERITY["eq4"][eq4] * step
    normalized = 0.0
    n_existing_lower = 0
    for available, dist, max_sev in (
            (value - eq1_next, dist_eq1, max_sev_eq1),
            (value - eq2_next, dist_eq2, max_sev_eq2),
            (value - eq3eq6_next, dist_eq3eq6, max_sev_eq3eq6),
            (value - eq4_next, dist_eq4, max_sev_eq4),
            (value - eq5_next, 0.0, 0.0)):
        if not math.isnan(available):
            n_existing_lower += 1
            if max_sev:
                normalized += available * (dist / max_sev)
    mean_distance = normalized / n_existing_lower if n_existing_lower else 0.0
    value = value - mean_distance
    value = max(0.0, min(10.0, value))
    return _round1(value)


def cvss40_calculate(vector: Any) -> dict[str, Any]:
    """Calcula o escore CVSS 4.0 a partir do vetor com macrovetor e severidade.

    Aceita o vetor string (``CVSS:4.0/...``) ou um dict de métricas. Usa o
    algoritmo oficial FIRST: macrovetor EQ1-EQ6, tabela de consulta e
    interpolação sobre a distância de severidade. Métricas opcionais
    ausentes valem X (pior caso para E/CR/IR/AR). Devolve ``score``,
    ``severity``, ``macrovector`` e o rótulo (CVSS-B, CVSS-BT, CVSS-BE ou
    CVSS-BTE).
    """
    version, metrics = _metrics_from(vector)
    if version is not None and version != "4.0":
        raise ValidationError(f"cvss40_calculate expects a CVSS 4.0 vector, got {version}")
    for metric, value in metrics.items():
        if metric not in _CVSS40_SCHEMA:
            raise ValidationError(f"unknown CVSS 4.0 metric: {metric}")
        if value not in _CVSS40_SCHEMA[metric]:
            raise ValidationError(f"invalid value {value!r} for metric {metric}")
    for metric in _CVSS40_BASE:
        if metric not in metrics:
            raise ValidationError(f"missing base metric: {metric}")
    full = {metric: metrics.get(metric, "X") for metric in _CVSS40_SCHEMA}
    macro = _cvss40_macrovector(full)
    score = _cvss40_score(full, macro)
    has_threat = metrics.get("E", "X") != "X"
    has_env = any(metrics.get(m, "X") != "X" for m in
                  ("CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI",
                   "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"))
    if has_threat and has_env:
        label = "CVSS-BTE"
    elif has_threat:
        label = "CVSS-BT"
    elif has_env:
        label = "CVSS-BE"
    else:
        label = "CVSS-B"
    canonical = "CVSS:4.0/" + "/".join(f"{m}:{metrics[m]}" for m in _CVSS40_BASE_ORDER)
    return {
        "version": "4.0", "score": score, "severity": _severity(score),
        "macrovector": macro, "label": label,
        "vector": canonical, "metrics": copy.deepcopy(metrics),
    }


# ---------------------------------------------------------------------------
# Interpretação e comparação de vetores
# ---------------------------------------------------------------------------

def cvss_vector_parse(vector: Any) -> dict[str, Any]:
    """Interpreta um vetor CVSS e valida cada métrica contra o esquema da versão.

    Aceita vetor string ou dict de métricas (com ``version`` opcional).
    Devolve ``version``, ``metrics``, ``valid``, ``errors`` (métricas
    inválidas ou ausentes) e ``unknown`` (métricas fora do esquema).
    """
    if isinstance(vector, str):
        try:
            version, metrics = _parse_vector_string(vector)
        except ValidationError as exc:
            return {"version": None, "metrics": {}, "valid": False,
                    "errors": [str(exc)], "unknown": []}
    elif isinstance(vector, dict):
        version, metrics = _metrics_from(vector)
    else:
        raise ValidationError("vector must be a CVSS vector string or a dict of metrics")
    if version is None:
        version = "3.1" if set(metrics) & {"S", "C", "I", "A"} else "4.0"
    if version in ("3.0", "3.1"):
        schema, base = _CVSS31_SCHEMA, _CVSS31_BASE
    elif version == "4.0":
        schema, base = _CVSS40_SCHEMA, _CVSS40_BASE
    else:
        return {"version": version, "metrics": metrics, "valid": False,
                "errors": [f"unsupported CVSS version: {version}"], "unknown": []}
    errors: list[str] = []
    unknown: list[str] = []
    for metric, value in metrics.items():
        if metric not in schema:
            unknown.append(metric)
        elif value not in schema[metric]:
            errors.append(f"invalid value {value!r} for metric {metric}")
    for metric in base:
        if metric not in metrics:
            errors.append(f"missing base metric: {metric}")
    return {"version": version, "metrics": copy.deepcopy(metrics),
            "valid": not errors and not unknown, "errors": errors, "unknown": unknown}


def cvss_vector_compare(vector_a: Any, vector_b: Any) -> dict[str, Any]:
    """Compara dois vetores CVSS e aponta as métricas que divergem.

    Devolve as métricas divergentes (com os dois valores), as adicionadas e
    removidas, os escores de cada vetor (base 3.1 ou 4.0 conforme a versão)
    e a diferença de escore.
    """
    parsed_a = cvss_vector_parse(vector_a)
    parsed_b = cvss_vector_parse(vector_b)
    if not parsed_a["valid"]:
        raise ValidationError(f"vector A is invalid: {parsed_a['errors']}")
    if not parsed_b["valid"]:
        raise ValidationError(f"vector B is invalid: {parsed_b['errors']}")
    metrics_a, metrics_b = parsed_a["metrics"], parsed_b["metrics"]
    differing: dict[str, dict[str, str]] = {}
    for metric in sorted(set(metrics_a) | set(metrics_b)):
        if metrics_a.get(metric) != metrics_b.get(metric):
            differing[metric] = {"a": metrics_a.get(metric, ""),
                                 "b": metrics_b.get(metric, "")}
    added = sorted(set(metrics_b) - set(metrics_a))
    removed = sorted(set(metrics_a) - set(metrics_b))

    def _score(parsed: dict[str, Any]) -> float:
        if parsed["version"] == "4.0":
            return cvss40_calculate(parsed["metrics"])["score"]
        return cvss31_calculate(parsed["metrics"])["base_score"]

    score_a, score_b = _score(parsed_a), _score(parsed_b)
    return {
        "version_a": parsed_a["version"], "version_b": parsed_b["version"],
        "same_version": parsed_a["version"] == parsed_b["version"],
        "differing": differing, "differing_count": len(differing),
        "added": added, "removed": removed,
        "score_a": score_a, "score_b": score_b,
        "score_delta": round(score_b - score_a, 2),
        "severity_a": _severity(score_a), "severity_b": _severity(score_b),
    }


# ---------------------------------------------------------------------------
# CPE 2.3
# ---------------------------------------------------------------------------

_CPE_PARTS = {"a": "application", "o": "operating-system", "h": "hardware"}

_CPE_COMPONENTS = ["part", "vendor", "product", "version", "update", "edition",
                   "language", "sw_edition", "target_sw", "target_hw", "other"]


def _cpe_parse(cpe: str) -> dict[str, str]:
    """Interpreta um CPE 2.3 (``cpe:2.3:part:vendor:...``) em componentes."""
    text = cpe.strip()
    if not text.lower().startswith("cpe:2.3:"):
        raise ValidationError("CPE must start with 'cpe:2.3:'")
    parts = text[8:].split(":")
    if len(parts) > len(_CPE_COMPONENTS):
        raise ValidationError("CPE has too many components")
    if not parts or parts[0] not in _CPE_PARTS:
        raise ValidationError(f"invalid CPE part: {parts[0] if parts else ''!r}")
    components = dict(zip(_CPE_COMPONENTS, parts))
    for name in _CPE_COMPONENTS:
        components.setdefault(name, "*")
    return components


def _cpe_component_match(pattern: str, value: str) -> bool:
    """Casa um componente CPE com curingas ``*`` (qualquer sequência) e ``?``."""
    if pattern in ("*", ""):
        return True
    if pattern == "-":
        return value in ("-", "")
    regex = ""
    for char in pattern:
        if char == "*":
            regex += ".*"
        elif char == "?":
            regex += "."
        else:
            regex += re.escape(char)
    return re.fullmatch(regex, value, re.IGNORECASE) is not None


def _version_key(version: str) -> list[Any]:
    """Chave de comparação de versão: segmentos numéricos como int."""
    key: list[Any] = []
    for segment in re.split(r"[.\-+_]", version):
        if not segment:
            continue
        key.append((0, int(segment), "") if segment.isdigit() else (1, 0, segment.lower()))
    return key


def _version_compare(left: str, right: str) -> int:
    """Compara duas versões (-1, 0 ou 1)."""
    key_left, key_right = _version_key(left), _version_key(right)
    for a, b in zip(key_left, key_right):
        if a != b:
            return -1 if a < b else 1
    if len(key_left) == len(key_right):
        return 0
    return -1 if len(key_left) < len(key_right) else 1


def cpe_match_product(cpe: Any, product: Any) -> dict[str, Any]:
    """Verifica se um CPE corresponde a um produto e versão do inventário.

    ``cpe`` é a string CPE 2.3 (com ``*`` como curinga) e ``product`` é o
    dict do inventário (``vendor``, ``product``, ``version`` opcional e
    demais componentes). Devolve ``match`` e os componentes comparados.
    """
    if not isinstance(cpe, str) or not cpe.strip():
        raise ValidationError("cpe must be a non-empty string")
    components = _cpe_parse(cpe)
    if not isinstance(product, dict):
        raise ValidationError("product must be a dict")
    checked: dict[str, dict[str, Any]] = {}
    match = True
    for name in ("part", "vendor", "product", "version", "update", "edition",
                 "language", "sw_edition", "target_sw", "target_hw", "other"):
        pattern = components[name]
        value = str(product.get(name, "")).strip()
        if name == "part":
            value = product.get("part", "")
            value = str(value).strip().lower() or ("a" if not value else value)
            component_match = _cpe_component_match(pattern, value)
        elif name in ("vendor", "product"):
            if not value:
                raise ValidationError(f"product must have a '{name}'")
            component_match = _cpe_component_match(pattern, value)
        elif pattern in ("*", "-") or not value:
            component_match = _cpe_component_match(pattern, value)
        else:
            component_match = _cpe_component_match(pattern, value)
        checked[name] = {"pattern": pattern, "value": value, "match": component_match}
        if not component_match:
            match = False
    return {"match": match, "cpe": cpe.strip(), "checked": checked,
            "product": str(product.get("product", ""))}


def cpe_version_range_match(cpe_range: Any, version: Any) -> dict[str, Any]:
    """Verifica se uma versão está dentro do intervalo afetado de um CPE.

    ``cpe_range`` traz ``cpe`` e os limites ``version_start_including`` /
    ``version_start_excluding`` / ``version_end_including`` /
    ``version_end_excluding``. ``version`` é a versão instalada. Devolve
    ``match`` e o limite que decidiu o resultado.
    """
    data = _require_mapping(cpe_range, "cpe_range")
    cpe = data.get("cpe")
    if not isinstance(cpe, str) or not cpe.strip():
        raise ValidationError("cpe_range must have a 'cpe'")
    _cpe_parse(cpe)
    if not isinstance(version, str) or not version.strip():
        raise ValidationError("version must be a non-empty string")
    version = version.strip()
    start_incl = data.get("version_start_including")
    start_excl = data.get("version_start_excluding")
    end_incl = data.get("version_end_including")
    end_excl = data.get("version_end_excluding")
    if start_incl is not None and start_excl is not None:
        raise ValidationError("only one of version_start_including/excluding is allowed")
    if end_incl is not None and end_excl is not None:
        raise ValidationError("only one of version_end_including/excluding is allowed")
    if start_incl is not None and _version_compare(version, str(start_incl)) < 0:
        return {"match": False, "version": version, "cpe": cpe,
                "decided_by": "version_start_including"}
    if start_excl is not None and _version_compare(version, str(start_excl)) <= 0:
        return {"match": False, "version": version, "cpe": cpe,
                "decided_by": "version_start_excluding"}
    if end_incl is not None and _version_compare(version, str(end_incl)) > 0:
        return {"match": False, "version": version, "cpe": cpe,
                "decided_by": "version_end_including"}
    if end_excl is not None and _version_compare(version, str(end_excl)) >= 0:
        return {"match": False, "version": version, "cpe": cpe,
                "decided_by": "version_end_excluding"}
    return {"match": True, "version": version, "cpe": cpe, "decided_by": "within_range"}


def cve_cvss_discrepancy(records: Any, *, threshold: float = 1.0) -> dict[str, Any]:
    """Detecta divergências de escore CVSS entre NVD e atribuidor para a mesma CVE.

    ``records`` é a lista de ``{"cve": "CVE-...", "source": "NVD", "score": 9.8}``
    (ou um dict ``{cve: {fonte: escore}}``). Devolve por CVE os escores por
    fonte, a maior diferença e se há divergência (>= ``threshold``).
    """
    if isinstance(records, dict):
        grouped: dict[str, dict[str, float]] = {}
        for cve, scores in records.items():
            if not isinstance(scores, dict):
                raise ValidationError("scores per CVE must be a dict")
            grouped[str(cve).strip().upper()] = {str(k): float(v) for k, v in scores.items()}
    else:
        record_list = _require_list(records, "records")
        grouped = {}
        for record in record_list:
            if not isinstance(record, dict):
                raise ValidationError("records must be dicts")
            cve = str(record.get("cve", "")).strip().upper()
            source = str(record.get("source", "")).strip()
            if not _CVE_RE.match(cve):
                raise ValidationError(f"invalid CVE id: {cve!r}")
            if not source:
                raise ValidationError("record must have a 'source'")
            score = record.get("score")
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
                raise ValidationError(f"score must be 0-10 for {cve}")
            grouped.setdefault(cve, {})[source] = float(score)
    if not 0 <= threshold <= 10:
        raise ValidationError("threshold must be between 0 and 10")
    results: dict[str, dict[str, Any]] = {}
    for cve in sorted(grouped):
        scores = grouped[cve]
        values = list(scores.values())
        delta = round(max(values) - min(values), 2) if values else 0.0
        results[cve] = {
            "scores": scores, "max": max(values) if values else None,
            "min": min(values) if values else None, "delta": delta,
            "discrepancy": delta >= threshold,
            "severity_by_source": {s: _severity(v) for s, v in scores.items()},
        }
    flagged = [cve for cve, r in results.items() if r["discrepancy"]]
    return {"cves": results, "discrepant": sorted(flagged),
            "discrepant_count": len(flagged), "total": len(results),
            "threshold": threshold}
