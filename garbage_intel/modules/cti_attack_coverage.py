"""Cobertura ATT&CK e ATT&CK Navigator (grupo F, lote F04) — candidatas.

Camadas ATT&CK Navigator a partir da cobertura de detecção local, matriz de
calor por tática/técnica, lacunas de detecção ordenadas por risco, mapeamento
de técnicas a tipos de ativo e a controles, maturidade de detecção por
técnica e cobertura de regras Sigma (logsources e técnicas ATT&CK).

Tudo aqui é offline e só biblioteca padrão: a cobertura, as regras Sigma e
os inventários entram como dicts/listas já fornecidos pelo operador; nenhuma
função faz requisição de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com metadados de detecção e
inventário fornecidos pelo operador. Não resolve pessoas, não busca dados
pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "attack_navigator_layer_build",
    "attack_navigator_layer_diff",
    "attack_coverage_heatmap",
    "attack_detection_gap",
    "attack_asset_mapping",
    "attack_control_mapping",
    "attack_detection_maturity_score",
    "sigma_logsource_coverage",
    "sigma_attack_coverage_map",
]

_MAX_ITEMS = 10_000

# Táticas enterprise ATT&CK na ordem canônica do Navigator.
TACTICS = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion",
    "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
]

# Peso de risco por tática (0-100) usado quando a técnica não traz risco explícito.
_TACTIC_RISK = {
    "initial-access": 85, "privilege-escalation": 90, "credential-access": 90,
    "defense-evasion": 80, "persistence": 80, "execution": 75,
    "lateral-movement": 85, "command-and-control": 75, "exfiltration": 80,
    "impact": 95, "collection": 70, "discovery": 55,
    "reconnaissance": 40, "resource-development": 35,
}

# Tipos de ativo típicos por tática (filtrados pelos tipos presentes no ambiente).
_TACTIC_ASSETS = {
    "reconnaissance": ["network", "web", "dns"],
    "resource-development": ["web", "cloud"],
    "initial-access": ["email", "web", "endpoint", "network"],
    "execution": ["endpoint", "server"],
    "persistence": ["endpoint", "server", "identity"],
    "privilege-escalation": ["endpoint", "server", "identity"],
    "defense-evasion": ["endpoint", "server"],
    "credential-access": ["identity", "endpoint", "database"],
    "discovery": ["endpoint", "server", "network"],
    "lateral-movement": ["network", "endpoint", "server"],
    "collection": ["endpoint", "database", "email"],
    "command-and-control": ["network", "endpoint"],
    "exfiltration": ["network", "endpoint", "cloud"],
    "impact": ["endpoint", "server", "database", "ot"],
}

# Controles típicos por tática (usados quando o controle não declara técnicas).
_TACTIC_CONTROLS = {
    "reconnaissance": ["perimeter-monitoring", "threat-intel"],
    "resource-development": ["threat-intel", "brand-monitoring"],
    "initial-access": ["email-filtering", "web-filtering", "patch-management"],
    "execution": ["edr", "application-allowlisting", "script-blocking"],
    "persistence": ["edr", "startup-monitoring", "change-management"],
    "privilege-escalation": ["pam", "least-privilege", "edr"],
    "defense-evasion": ["edr", "siem-correlation", "integrity-monitoring"],
    "credential-access": ["mfa", "pam", "credential-guard", "password-policy"],
    "discovery": ["edr", "network-segmentation", "log-monitoring"],
    "lateral-movement": ["network-segmentation", "edr", "jump-host"],
    "collection": ["dlp", "edr", "database-monitoring"],
    "command-and-control": ["proxy-filtering", "dns-filtering", "network-monitoring"],
    "exfiltration": ["dlp", "proxy-filtering", "egress-monitoring"],
    "impact": ["backup", "edr", "ot-monitoring"],
}

_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)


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
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"too many {name}: max {_MAX_ITEMS}")
    return copy.deepcopy(value)


def _technique_id(entry: Any) -> str:
    """Extrai e normaliza o id da técnica (``T1059`` ou ``T1059.001``)."""
    if not isinstance(entry, dict):
        raise ValidationError("technique entries must be dicts")
    raw = entry.get("technique_id") or entry.get("techniqueID") or entry.get("id") or ""
    tid = str(raw).strip().upper()
    if not _TECHNIQUE_RE.match(tid):
        raise ValidationError(f"invalid technique id: {raw!r}")
    return tid


def _score(entry: dict[str, Any]) -> float:
    """Escore de cobertura 0-100 de uma entrada (``score`` 0-100 ou ``coverage`` 0-1)."""
    if "score" in entry and entry["score"] is not None:
        value = entry["score"]
    elif "coverage" in entry and entry["coverage"] is not None:
        value = float(entry["coverage"]) * 100.0
    else:
        value = 0.0
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError("score/coverage must be a number")
    if not 0 <= float(value) <= 100:
        raise ValidationError("score must be between 0 and 100")
    return float(value)


def _score_color(score: float) -> str:
    """Cor do Navigator para um escore (vermelho -> amarelo -> verde)."""
    if score < 20:
        return "#d73027"
    if score < 40:
        return "#fc8d59"
    if score < 60:
        return "#fee08b"
    if score < 80:
        return "#d9ef8b"
    return "#91cf60"


def _parse_time(value: Any) -> datetime | None:
    """Interpreta um timestamp ISO 8601 (com Z) ou devolve None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def attack_navigator_layer_build(coverage: Any, *, name: str = "Cobertura de detecção",
                                 domain: str = "enterprise-attack",
                                 description: str | None = None) -> dict[str, Any]:
    """Gera uma camada ATT&CK Navigator a partir da cobertura de detecção local.

    ``coverage`` é a lista de técnicas com ``technique_id``, ``tactic``,
    ``score`` (0-100) ou ``coverage`` (0-1), ``comment`` opcional e
    ``enabled`` opcional. Devolve a camada no formato JSON do Navigator
    (versão 4.5), com gradiente 0-100 e cor por técnica conforme o escore.
    """
    items = _require_list(coverage, "coverage")
    if domain not in ("enterprise-attack", "mobile-attack", "ics-attack"):
        raise ValidationError("domain must be enterprise-attack, mobile-attack or ics-attack")
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name must be a non-empty string")
    techniques: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for entry in items:
        tid = _technique_id(entry)
        tactic = str(entry.get("tactic", "")).strip().lower().replace(" ", "-")
        if tactic and tactic not in TACTICS:
            raise ValidationError(f"unknown tactic: {tactic}")
        key = (tid, tactic)
        if key in seen:
            raise ValidationError(f"duplicate technique entry: {tid} ({tactic})")
        seen.add(key)
        score = _score(entry)
        techniques.append({
            "techniqueID": tid,
            "tactic": tactic or None,
            "score": score,
            "color": _score_color(score),
            "comment": str(entry.get("comment", "")),
            "enabled": bool(entry.get("enabled", True)),
            "metadata": [],
            "showSubtechniques": False,
        })
    techniques.sort(key=lambda t: (t["tactic"] or "", t["techniqueID"]))
    layer = {
        "name": name,
        "versions": {"attack": "16", "navigator": "5.0.0", "layer": "4.5"},
        "domain": domain,
        "description": description or f"Cobertura de detecção local: {len(techniques)} técnicas avaliadas.",
        "filters": {"platforms": ["Windows", "Linux", "macOS"]},
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "average",
                   "showID": False, "showName": True, "showAggregateScores": False,
                   "countUnscored": False},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ff6666", "#ffe766", "#8ec843"],
                     "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Sem cobertura", "color": "#d73027"},
            {"label": "Cobertura parcial", "color": "#fee08b"},
            {"label": "Cobertura alta", "color": "#91cf60"},
        ],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }
    return layer


def attack_navigator_layer_diff(layer_a: Any, layer_b: Any) -> dict[str, Any]:
    """Compara duas camadas Navigator e mostra ganhos e perdas de cobertura.

    ``layer_a`` é a camada antiga e ``layer_b`` a nova. Devolve ``gains``
    (técnicas que subiram de escore), ``losses`` (que caíram), ``added``,
    ``removed``, ``unchanged`` e um ``summary`` com contagens e variação
    média de escore.
    """
    def _scores(layer: Any) -> dict[tuple[str, str], float]:
        data = _require_mapping(layer, "layer")
        techniques = data.get("techniques", [])
        if not isinstance(techniques, list):
            raise ValidationError("layer 'techniques' must be a list")
        out: dict[tuple[str, str], float] = {}
        for entry in techniques:
            tid = _technique_id(entry)
            tactic = str(entry.get("tactic", "")).strip().lower()
            out[(tid, tactic)] = _score(entry)
        return out

    old = _scores(layer_a)
    new = _scores(layer_b)
    gains, losses, unchanged, changed = [], [], [], []
    for key in sorted(set(old) | set(new)):
        tid, tactic = key
        if key not in old:
            changed.append({"technique_id": tid, "tactic": tactic, "old_score": None,
                            "new_score": new[key], "delta": None, "change": "added"})
        elif key not in new:
            changed.append({"technique_id": tid, "tactic": tactic, "old_score": old[key],
                            "new_score": None, "delta": None, "change": "removed"})
        else:
            delta = round(new[key] - old[key], 2)
            record = {"technique_id": tid, "tactic": tactic, "old_score": old[key],
                      "new_score": new[key], "delta": delta}
            if delta > 0:
                gains.append(record)
            elif delta < 0:
                losses.append(record)
            else:
                unchanged.append(record)
    deltas = [c["delta"] for c in gains + losses if c["delta"] is not None]
    summary = {
        "gains": len(gains), "losses": len(losses),
        "added": sum(1 for c in changed if c["change"] == "added"),
        "removed": sum(1 for c in changed if c["change"] == "removed"),
        "unchanged": len(unchanged),
        "mean_delta": round(sum(deltas) / len(deltas), 2) if deltas else 0.0,
        "net_delta": round(sum(deltas), 2),
    }
    return {"gains": gains, "losses": losses, "added": [c for c in changed if c["change"] == "added"],
            "removed": [c for c in changed if c["change"] == "removed"],
            "unchanged": unchanged, "summary": summary}


def attack_coverage_heatmap(coverage: Any, tactics: Any = None) -> dict[str, Any]:
    """Gera matriz de calor de cobertura por tática e técnica para relatório.

    Devolve ``matrix`` (tática -> técnica -> escore), ``coverage_by_tactic``
    (média por tática), ``overall`` (média geral) e as listas de táticas e
    técnicas presentes. ``tactics`` opcional restringe/ordena as táticas.
    """
    items = _require_list(coverage, "coverage")
    if tactics is None:
        wanted = list(TACTICS)
    else:
        if isinstance(tactics, str):
            wanted = [tactics]
        elif isinstance(tactics, (list, tuple)):
            wanted = [str(t).strip().lower().replace(" ", "-") for t in tactics]
        else:
            raise ValidationError("tactics must be a string or a list")
        for tactic in wanted:
            if tactic not in TACTICS:
                raise ValidationError(f"unknown tactic: {tactic}")
    matrix: dict[str, dict[str, float]] = {t: {} for t in wanted}
    for entry in items:
        tid = _technique_id(entry)
        tactic = str(entry.get("tactic", "")).strip().lower().replace(" ", "-")
        if not tactic:
            raise ValidationError(f"technique {tid} has no tactic")
        if tactic not in TACTICS:
            raise ValidationError(f"unknown tactic: {tactic}")
        matrix.setdefault(tactic, {})[tid] = _score(entry)
    coverage_by_tactic = {}
    for tactic in wanted:
        scores = list(matrix.get(tactic, {}).values())
        coverage_by_tactic[tactic] = round(sum(scores) / len(scores), 2) if scores else None
    all_scores = [s for row in matrix.values() for s in row.values()]
    return {
        "tactics": [t for t in wanted if matrix.get(t)],
        "techniques": sorted({tid for row in matrix.values() for tid in row}),
        "matrix": matrix,
        "coverage_by_tactic": coverage_by_tactic,
        "overall": round(sum(all_scores) / len(all_scores), 2) if all_scores else 0.0,
        "technique_count": len(all_scores),
    }


def attack_detection_gap(techniques: Any, *, min_detections: int = 1) -> list[dict[str, Any]]:
    """Identifica técnicas sem nenhuma detecção local e ordena por risco.

    ``techniques`` traz ``technique_id``, ``tactic``, ``name`` e contagem de
    detecções (``detections`` ou ``rules``). Sem contagem explícita a técnica
    conta como sem detecção. O risco usa o campo ``risk`` (0-100) quando
    presente, senão o peso da tática. Devolve as lacunas ordenadas por risco.
    """
    items = _require_list(techniques, "techniques")
    if not isinstance(min_detections, int) or isinstance(min_detections, bool) or min_detections < 1:
        raise ValidationError("min_detections must be a positive integer")
    gaps: list[dict[str, Any]] = []
    for entry in items:
        tid = _technique_id(entry)
        tactic = str(entry.get("tactic", "")).strip().lower().replace(" ", "-")
        if tactic and tactic not in TACTICS:
            raise ValidationError(f"unknown tactic: {tactic}")
        detections = entry.get("detections", entry.get("rules", entry.get("detection_count", 0)))
        if detections is None:
            detections = 0
        if isinstance(detections, bool) or not isinstance(detections, (int, float)):
            raise ValidationError(f"detections must be a number for {tid}")
        if detections >= min_detections:
            continue
        risk = entry.get("risk", entry.get("risk_score"))
        if risk is None:
            risk = _TACTIC_RISK.get(tactic, 50)
        if isinstance(risk, bool) or not isinstance(risk, (int, float)) or not 0 <= risk <= 100:
            raise ValidationError(f"risk must be 0-100 for {tid}")
        gaps.append({
            "technique_id": tid, "tactic": tactic,
            "name": str(entry.get("name", "")),
            "detections": detections, "risk": float(risk),
            "reason": "sem detecção local" if detections == 0 else f"abaixo do mínimo ({min_detections})",
        })
    gaps.sort(key=lambda g: (-g["risk"], g["technique_id"]))
    return gaps


def attack_asset_mapping(techniques: Any, assets: Any) -> dict[str, Any]:
    """Mapeia técnicas ATT&CK aos tipos de ativo do ambiente analisado.

    ``techniques`` traz ``technique_id`` e ``tactic`` (ou ``asset_types``
    explícitos por técnica). ``assets`` é a lista de ativos do ambiente
    (``{"type": "endpoint", ...}``). Devolve por técnica os tipos de ativo
    relevantes presentes no ambiente e as técnicas sem ativo correspondente.
    """
    items = _require_list(techniques, "techniques")
    asset_list = _require_list(assets, "assets")
    available: set[str] = set()
    for asset in asset_list:
        if not isinstance(asset, dict):
            raise ValidationError("assets must be dicts")
        atype = str(asset.get("type", "")).strip().lower()
        if atype:
            available.add(atype)
    mapping: dict[str, list[str]] = {}
    unmapped: list[str] = []
    for entry in items:
        tid = _technique_id(entry)
        explicit = entry.get("asset_types")
        if explicit is not None:
            if not isinstance(explicit, (list, tuple)):
                raise ValidationError(f"asset_types must be a list for {tid}")
            types = [str(t).strip().lower() for t in explicit]
        else:
            tactic = str(entry.get("tactic", "")).strip().lower().replace(" ", "-")
            if tactic and tactic not in TACTICS:
                raise ValidationError(f"unknown tactic: {tactic}")
            types = list(_TACTIC_ASSETS.get(tactic, []))
        present = sorted({t for t in types if t in available})
        mapping[tid] = present
        if not present:
            unmapped.append(tid)
    return {"mapping": mapping, "unmapped": sorted(unmapped),
            "asset_types": sorted(available),
            "technique_count": len(mapping)}


def attack_control_mapping(techniques: Any, controls: Any) -> dict[str, Any]:
    """Mapeia técnicas ATT&CK a controles de segurança existentes no ambiente.

    ``controls`` é a lista de controles (``{"id": ..., "name": ...}``) que pode
    declarar ``techniques`` (ids) ou ``tactics`` cobertas. Técnicas sem
    controle declarado caem nos controles típicos da tática, marcados como
    ``suggested``. Devolve por técnica os controles e as técnicas descobertas.
    """
    items = _require_list(techniques, "techniques")
    control_list = _require_list(controls, "controls")
    by_technique: dict[str, list[dict[str, Any]]] = {}
    by_tactic: dict[str, list[dict[str, Any]]] = {}
    for control in control_list:
        if not isinstance(control, dict):
            raise ValidationError("controls must be dicts")
        cid = str(control.get("id") or control.get("name") or "").strip()
        if not cid:
            raise ValidationError("control must have an 'id' or 'name'")
        record = {"id": cid, "name": str(control.get("name", cid))}
        for tid in control.get("techniques", []) or []:
            by_technique.setdefault(str(tid).strip().upper(), []).append(record)
        for tactic in control.get("tactics", []) or []:
            by_tactic.setdefault(str(tactic).strip().lower().replace(" ", "-"), []).append(record)
    mapping: dict[str, list[dict[str, Any]]] = {}
    uncovered: list[str] = []
    for entry in items:
        tid = _technique_id(entry)
        tactic = str(entry.get("tactic", "")).strip().lower().replace(" ", "-")
        if tactic and tactic not in TACTICS:
            raise ValidationError(f"unknown tactic: {tactic}")
        found = list(by_technique.get(tid, []))
        if found:
            mapping[tid] = [{"id": c["id"], "name": c["name"], "source": "declared"} for c in found]
            continue
        tactic_controls = by_tactic.get(tactic, [])
        if tactic_controls:
            mapping[tid] = [{"id": c["id"], "name": c["name"], "source": "tactic"} for c in tactic_controls]
            continue
        suggested = _TACTIC_CONTROLS.get(tactic, [])
        if suggested:
            mapping[tid] = [{"id": s, "name": s, "source": "suggested"} for s in suggested]
        else:
            mapping[tid] = []
            uncovered.append(tid)
    return {"mapping": mapping, "uncovered": sorted(uncovered),
            "technique_count": len(mapping)}


_MATURITY_LEVELS = ["inicial", "básico", "definido", "gerenciado", "otimizado"]


def attack_detection_maturity_score(techniques: Any, *, as_of: str | None = None) -> dict[str, Any]:
    """Avalia a maturidade de detecção por técnica com base em regras e testes.

    Escore 0-5 por técnica: +1 por ter regras, +1 por ter sido testada, +1
    por taxa de acerto dos testes >= 0.8, +1 por cobertura >= 80 e +1 por
    teste recente (<= 90 dias). ``as_of`` é a data de referência ISO 8601
    (padrão: hoje, UTC). Devolve o escore por técnica e a média geral.
    """
    items = _require_list(techniques, "techniques")
    reference = _parse_time(as_of) if as_of else datetime.now(timezone.utc)
    if as_of and reference is None:
        raise ValidationError("as_of must be an ISO 8601 timestamp")
    results: dict[str, dict[str, Any]] = {}
    for entry in items:
        tid = _technique_id(entry)
        rules = entry.get("rules", entry.get("detections", 0)) or 0
        if isinstance(rules, bool) or not isinstance(rules, (int, float)):
            raise ValidationError(f"rules must be a number for {tid}")
        tested = bool(entry.get("tested", entry.get("test_count", 0)))
        test_count = entry.get("test_count", 0) or 0
        passed = entry.get("test_passed", 0) or 0
        if isinstance(test_count, bool) or not isinstance(test_count, (int, float)):
            raise ValidationError(f"test_count must be a number for {tid}")
        pass_rate = (passed / test_count) if test_count else None
        coverage = _score(entry) if ("score" in entry or "coverage" in entry) else None
        last_tested = _parse_time(entry.get("last_tested"))
        recent = last_tested is not None and (reference - last_tested).days <= 90
        score = 0
        if rules > 0:
            score += 1
        if tested:
            score += 1
        if pass_rate is not None and pass_rate >= 0.8:
            score += 1
        if coverage is not None and coverage >= 80:
            score += 1
        if recent:
            score += 1
        level = _MATURITY_LEVELS[min(score, 5) - 1] if score >= 1 else "inicial"
        results[tid] = {
            "score": score, "level": level,
            "rules": rules, "tested": tested,
            "pass_rate": round(pass_rate, 2) if pass_rate is not None else None,
            "coverage": coverage, "recent_test": recent,
        }
    scores = [r["score"] for r in results.values()]
    return {
        "techniques": results,
        "average": round(sum(scores) / len(scores), 2) if scores else 0.0,
        "distribution": dict(Counter(r["level"] for r in results.values())),
        "technique_count": len(results),
    }


def _logsource_key(source: Any) -> tuple[str, str, str]:
    """Normaliza um logsource em (product, service, category) minúsculos."""
    if isinstance(source, str):
        parts = [p.strip().lower() for p in re.split(r"[:/]", source)]
        product = parts[0] if parts else ""
        service = parts[1] if len(parts) > 1 else ""
        return product, service, ""
    if isinstance(source, dict):
        logsource = source.get("logsource", source)
        if not isinstance(logsource, dict):
            logsource = {}
        return (str(logsource.get("product", "")).strip().lower(),
                str(logsource.get("service", "")).strip().lower(),
                str(logsource.get("category", "")).strip().lower())
    raise ValidationError("logsource must be a string or a dict")


def _logsource_match(rule_key: tuple[str, str, str], available: set[tuple[str, str, str]]) -> bool:
    """Casa um logsource de regra com as fontes disponíveis.

    Casa por produto+serviço, produto+categoria, ou só produto quando a
    regra não declara serviço/categoria.
    """
    product, service, category = rule_key
    if not product:
        return False
    for a_product, a_service, a_category in available:
        if a_product != product:
            continue
        if service and a_service and service == a_service:
            return True
        if category and a_category and category == a_category:
            return True
        if not service and not category:
            return True
        if not a_service and not a_category:
            return True
    return False


def sigma_logsource_coverage(rules: Any, available_sources: Any) -> dict[str, Any]:
    """Mede a cobertura de logsources Sigma frente às fontes de log disponíveis.

    ``rules`` traz regras Sigma (dicts com ``logsource``). ``available_sources``
    traz as fontes do ambiente (dicts ou strings ``"produto/serviço"``).
    Devolve regras cobertas/descobertas, percentual e o detalhamento por
    produto.
    """
    rule_list = _require_list(rules, "rules")
    source_list = _require_list(available_sources, "available_sources")
    available = {_logsource_key(s) for s in source_list}
    covered: list[str] = []
    uncovered: list[dict[str, Any]] = []
    by_product: dict[str, dict[str, int]] = {}
    for rule in rule_list:
        if not isinstance(rule, dict):
            raise ValidationError("rules must be dicts")
        rid = str(rule.get("id") or rule.get("title") or "").strip()
        if not rid:
            raise ValidationError("rule must have an 'id' or 'title'")
        key = _logsource_key(rule)
        entry = by_product.setdefault(key[0] or "unknown", {"total": 0, "covered": 0})
        entry["total"] += 1
        if _logsource_match(key, available):
            covered.append(rid)
            entry["covered"] += 1
        else:
            uncovered.append({"id": rid, "logsource": {"product": key[0], "service": key[1],
                                                       "category": key[2]}})
    total = len(rule_list)
    return {
        "covered": covered, "uncovered": uncovered,
        "coverage_pct": round(100.0 * len(covered) / total, 2) if total else 0.0,
        "total": total, "covered_count": len(covered),
        "by_product": by_product,
    }


_ATTACK_TAG_RE = re.compile(r"^attack\.t(\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def sigma_attack_coverage_map(rules: Any, techniques: Any = None) -> dict[str, Any]:
    """Mapeia regras Sigma locais a técnicas ATT&CK e mostra lacunas.

    Extrai técnicas das tags ``attack.t1059.001`` das regras. ``techniques``
    opcional é a lista de técnicas esperadas (para calcular as descobertas).
    Devolve o mapa técnica -> regras, regras sem técnica e o percentual.
    """
    rule_list = _require_list(rules, "rules")
    mapping: dict[str, list[str]] = {}
    without_technique: list[str] = []
    for rule in rule_list:
        if not isinstance(rule, dict):
            raise ValidationError("rules must be dicts")
        rid = str(rule.get("id") or rule.get("title") or "").strip()
        if not rid:
            raise ValidationError("rule must have an 'id' or 'title'")
        tags = rule.get("tags", []) or []
        if isinstance(tags, str):
            tags = [tags]
        if not isinstance(tags, (list, tuple)):
            raise ValidationError(f"tags must be a list for rule {rid}")
        found: set[str] = set()
        for tag in tags:
            match = _ATTACK_TAG_RE.match(str(tag).strip())
            if match:
                found.add("T" + match.group(1).upper())
        if not found:
            without_technique.append(rid)
        for tid in found:
            mapping.setdefault(tid, []).append(rid)
    result: dict[str, Any] = {
        "mapping": {tid: sorted(rids) for tid, rids in sorted(mapping.items())},
        "rules_without_technique": sorted(without_technique),
        "techniques_covered": len(mapping),
        "total_rules": len(rule_list),
    }
    if techniques is not None:
        expected = _require_list(techniques, "techniques")
        expected_ids = set()
        for entry in expected:
            if isinstance(entry, str):
                expected_ids.add(entry.strip().upper())
            else:
                expected_ids.add(_technique_id(entry))
        uncovered = sorted(expected_ids - set(mapping))
        result["expected_techniques"] = len(expected_ids)
        result["uncovered_techniques"] = uncovered
        result["coverage_pct"] = round(
            100.0 * (len(expected_ids) - len(uncovered)) / len(expected_ids), 2) if expected_ids else 0.0
    return result
