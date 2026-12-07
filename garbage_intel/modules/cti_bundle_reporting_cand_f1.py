"""Relatórios de bundles CTI: linha do tempo MISP, distribuição e modelos.

Funções puras e offline para relatórios sobre eventos MISP e bundles
CTI: linha do tempo por data de atributo e sighting, verificação de
distribuição para compartilhamento, revisão de propostas de alteração e
preenchimento de modelos de relatório CTI. Os dados entram como dicts já
fornecidos pelo operador; nenhuma função acessa a rede.

Limitação LGPD: os relatórios tratam apenas objetos CTI e metadados de
eventos de fontes públicas; nada aqui identifica pessoas nem usa dados
pessoais restritos.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "misp_event_timeline",
    "misp_event_distribution_check",
    "misp_proposal_review",
    "cti_report_template_render",
]

MAX_LIST = 10_000

# Níveis de distribuição MISP (0 a 3) e o que cada um permite.
_DISTRIBUTION_LEVELS = {
    0: "sua organização",
    1: "comunidade",
    2: "grupos conectados",
    3: "todas as comunidades",
}
# Nível mínimo exigido por cada tipo de compartilhamento pretendido.
_SHARING_REQUIREMENTS = {
    "interno": 0,
    "comunidade": 1,
    "parceiros": 2,
    "publico": 3,
}


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Exige um dict e devolve-o."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} deve ser um dict", field=field)
    return value


def _require_list(value: Any, field: str) -> list[Any]:
    """Exige uma lista (limitada) e devolve-a."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} deve ser uma lista", field=field)
    if len(value) > MAX_LIST:
        raise ValidationError(f"{field} excede {MAX_LIST} itens", field=field)
    return value


def _require_text(value: Any, field: str) -> str:
    """Valida um texto não vazio e devolve-o sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser um texto não vazio", field=field)
    return value.strip()


def _parse_time(value: Any) -> datetime | None:
    """Faz o parse de um timestamp ISO 8601 ou Unix; ``None`` quando inválido."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        text += "T00:00:00+00:00"
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def misp_event_timeline(event: dict[str, Any]) -> dict[str, Any]:
    """Monta a linha do tempo de um evento MISP por data de atributo e sighting.

    Coleta atributos (``Attribute``) e sightings (``Sighting``), ordena
    por data e devolve o intervalo coberto e a contagem por tipo de item.
    """
    event = _require_dict(event, "event")
    entries: list[dict[str, Any]] = []
    dropped = 0
    for attr in event.get("Attribute") or []:
        if not isinstance(attr, dict):
            dropped += 1
            continue
        when = _parse_time(attr.get("timestamp") or attr.get("date"))
        if when is None:
            dropped += 1
            continue
        entries.append({
            "timestamp": when.isoformat().replace("+00:00", "Z"),
            "kind": "atributo",
            "type": str(attr.get("type") or ""),
            "category": str(attr.get("category") or ""),
            "value": str(attr.get("value") or ""),
            "to_ids": bool(attr.get("to_ids", False)),
        })
    for sighting in event.get("Sighting") or []:
        if not isinstance(sighting, dict):
            dropped += 1
            continue
        when = _parse_time(sighting.get("date_sighting") or sighting.get("timestamp"))
        if when is None:
            dropped += 1
            continue
        entries.append({
            "timestamp": when.isoformat().replace("+00:00", "Z"),
            "kind": "sighting",
            "type": str(sighting.get("type") or ""),
            "category": "",
            "value": str(sighting.get("uuid") or sighting.get("id") or ""),
            "to_ids": False,
        })
    entries.sort(key=lambda e: (e["timestamp"], e["kind"]))
    return {
        "event_id": event.get("id"),
        "uuid": event.get("uuid"),
        "info": event.get("info"),
        "entries": entries,
        "entry_count": len(entries),
        "attribute_count": sum(1 for e in entries if e["kind"] == "atributo"),
        "sighting_count": sum(1 for e in entries if e["kind"] == "sighting"),
        "dropped_without_date": dropped,
        "start": entries[0]["timestamp"] if entries else None,
        "end": entries[-1]["timestamp"] if entries else None,
    }


def misp_event_distribution_check(event: dict[str, Any], intended_sharing: str) -> dict[str, Any]:
    """Verifica se a distribuição de um evento MISP permite o compartilhamento pretendido.

    Compara o nível de distribuição do evento (0-3) com o mínimo exigido
    pelo compartilhamento pretendido (``interno``, ``comunidade``,
    ``parceiros`` ou ``publico``) e lista os atributos que restringem o
    compartilhamento (``distribution`` menor que a do evento).
    """
    event = _require_dict(event, "event")
    if not isinstance(intended_sharing, str) or intended_sharing not in _SHARING_REQUIREMENTS:
        raise ValidationError(
            "intended_sharing deve ser interno, comunidade, parceiros ou publico",
            field="intended_sharing",
        )
    raw_level = event.get("distribution")
    if isinstance(raw_level, str) and raw_level.isdigit():
        raw_level = int(raw_level)
    if not isinstance(raw_level, int) or isinstance(raw_level, bool) or raw_level not in _DISTRIBUTION_LEVELS:
        raise ValidationError("event.distribution deve ser um inteiro de 0 a 3", field="event")
    required = _SHARING_REQUIREMENTS[intended_sharing]
    restricted: list[dict[str, Any]] = []
    for attr in event.get("Attribute") or []:
        if not isinstance(attr, dict):
            continue
        attr_level = attr.get("distribution")
        if isinstance(attr_level, str) and attr_level.isdigit():
            attr_level = int(attr_level)
        if isinstance(attr_level, int) and not isinstance(attr_level, bool) and attr_level < required:
            restricted.append({
                "value": str(attr.get("value") or ""),
                "type": str(attr.get("type") or ""),
                "distribution": attr_level,
            })
    allowed = raw_level >= required and not restricted
    return {
        "event_id": event.get("id"),
        "distribution": raw_level,
        "distribution_label": _DISTRIBUTION_LEVELS[raw_level],
        "intended_sharing": intended_sharing,
        "required_level": required,
        "allowed": allowed,
        "restricted_attributes": restricted,
        "restricted_count": len(restricted),
        "reason": (
            "compartilhamento permitido"
            if allowed
            else (
                "nível de distribuição do evento é insuficiente"
                if raw_level < required
                else "atributos com distribuição mais restrita que o compartilhamento pretendido"
            )
        ),
    }


def misp_proposal_review(event: dict[str, Any]) -> dict[str, Any]:
    """Resume propostas de alteração de um evento MISP para revisão do analista.

    Agrupa as propostas (``ShadowAttribute``) por tipo de operação
    (adição, edição, exclusão) e por atributo alvo, com o total por
    proponente.
    """
    event = _require_dict(event, "event")
    proposals = _require_list(event.get("ShadowAttribute") or [], "event.ShadowAttribute")
    by_operation: dict[str, int] = {}
    by_proposer: dict[str, int] = {}
    items: list[dict[str, Any]] = []
    for proposal in proposals:
        proposal = _require_dict(proposal, "event.ShadowAttribute")
        if proposal.get("proposal_to_delete"):
            operation = "exclusao"
        elif proposal.get("old_id") or proposal.get("id"):
            operation = "edicao"
        else:
            operation = "adicao"
        org = proposal.get("Org")
        if isinstance(org, dict):
            proposer = str(org.get("name") or proposal.get("org") or "desconhecido")
        else:
            proposer = str(proposal.get("org") or "desconhecido")
        by_operation[operation] = by_operation.get(operation, 0) + 1
        by_proposer[proposer] = by_proposer.get(proposer, 0) + 1
        items.append({
            "type": str(proposal.get("type") or ""),
            "category": str(proposal.get("category") or ""),
            "value": str(proposal.get("value") or ""),
            "operation": operation,
            "proposer": proposer,
            "comment": str(proposal.get("comment") or ""),
        })
    return {
        "event_id": event.get("id"),
        "proposals": items,
        "proposal_count": len(items),
        "by_operation": dict(sorted(by_operation.items())),
        "by_proposer": dict(sorted(by_proposer.items())),
        "pending_review": len(items),
    }


def cti_report_template_render(template: str, data: dict[str, Any], *, strict: bool = False) -> dict[str, Any]:
    """Preenche um modelo de relatório CTI com dados do caso.

    Substitui marcadores ``{{campo}}`` (com suporte a ``{{a.b}}`` para
    dicts aninhados) pelos valores de ``data``. Em modo estrito, um
    marcador sem valor correspondente é erro; caso contrário, fica
    listado como ausente e o marcador é mantido no texto.
    """
    template = _require_text(template, "template")
    data = _require_dict(data, "data")
    placeholders = sorted(set(re.findall(r"\{\{\s*([A-Za-z0-9_.]+)\s*\}\}", template)))

    def _lookup(path: str) -> Any:
        current: Any = data
        for part in path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None, False
        return current, True

    missing: list[str] = []
    rendered = template
    for placeholder in placeholders:
        value, found = _lookup(placeholder)
        if not found:
            missing.append(placeholder)
            if strict:
                raise ValidationError(f"campo ausente no modelo: {placeholder}", field="data")
            continue
        if isinstance(value, list):
            replacement = ", ".join(str(v) for v in value)
        elif isinstance(value, dict):
            replacement = ", ".join(f"{k}: {v}" for k, v in value.items())
        else:
            replacement = str(value)
        rendered = re.sub(
            r"\{\{\s*" + re.escape(placeholder) + r"\s*\}\}",
            lambda _m, r=replacement: r,
            rendered,
        )
    return {
        "rendered": rendered,
        "placeholders": placeholders,
        "missing": missing,
        "missing_count": len(missing),
        "complete": not missing,
    }
