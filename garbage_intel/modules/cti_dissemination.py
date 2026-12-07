"""Disseminação de inteligência (grupo F, lote F04) — candidatas.

Verificação de sharing groups MISP, anonimização de eventos antes do
compartilhamento, rótulos TLP 2.0 (aplicação e verificação de
compartilhamento), acordos de compartilhamento, listas de destinatários,
pacotes de disseminação e briefings executivos.

Tudo aqui é offline e só biblioteca padrão: eventos, acordos e destinatários
entram como dicts já fornecidos pelo operador; nenhuma função faz requisição
de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com metadados de inteligência e
regras de compartilhamento fornecidas pelo operador. A anonimização remove
identificadores antes da disseminação, mas não substitui a revisão humana;
não resolve pessoas, não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "misp_sharing_group_check",
    "misp_event_anonymize",
    "tlp_label_apply",
    "tlp_share_check",
    "share_agreement_check",
    "dissemination_list_build",
    "dissemination_package_build",
    "cti_briefing_generate",
]

_MAX_ITEMS = 10_000

_TLP_ORDER = {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2,
              "TLP:AMBER+STRICT": 3, "TLP:RED": 4}
_TLP_NAMES = {"clear": "TLP:CLEAR", "green": "TLP:GREEN", "amber": "TLP:AMBER",
              "amber+strict": "TLP:AMBER+STRICT", "red": "TLP:RED"}

# Públicos aceitos por nível TLP (TLP 2.0).
_TLP_AUDIENCES = {
    "TLP:CLEAR": {"public", "community", "organization", "participants", "named"},
    "TLP:GREEN": {"community", "organization", "participants", "named"},
    "TLP:AMBER": {"organization", "participants", "named"},
    "TLP:AMBER+STRICT": {"participants", "named"},
    "TLP:RED": {"named"},
}

# Distribuição MISP: 0 org, 1 comunidade, 2 grupo conectado, 3 todos, 4 sharing group.
_MISP_DISTRIBUTION = {0: "organisation", 1: "community", 2: "connected",
                      3: "all", 4: "sharing-group"}

# Campos identificadores removidos na anonimização (metadados do evento).
_ANONYMIZE_FIELDS = {"orgc", "org", "orgc_id", "reporter", "reporter_email",
                     "contact_email", "creator_email", "published_by",
                     "analyst", "analyst_email", "source_email"}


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


def _normalize_tlp(value: Any) -> str:
    """Normaliza um rótulo TLP para a forma canônica ``TLP:AMBER``."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("TLP label must be a non-empty string")
    text = value.strip()
    upper = text.upper()
    if upper in _TLP_ORDER:
        return upper
    if text.lower() in _TLP_NAMES:
        return _TLP_NAMES[text.lower()]
    raise ValidationError(f"unknown TLP label: {value!r}")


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


def _now_iso() -> str:
    """Timestamp atual em UTC no formato ISO 8601."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def misp_sharing_group_check(event: Any, sharing_group: Any) -> dict[str, Any]:
    """Verifica se um evento MISP pode ser enviado a um sharing group específico.

    ``event`` traz ``distribution`` (0-4) e ``sharing_group_id`` quando a
    distribuição é 4. ``sharing_group`` traz ``id``, ``name`` e os membros
    (``orgs`` ou ``organisations``). Devolve ``allowed`` e o motivo.
    """
    data = _require_mapping(event, "event")
    group = _require_mapping(sharing_group, "sharing_group")
    distribution = data.get("distribution")
    if isinstance(distribution, str):
        distribution = _MISP_DISTRIBUTION.get(
            {v: k for k, v in _MISP_DISTRIBUTION.items()}.get(distribution.lower()))
    if distribution not in _MISP_DISTRIBUTION:
        raise ValidationError("event distribution must be 0-4")
    group_id = group.get("id")
    if group_id is None:
        raise ValidationError("sharing_group must have an 'id'")
    group_orgs = group.get("orgs") or group.get("organisations") or group.get("members") or []
    if not isinstance(group_orgs, (list, tuple)):
        raise ValidationError("sharing_group orgs must be a list")
    event_org = data.get("orgc_id") or data.get("org_id")
    if distribution == 4:
        if str(data.get("sharing_group_id")) != str(group_id):
            return {"allowed": False, "group_id": str(group_id),
                    "reason": "event is restricted to another sharing group",
                    "distribution": "sharing-group"}
        return {"allowed": True, "group_id": str(group_id),
                "reason": "event distribution is this sharing group",
                "distribution": "sharing-group"}
    if distribution == 3:
        return {"allowed": True, "group_id": str(group_id),
                "reason": "event distribution is 'all'", "distribution": "all"}
    if distribution == 1:
        return {"allowed": True, "group_id": str(group_id),
                "reason": "event distribution is 'community'", "distribution": "community"}
    if distribution == 2:
        return {"allowed": True, "group_id": str(group_id),
                "reason": "event distribution is 'connected communities'",
                "distribution": "connected"}
    if event_org is not None and str(event_org) in {str(o) for o in group_orgs}:
        return {"allowed": True, "group_id": str(group_id),
                "reason": "event org belongs to the sharing group",
                "distribution": "organisation"}
    return {"allowed": False, "group_id": str(group_id),
            "reason": "event distribution is organisation-only and the org is not in the group",
            "distribution": "organisation"}


def misp_event_anonymize(event: Any, *, fields: Any = None,
                         keep_uuid: bool = True) -> dict[str, Any]:
    """Remove campos identificadores de um evento MISP antes do compartilhamento.

    Remove por padrão os campos de organização criadora, repórter e e-mails
    de contato (``orgc``, ``org``, ``reporter``, e-mails). ``fields`` permite
    indicar campos extras a remover. O ``uuid`` é mantido por padrão para
    preservar a correlação; com ``keep_uuid=False`` ele é substituído por um
    marcador. Devolve o evento anonimizado e a lista de campos removidos.
    """
    data = _require_mapping(event, "event")
    extra = set()
    if fields is not None:
        if isinstance(fields, str):
            extra = {fields}
        elif isinstance(fields, (list, tuple, set)):
            extra = {str(f) for f in fields}
        else:
            raise ValidationError("fields must be a string or a list")
    targets = _ANONYMIZE_FIELDS | extra
    removed: list[str] = []
    anonymized = copy.deepcopy(data)
    for field in sorted(targets):
        if field in anonymized:
            del anonymized[field]
            removed.append(field)
    if not keep_uuid and "uuid" in anonymized:
        anonymized["uuid"] = "anonymized"
        removed.append("uuid")
    attributes = anonymized.get("Attribute", anonymized.get("attributes"))
    if isinstance(attributes, list):
        for attribute in attributes:
            if isinstance(attribute, dict):
                for field in ("comment",):
                    if isinstance(attribute.get(field), str):
                        attribute[field] = re.sub(
                            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                            "[email removido]", attribute[field])
    return {"event": anonymized, "removed_fields": sorted(removed),
            "anonymized": True}


def tlp_label_apply(item: Any, tlp: Any) -> dict[str, Any]:
    """Aplica o rótulo TLP correto a um documento ou conjunto de indicadores.

    Aceita um dict (documento/evento) ou uma lista de indicadores. Devolve
    a cópia com o campo ``tlp`` normalizado e a marcação correspondente.
    """
    label = _normalize_tlp(tlp)
    if isinstance(item, list):
        items = _require_list(item, "items")
        labeled = []
        for entry in items:
            if not isinstance(entry, dict):
                raise ValidationError("items must be dicts")
            copy_entry = copy.deepcopy(entry)
            copy_entry["tlp"] = label
            labeled.append(copy_entry)
        return {"items": labeled, "tlp": label, "count": len(labeled)}
    data = _require_mapping(item, "item")
    data["tlp"] = label
    return data


def tlp_share_check(tlp: Any, audience: Any) -> dict[str, Any]:
    """Verifica se um item com certo TLP pode ser compartilhado com um público.

    ``audience`` é um de ``public``, ``community``, ``organization``,
    ``participants`` (só participantes da conversa/grupo) ou ``named``
    (destinatários nominais). Devolve ``allowed`` e a regra aplicada.
    """
    label = _normalize_tlp(tlp)
    if not isinstance(audience, str) or not audience.strip():
        raise ValidationError("audience must be a non-empty string")
    audience = audience.strip().lower().replace(" ", "-")
    valid_audiences = {"public", "community", "organization", "participants", "named"}
    if audience not in valid_audiences:
        raise ValidationError(f"unknown audience: {audience}")
    allowed = audience in _TLP_AUDIENCES[label]
    if allowed:
        reason = f"{label} permite compartilhamento com {audience}"
    elif label == "TLP:RED":
        reason = "TLP:RED só pode ir para destinatários nominais, sem repasse"
    elif label == "TLP:AMBER+STRICT":
        reason = "TLP:AMBER+STRICT só pode ir para os participantes da conversa"
    else:
        reason = f"{label} não permite compartilhamento com {audience}"
    return {"tlp": label, "audience": audience, "allowed": allowed, "reason": reason}


def share_agreement_check(share: Any, agreement: Any) -> dict[str, Any]:
    """Verifica se um compartilhamento respeita os acordos com a fonte.

    ``share`` traz ``tlp``, ``audience`` e ``attribution`` (se cita a fonte).
    ``agreement`` traz ``allowed_tlp`` (nível máximo), ``allowed_audiences``,
    ``embargo_until`` e ``require_attribution``. Devolve ``allowed`` e as
    violações encontradas.
    """
    share_data = _require_mapping(share, "share")
    agreement_data = _require_mapping(agreement, "agreement")
    violations: list[str] = []
    label = _normalize_tlp(share_data.get("tlp", "TLP:CLEAR"))
    max_tlp = agreement_data.get("allowed_tlp")
    if max_tlp is not None:
        max_label = _normalize_tlp(max_tlp)
        if _TLP_ORDER[label] > _TLP_ORDER[max_label]:
            violations.append(
                f"TLP {label} acima do máximo permitido pelo acordo ({max_label})")
    audience = str(share_data.get("audience", "")).strip().lower()
    allowed_audiences = agreement_data.get("allowed_audiences")
    if allowed_audiences is not None:
        if isinstance(allowed_audiences, str):
            allowed_audiences = [allowed_audiences]
        allowed_set = {str(a).strip().lower() for a in allowed_audiences}
        if audience and audience not in allowed_set:
            violations.append(f"audience {audience!r} não permitida pelo acordo")
    embargo = agreement_data.get("embargo_until")
    if embargo:
        embargo_time = _parse_time(embargo)
        if embargo_time is None:
            raise ValidationError("embargo_until must be an ISO 8601 timestamp")
        as_of = _parse_time(share_data.get("as_of")) or datetime.now(timezone.utc)
        if as_of < embargo_time:
            violations.append(f"embargo vigente até {embargo}")
    if agreement_data.get("require_attribution") and not share_data.get("attribution"):
        violations.append("acordo exige atribuição à fonte")
    if share_data.get("tlp") is None:
        violations.append("compartilhamento sem rótulo TLP")
    return {"allowed": not violations, "violations": violations,
            "tlp": label, "audience": audience}


def dissemination_list_build(package: Any, recipients: Any) -> dict[str, Any]:
    """Monta a lista de destinatários autorizados para um pacote de inteligência.

    ``package`` traz o ``tlp`` do pacote. ``recipients`` traz candidatos com
    ``name``, ``clearance_tlp`` (nível máximo que podem receber) e ``groups``.
    Devolve os autorizados (com o motivo) e os excluídos.
    """
    package_data = _require_mapping(package, "package")
    recipient_list = _require_list(recipients, "recipients")
    label = _normalize_tlp(package_data.get("tlp", "TLP:CLEAR"))
    required_groups = package_data.get("required_groups") or []
    if isinstance(required_groups, str):
        required_groups = [required_groups]
    authorized: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    for recipient in recipient_list:
        if not isinstance(recipient, dict):
            raise ValidationError("recipients must be dicts")
        name = str(recipient.get("name") or recipient.get("id") or "").strip()
        if not name:
            raise ValidationError("recipient must have a 'name' or 'id'")
        clearance = recipient.get("clearance_tlp")
        if clearance is None:
            excluded.append({"name": name, "reason": "sem clearance TLP definida"})
            continue
        clearance_label = _normalize_tlp(clearance)
        if _TLP_ORDER[label] > _TLP_ORDER[clearance_label]:
            excluded.append({"name": name,
                             "reason": f"clearance {clearance_label} insuficiente para {label}"})
            continue
        groups = {str(g) for g in recipient.get("groups", []) or []}
        missing = [g for g in required_groups if str(g) not in groups]
        if missing:
            excluded.append({"name": name, "reason": f"fora dos grupos exigidos: {missing}"})
            continue
        authorized.append({"name": name, "clearance_tlp": clearance_label,
                           "groups": sorted(groups)})
    return {"tlp": label, "authorized": authorized, "excluded": excluded,
            "authorized_count": len(authorized), "excluded_count": len(excluded)}


def dissemination_package_build(items: Any, *, tlp: Any = None, source: str = "",
                                title: str | None = None,
                                recipients: Any = None) -> dict[str, Any]:
    """Monta um pacote de disseminação com itens, TLP e proveniência.

    O TLP do pacote é o mais restritivo entre os itens (ou o informado, que
    não pode ser menos restritivo que o maior TLP dos itens). Cada item
    recebe o TLP do pacote quando não tem um próprio. Devolve o pacote com
    ``id``, ``created``, ``tlp``, ``source`` e ``items``.
    """
    item_list = _require_list(items, "items")
    if not item_list:
        raise ValidationError("items must not be empty")
    for item in item_list:
        if not isinstance(item, dict):
            raise ValidationError("items must be dicts")
    item_tlps = []
    for item in item_list:
        if item.get("tlp"):
            item_tlps.append(_normalize_tlp(item["tlp"]))
    package_tlp = _normalize_tlp(tlp) if tlp is not None else None
    if item_tlps:
        most_restrictive = max(item_tlps, key=lambda t: _TLP_ORDER[t])
        if package_tlp is not None and _TLP_ORDER[package_tlp] < _TLP_ORDER[most_restrictive]:
            raise ValidationError(
                f"package TLP {package_tlp} is less restrictive than item TLP {most_restrictive}")
        package_tlp = package_tlp or most_restrictive
    package_tlp = package_tlp or "TLP:CLEAR"
    packaged_items = []
    for item in item_list:
        entry = copy.deepcopy(item)
        entry.setdefault("tlp", package_tlp)
        packaged_items.append(entry)
    package: dict[str, Any] = {
        "id": f"package-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
        "title": title or "Pacote de inteligência",
        "created": _now_iso(), "tlp": package_tlp,
        "source": source or "", "item_count": len(packaged_items),
        "items": packaged_items,
    }
    if recipients is not None:
        distribution = dissemination_list_build({"tlp": package_tlp}, recipients)
        package["recipients"] = distribution["authorized"]
        package["excluded_recipients"] = distribution["excluded"]
    return package


def cti_briefing_generate(items: Any, *, title: str = "Briefing de inteligência",
                          audience: str = "executive") -> dict[str, Any]:
    """Gera um briefing executivo de inteligência a partir dos itens priorizados.

    ``items`` traz ``title``/``summary``, ``priority`` (``critical``/``high``/
    ``medium``/``low``) e ``tlp`` opcional. Ordena por prioridade, resume os
    pontos-chave e sugere recomendações por prioridade. ``audience`` pode
    ser ``executive`` (resumido) ou ``analyst`` (detalhado).
    """
    item_list = _require_list(items, "items")
    if audience not in ("executive", "analyst"):
        raise ValidationError("audience must be 'executive' or 'analyst'")
    priority_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    parsed: list[dict[str, Any]] = []
    for item in item_list:
        if not isinstance(item, dict):
            raise ValidationError("items must be dicts")
        priority = str(item.get("priority", "medium")).strip().lower()
        if priority not in priority_rank:
            raise ValidationError(f"unknown priority: {priority}")
        parsed.append({
            "title": str(item.get("title") or item.get("summary") or "Item sem título"),
            "summary": str(item.get("summary", "")),
            "priority": priority,
            "tlp": _normalize_tlp(item["tlp"]) if item.get("tlp") else "TLP:CLEAR",
            "recommendation": str(item.get("recommendation", "")),
        })
    parsed.sort(key=lambda i: priority_rank[i["priority"]])
    key_points = [f"[{i['priority'].upper()}] {i['title']}" for i in parsed]
    recommendations: list[str] = []
    for item in parsed:
        if item["recommendation"]:
            recommendations.append(item["recommendation"])
        elif item["priority"] in ("critical", "high"):
            recommendations.append(f"Priorizar mitigação de: {item['title']}")
    if not recommendations:
        recommendations.append("Nenhuma ação imediata; manter monitoramento.")
    briefing: dict[str, Any] = {
        "title": title, "audience": audience, "created": _now_iso(),
        "item_count": len(parsed), "items": parsed,
        "key_points": key_points, "recommendations": recommendations,
    }
    if audience == "executive":
        briefing["executive_summary"] = (
            f"{len(parsed)} itens priorizados: "
            f"{sum(1 for i in parsed if i['priority'] == 'critical')} críticos, "
            f"{sum(1 for i in parsed if i['priority'] == 'high')} altos. "
            + (key_points[0] if key_points else "Sem itens."))
    return briefing
