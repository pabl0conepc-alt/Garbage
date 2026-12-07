"""Dossiê de incidente: montagem, linha do tempo, evidências e compartilhamento (grupo G, lote G04).

Monta o dossiê do incidente reunindo resumo, linha do tempo, indicadores
e ativos afetados; lacra e verifica a cadeia de hashes das evidências;
exporta em Markdown; remove dados pessoais antes de compartilhar;
audita acessos; versiona instantâneos e compara versões; anexa notas de
analista.

Tudo aqui é offline e só biblioteca padrão: o dossiê e as evidências
entram como dicts já fornecidos pelo operador; nenhuma função faz
requisição de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trata dados do incidente fornecidos pelo
operador. Antes de compartilhar fora da equipe, use
:func:`redact_dossier_pii` / :func:`share_dossier_summary`; nunca inclua
dados pessoais de terceiros (nomes, e-mails, telefones) em dossiês
compartilhados. As funções aqui não resolvem pessoas nem buscam dados
pessoais.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError
from ..offline_common import canonical

__all__ = [
    "build_incident_dossier",
    "add_timeline_to_dossier",
    "add_ioc_list_to_dossier",
    "add_affected_asset_list",
    "seal_incident_evidence",
    "verify_evidence_hash_chain",
    "export_dossier_markdown",
    "redact_dossier_pii",
    "share_dossier_summary",
    "audit_dossier_access",
    "version_dossier_snapshot",
    "compare_dossier_versions",
    "attach_analyst_note",
]

_IOC_TYPES = ("ip", "domain", "url", "hash", "email", "file", "registry", "process")
_SEVERITIES = ("P1", "P2", "P3", "P4", "critical", "high", "medium", "low",
               "crítica", "alta", "média", "baixa")
_STATUSES = ("open", "investigating", "contained", "eradicated", "recovered",
             "closed", "aberto", "em investigação", "contido", "recuperado", "fechado")
_PII_KEYS = {"email", "emails", "phone", "phones", "telephone", "mobile", "cpf",
             "rg", "username", "user", "author", "analyst", "owner", "contact",
             "fullname", "name", "victim", "reporter"}
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(\+\d[\d\s().-]{7,}\d|\(?\d{2,3}\)?[\s.-]\d{4,5}[\s.-]\d{4}|\b\d{10,15}\b)")
_MAX_ITEMS = 10_000


def _require_mapping(value: Any, name: str = "dossier") -> dict[str, Any]:
    """Valida que ``value`` é um dict e devolve uma cópia profunda."""
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida que ``value`` é uma lista e devolve uma cópia profunda."""
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"too many items in {name}: max {_MAX_ITEMS}")
    return copy.deepcopy(value)


def _parse_time(value: Any) -> datetime | None:
    """Interpreta um timestamp ISO 8601 (com Z) ou devolve None."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _now_iso() -> str:
    """Timestamp UTC atual em ISO 8601."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _clean(value: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))[:limit]


def _item_hash(item: dict[str, Any]) -> str:
    """SHA-256 do JSON canônico de um item de evidência."""
    return hashlib.sha256(canonical(item).encode("utf-8")).hexdigest()


def build_incident_dossier(incident: Any) -> dict[str, Any]:
    """Monta o dossiê do incidente reunindo resumo, linha do tempo e evidências.

    ``incident`` traz ``id`` e ``title`` (obrigatórios) e, quando houver,
    ``severity``, ``status``, ``description``/``summary`` e ``opened_at``.
    O dossiê sai com as seções vazias (``timeline``, ``iocs``,
    ``assets``, ``notes``, ``access_log``, ``versions``) prontas para as
    funções de anexo, e ``evidence_seal`` em None até o lacre.
    """
    incident = _require_mapping(incident, "incident")
    incident_id = str(incident.get("id") or "").strip()
    if not incident_id:
        raise ValidationError("incident must have a non-empty 'id'")
    title = str(incident.get("title") or "").strip()
    if not title:
        raise ValidationError("incident must have a non-empty 'title'")
    severity = str(incident.get("severity") or "P3").strip()
    if severity not in _SEVERITIES:
        raise ValidationError(f"unsupported severity: {severity}")
    status = str(incident.get("status") or "open").strip().lower()
    if status not in _STATUSES:
        raise ValidationError(f"unsupported status: {status}")
    opened_at = incident.get("opened_at")
    if opened_at is not None and _parse_time(opened_at) is None:
        raise ValidationError("opened_at must be an ISO 8601 timestamp")
    return {
        "id": incident_id,
        "title": title,
        "severity": severity,
        "status": status,
        "description": _clean(incident.get("description") or incident.get("summary") or ""),
        "summary": _clean(incident.get("summary") or incident.get("description") or ""),
        "opened_at": opened_at or _now_iso(),
        "timeline": [],
        "iocs": [],
        "assets": [],
        "notes": [],
        "access_log": [],
        "versions": [],
        "evidence_seal": None,
    }


def add_timeline_to_dossier(dossier: Any, events: Any) -> dict[str, Any]:
    """Anexa a linha do tempo reconstruída ao dossiê do incidente.

    ``events`` é a lista de ``{"timestamp", "description"}`` (campos
    extras são preservados). Os eventos são validados, ordenados por
    timestamp e fundidos com a linha do tempo existente, sem duplicar
    eventos idênticos. Devolve um novo dossiê; o original não é alterado.
    """
    dossier = _require_mapping(dossier, "dossier")
    events = _require_list(events, "events")
    parsed: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("timeline events must be dicts")
        when = _parse_time(event.get("timestamp") or event.get("time"))
        if when is None:
            raise ValidationError("timeline event must have a valid ISO 8601 'timestamp'")
        description = str(event.get("description") or event.get("event") or "").strip()
        if not description:
            raise ValidationError("timeline event must have a non-empty 'description'")
        entry = copy.deepcopy(event)
        entry["timestamp"] = when.isoformat().replace("+00:00", "Z")
        entry["description"] = description
        parsed.append(entry)
    merged = list(dossier.get("timeline", []) or [])
    seen = {canonical(e) for e in merged if isinstance(e, dict)}
    for event in parsed:
        if canonical(event) not in seen:
            merged.append(event)
            seen.add(canonical(event))
    merged.sort(key=lambda e: _parse_time(e.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc))
    dossier["timeline"] = merged
    return dossier


def add_ioc_list_to_dossier(dossier: Any, iocs: Any) -> dict[str, Any]:
    """Anexa a lista de indicadores de comprometimento ao dossiê.

    Cada IoC é ``{"type", "value"}`` com tipo em ip, domain, url, hash,
    email, file, registry ou process. Indicadores repetidos (mesmo tipo
    e valor, sem diferenciar maiúsculas em domain/hash) são ignorados.
    Devolve um novo dossiê com ``ioc_count`` atualizado.
    """
    dossier = _require_mapping(dossier, "dossier")
    iocs = _require_list(iocs, "iocs")
    existing = list(dossier.get("iocs", []) or [])
    keys = {(str(i.get("type", "")).lower(),
             str(i.get("value", "")).strip().lower() if str(i.get("type", "")).lower() in ("domain", "hash") else str(i.get("value", "")).strip())
            for i in existing if isinstance(i, dict)}
    for ioc in iocs:
        if not isinstance(ioc, dict):
            raise ValidationError("iocs must be dicts with 'type' and 'value'")
        itype = str(ioc.get("type", "")).strip().lower()
        if itype not in _IOC_TYPES:
            raise ValidationError(f"unsupported ioc type: {itype}")
        value = str(ioc.get("value", "")).strip()
        if not value:
            raise ValidationError("ioc 'value' must not be empty")
        key = (itype, value.lower() if itype in ("domain", "hash") else value)
        if key in keys:
            continue
        keys.add(key)
        entry = copy.deepcopy(ioc)
        entry["type"] = itype
        entry["value"] = value
        existing.append(entry)
    dossier["iocs"] = existing
    dossier["ioc_count"] = len(existing)
    return dossier


def add_affected_asset_list(dossier: Any, assets: Any) -> dict[str, Any]:
    """Anexa a lista de ativos afetados ao dossiê do incidente.

    Cada ativo traz ``hostname`` ou ``id`` (obrigatório um dos dois) e,
    quando houver, ``ip`` e ``criticality`` (``baixa``/``média``/``alta``/
    ``crítica``). Ativos repetidos pelo mesmo hostname/id são ignorados.
    Devolve um novo dossiê com ``asset_count`` atualizado.
    """
    dossier = _require_mapping(dossier, "dossier")
    assets = _require_list(assets, "assets")
    existing = list(dossier.get("assets", []) or [])
    keys = {str(a.get("hostname") or a.get("id") or "").strip().lower()
            for a in existing if isinstance(a, dict)}
    for asset in assets:
        if not isinstance(asset, dict):
            raise ValidationError("assets must be dicts")
        key = str(asset.get("hostname") or asset.get("id") or "").strip()
        if not key:
            raise ValidationError("asset must have a 'hostname' or 'id'")
        if key.lower() in keys:
            continue
        criticality = str(asset.get("criticality") or "").strip().lower()
        if criticality and criticality not in ("baixa", "média", "media", "alta", "crítica", "critica"):
            raise ValidationError(f"unsupported criticality: {criticality}")
        keys.add(key.lower())
        entry = copy.deepcopy(asset)
        entry["hostname"] = key
        existing.append(entry)
    dossier["assets"] = existing
    dossier["asset_count"] = len(existing)
    return dossier


def seal_incident_evidence(dossier: Any, evidence: Any) -> dict[str, Any]:
    """Lacra o conjunto de evidências do incidente com hash e registro.

    Cada item de evidência (dict com ``id`` ou ``name``) recebe o SHA-256
    do seu JSON canônico; a cadeia encadeia cada hash ao anterior
    (``chain_hash = sha256(chain_anterior + item_hash)``). Devolve o
    lacre com ``entries``, ``chain_hash`` final e ``count``. O dossiê
    não é alterado.
    """
    dossier = _require_mapping(dossier, "dossier")
    evidence = _require_list(evidence, "evidence")
    if not evidence:
        raise ValidationError("evidence must not be empty")
    entries: list[dict[str, Any]] = []
    prev_chain = ""
    for item in evidence:
        if not isinstance(item, dict):
            raise ValidationError("evidence items must be dicts")
        item_id = str(item.get("id") or item.get("name") or "").strip()
        if not item_id:
            raise ValidationError("evidence item must have an 'id' or 'name'")
        item_hash = _item_hash(item)
        chain_hash = hashlib.sha256((prev_chain + item_hash).encode("utf-8")).hexdigest()
        entries.append({"id": item_id, "hash": item_hash,
                        "prev_chain_hash": prev_chain or None,
                        "chain_hash": chain_hash})
        prev_chain = chain_hash
    return {"dossier_id": str(dossier.get("id") or ""),
            "sealed_at": _now_iso(), "entries": entries,
            "chain_hash": prev_chain, "count": len(entries)}


def verify_evidence_hash_chain(seal: Any) -> dict[str, Any]:
    """Verifica a cadeia de hashes das evidências do dossiê.

    Recalcula cada elo (``sha256(chain_anterior + item_hash)``) e confere
    o encadeamento e o ``chain_hash`` final. Devolve ``valid``,
    ``checked`` e, quando houver quebra, ``broken_at`` (índice do elo)
    com o motivo.
    """
    seal = _require_mapping(seal, "seal")
    entries = seal.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValidationError("seal must have a non-empty 'entries' list")
    prev_chain = ""
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValidationError("seal entries must be dicts")
        item_hash = str(entry.get("hash") or "")
        expected_prev = entry.get("prev_chain_hash") or ""
        if expected_prev != prev_chain:
            return {"valid": False, "checked": index, "broken_at": index,
                    "reason": f"prev_chain_hash mismatch at entry {index}"}
        expected_chain = hashlib.sha256((prev_chain + item_hash).encode("utf-8")).hexdigest()
        if str(entry.get("chain_hash") or "") != expected_chain:
            return {"valid": False, "checked": index, "broken_at": index,
                    "reason": f"chain_hash mismatch at entry {index}"}
        prev_chain = expected_chain
    final = str(seal.get("chain_hash") or "")
    if final and final != prev_chain:
        return {"valid": False, "checked": len(entries), "broken_at": len(entries) - 1,
                "reason": "final chain_hash does not match the last entry"}
    return {"valid": True, "checked": len(entries), "broken_at": None, "reason": None}


def export_dossier_markdown(dossier: Any) -> str:
    """Exporta o dossiê completo em Markdown para revisão e arquivo.

    Gera título, metadados, resumo, linha do tempo em tabela, IoCs,
    ativos afetados e notas de analista. Seções vazias são indicadas
    como ``(vazio)`` em vez de omitidas, para o arquivo ficar completo.
    """
    dossier = _require_mapping(dossier, "dossier")
    lines = [f"# Dossiê de incidente — {_clean(dossier.get('title') or dossier.get('id') or '')}",
             "",
             f"- **ID:** {_clean(dossier.get('id') or '')}",
             f"- **Severidade:** {_clean(dossier.get('severity') or '')}",
             f"- **Status:** {_clean(dossier.get('status') or '')}",
             f"- **Aberto em:** {_clean(dossier.get('opened_at') or '')}",
             "",
             "## Resumo",
             "",
             _clean(dossier.get("summary") or dossier.get("description") or "(sem resumo)"),
             "",
             "## Linha do tempo",
             ""]
    timeline = dossier.get("timeline", []) or []
    if timeline:
        lines.append("| Quando | Evento |")
        lines.append("| --- | --- |")
        for event in timeline:
            if isinstance(event, dict):
                lines.append(f"| {_clean(event.get('timestamp') or '')} | "
                             f"{_clean(event.get('description') or '')} |")
    else:
        lines.append("(vazio)")
    lines += ["", "## Indicadores de comprometimento", ""]
    iocs = dossier.get("iocs", []) or []
    if iocs:
        for ioc in iocs:
            if isinstance(ioc, dict):
                lines.append(f"- `{_clean(ioc.get('type') or '')}`: {_clean(ioc.get('value') or '')}")
    else:
        lines.append("(vazio)")
    lines += ["", "## Ativos afetados", ""]
    assets = dossier.get("assets", []) or []
    if assets:
        for asset in assets:
            if isinstance(asset, dict):
                host = _clean(asset.get("hostname") or asset.get("id") or "")
                ip = _clean(asset.get("ip") or "")
                lines.append(f"- {host}" + (f" ({ip})" if ip else ""))
    else:
        lines.append("(vazio)")
    lines += ["", "## Notas de analista", ""]
    notes = dossier.get("notes", []) or []
    if notes:
        for note in notes:
            if isinstance(note, dict):
                lines.append(f"- {_clean(note.get('when') or '')} — "
                             f"{_clean(note.get('author') or '')}: {_clean(note.get('text') or '')}")
    else:
        lines.append("(vazio)")
    seal = dossier.get("evidence_seal")
    if isinstance(seal, dict):
        lines += ["", "## Lacre de evidências", "",
                  f"- **Itens:** {seal.get('count', len(seal.get('entries', [])))}",
                  f"- **Chain hash:** `{_clean(seal.get('chain_hash') or '')}`",
                  f"- **Lacrado em:** {_clean(seal.get('sealed_at') or '')}"]
    return "\n".join(lines) + "\n"


def _redact_value(value: Any, count: list[int]) -> Any:
    """Redige e-mails/telefones em strings e marca chaves de dados pessoais."""
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).strip().lower() in _PII_KEYS:
                count[0] += 1
                redacted[key] = "[REMOVIDO]"
            else:
                redacted[key] = _redact_value(item, count)
        return redacted
    if isinstance(value, list):
        return [_redact_value(item, count) for item in value]
    if isinstance(value, str):
        new = _EMAIL_RE.sub("[EMAIL REMOVIDO]", value)
        new = _PHONE_RE.sub("[TELEFONE REMOVIDO]", new)
        if new != value:
            count[0] += 1
        return new
    return value


def redact_dossier_pii(dossier: Any) -> dict[str, Any]:
    """Remove dados pessoais do dossiê antes de compartilhar fora da equipe.

    Redige e-mails e telefones encontrados em qualquer texto e substitui
    por ``[REMOVIDO]`` os valores de chaves pessoais (nome, autor,
    e-mail, telefone, CPF, usuário). Devolve o dossiê redigido e a
    quantidade de redações aplicadas. O dossiê original não é alterado.
    """
    dossier = _require_mapping(dossier, "dossier")
    count = [0]
    redacted = _redact_value(dossier, count)
    return {"dossier": redacted, "redactions": count[0]}


def share_dossier_summary(dossier: Any) -> dict[str, Any]:
    """Gera um resumo compartilhável do dossiê sem detalhes sensíveis.

    Devolve só id, título, severidade, status, datas e contagens
    (eventos, IoCs, ativos, notas). Notas, log de acesso, evidências e
    qualquer campo pessoal ficam de fora.
    """
    dossier = _require_mapping(dossier, "dossier")
    return {
        "id": str(dossier.get("id") or ""),
        "title": str(dossier.get("title") or ""),
        "severity": str(dossier.get("severity") or ""),
        "status": str(dossier.get("status") or ""),
        "opened_at": str(dossier.get("opened_at") or ""),
        "summary": _clean(dossier.get("summary") or dossier.get("description") or ""),
        "timeline_events": len(dossier.get("timeline", []) or []),
        "ioc_count": len(dossier.get("iocs", []) or []),
        "asset_count": len(dossier.get("assets", []) or []),
        "note_count": len(dossier.get("notes", []) or []),
    }


def audit_dossier_access(dossier: Any, entries: Any = None) -> dict[str, Any]:
    """Audita quem acessou ou alterou o dossiê e quando.

    ``entries`` é a lista de ``{"actor", "action", "when"}``; quando
    omitida, usa o ``access_log`` do próprio dossiê. Devolve totais por
    ator e por ação, primeiro e último acesso e as entradas ordenadas.
    """
    dossier = _require_mapping(dossier, "dossier")
    if entries is None:
        entries = dossier.get("access_log", []) or []
    entries = _require_list(entries, "entries")
    by_actor: dict[str, int] = {}
    by_action: dict[str, int] = {}
    parsed: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValidationError("access entries must be dicts")
        actor = str(entry.get("actor") or "").strip()
        action = str(entry.get("action") or "").strip()
        when = _parse_time(entry.get("when") or entry.get("timestamp"))
        if not actor or not action:
            raise ValidationError("access entry must have 'actor' and 'action'")
        if when is None:
            raise ValidationError("access entry must have a valid ISO 8601 'when'")
        by_actor[actor] = by_actor.get(actor, 0) + 1
        by_action[action] = by_action.get(action, 0) + 1
        record = copy.deepcopy(entry)
        record["when"] = when.isoformat().replace("+00:00", "Z")
        parsed.append(record)
    parsed.sort(key=lambda e: _parse_time(e["when"]) or datetime.min.replace(tzinfo=timezone.utc))
    return {"dossier_id": str(dossier.get("id") or ""),
            "total": len(parsed),
            "by_actor": dict(sorted(by_actor.items())),
            "by_action": dict(sorted(by_action.items())),
            "first_access": parsed[0]["when"] if parsed else None,
            "last_access": parsed[-1]["when"] if parsed else None,
            "entries": parsed}


def version_dossier_snapshot(dossier: Any, label: str, *, version: str | None = None) -> dict[str, Any]:
    """Cria um instantâneo versionado do dossiê em marcos do incidente.

    ``label`` descreve o marco (ex.: ``"contenção concluída"``).
    ``version`` pode ser dado; sem ele, usa o próximo número
    (``v1``, ``v2``...) conforme as versões já registradas no dossiê.
    Devolve o instantâneo com cópia profunda do dossiê. O dossiê
    original não é alterado.
    """
    dossier = _require_mapping(dossier, "dossier")
    if not isinstance(label, str) or not label.strip():
        raise ValidationError("label must be a non-empty string")
    existing = dossier.get("versions", []) or []
    if version is None:
        version = f"v{len(existing) + 1}"
    elif not isinstance(version, str) or not version.strip():
        raise ValidationError("version must be a non-empty string when given")
    if any(isinstance(v, dict) and str(v.get("version")) == version for v in existing):
        raise ValidationError(f"version already exists: {version}")
    return {"version": version, "label": label.strip(),
            "created_at": _now_iso(), "dossier_id": str(dossier.get("id") or ""),
            "dossier": copy.deepcopy(dossier)}


def compare_dossier_versions(old: Any, new: Any) -> dict[str, Any]:
    """Compara duas versões do dossiê e lista inclusões e mudanças.

    Aceita instantâneos de :func:`version_dossier_snapshot` (dicts com
    ``"dossier"``) ou dossiês diretos. Compara severidade, status e
    título, e conta eventos, IoCs, ativos e notas adicionados ou
    removidos. Devolve a lista de mudanças e um resumo em texto.
    """
    def _inner(value: Any, name: str) -> dict[str, Any]:
        data = _require_mapping(value, name)
        return data.get("dossier", data) if isinstance(data.get("dossier"), dict) else data

    old = _inner(old, "old")
    new = _inner(new, "new")
    changes: list[dict[str, Any]] = []
    for field in ("title", "severity", "status", "summary"):
        if str(old.get(field) or "") != str(new.get(field) or ""):
            changes.append({"field": field, "old": old.get(field), "new": new.get(field)})
    counts: dict[str, int] = {}
    for section in ("timeline", "iocs", "assets", "notes"):
        old_count = len(old.get(section, []) or [])
        new_count = len(new.get(section, []) or [])
        counts[f"{section}_added"] = max(0, new_count - old_count)
        counts[f"{section}_removed"] = max(0, old_count - new_count)
        if new_count != old_count:
            changes.append({"field": section, "old": old_count, "new": new_count})
    summary = f"{len(changes)} mudança(s)" if changes else "nenhuma mudança"
    return {"changes": changes, "counts": counts, "summary": summary,
            "changed": bool(changes)}


def attach_analyst_note(dossier: Any, note: str, author: str, *, when: str | None = None) -> dict[str, Any]:
    """Anexa uma nota de analista com data e autor ao dossiê.

    Devolve um novo dossiê com a nota ``{"author", "when", "text"}``
    adicionada no fim de ``notes``. ``when`` pode ser dado; sem ele, usa
    o instante atual. O dossiê original não é alterado.
    """
    dossier = _require_mapping(dossier, "dossier")
    if not isinstance(note, str) or not note.strip():
        raise ValidationError("note must be a non-empty string")
    if not isinstance(author, str) or not author.strip():
        raise ValidationError("author must be a non-empty string")
    moment = when or _now_iso()
    if _parse_time(moment) is None:
        raise ValidationError("when must be an ISO 8601 timestamp")
    entry = {"author": author.strip(),
             "when": _parse_time(moment).isoformat().replace("+00:00", "Z"),
             "text": note.strip()}
    dossier.setdefault("notes", []).append(entry)
    return dossier
