"""Cadeia de custódia de itens de evidência.

Registra a posse de cada item de evidência do recebimento à devolução,
com eventos encadeados por hash (cada evento carrega o hash do anterior),
o que permite detectar adulteração, lacuna temporal ou quebra de
continuidade sem depender de serviço externo.

Limitação LGPD: os registros guardam apenas identificadores de agentes e
testemunhas fornecidos pelo operador; não colete nem armazene dados
pessoais além do necessário à custódia. Nenhuma saída devolve segredos.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_chain_of_custody_record",
    "log_custody_event",
    "generate_custody_report",
    "export_custody_chain_json",
    "validate_custody_chain",
    "detect_custody_gap",
    "timestamp_custody_event",
    "witness_custody_event",
]

EVENT_TYPES = frozenset(
    {
        "coleta",
        "recebimento",
        "transferencia",
        "armazenamento",
        "analise",
        "copia",
        "devolucao",
        "descarte",
    }
)

_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"
)


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str) -> datetime:
    """Converte ISO 8601 em datetime ciente de fuso, ou levanta erro."""
    if not isinstance(value, str) or not _ISO_RE.match(value):
        raise ValidationError("timestamp inválido; use ISO 8601 UTC", field="timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("timestamp inválido; use ISO 8601 UTC", field="timestamp") from exc
    return parsed


def _event_hash(previous_hash: str, event: dict[str, Any]) -> str:
    """Calcula o hash encadeado de um evento de custódia."""
    payload = {"previous_hash": previous_hash, "event": event}
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_chain_of_custody_record(
    item_id: str,
    description: str,
    collected_by: str,
    *,
    collected_at: str | None = None,
    case_id: str | None = None,
    location: str | None = None,
) -> dict[str, Any]:
    """Cria o registro de custódia de um item de evidência.

    O registro nasce com um evento de ``coleta`` e hash inicial derivado
    do identificador do item. ``item_id``, ``description`` e
    ``collected_by`` são obrigatórios.
    """
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValidationError("item_id é obrigatório", field="item_id")
    if not isinstance(description, str) or not description.strip():
        raise ValidationError("description é obrigatória", field="description")
    if not isinstance(collected_by, str) or not collected_by.strip():
        raise ValidationError("collected_by é obrigatório", field="collected_by")
    collected_at = collected_at or _now_iso()
    _parse_iso(collected_at)
    record: dict[str, Any] = {
        "id": f"coc-{uuid.uuid4().hex[:12]}",
        "item_id": item_id.strip(),
        "description": description.strip(),
        "case_id": case_id,
        "location": location,
        "created_at": collected_at,
        "status": "ativa",
        "events": [],
    }
    first = {
        "type": "coleta",
        "agent": collected_by.strip(),
        "timestamp": collected_at,
        "reason": "coleta inicial do item",
        "location": location,
        "previous_hash": "0" * 64,
    }
    first["hash"] = _event_hash(first["previous_hash"], first)
    record["events"].append(first)
    record["head_hash"] = first["hash"]
    return record


def log_custody_event(
    record: dict[str, Any],
    event_type: str,
    agent: str,
    reason: str,
    *,
    timestamp: str | None = None,
    location: str | None = None,
    recipient: str | None = None,
) -> dict[str, Any]:
    """Registra um evento de custódia com data, agente e motivo.

    O evento é encadeado ao hash do evento anterior; qualquer alteração
    posterior num evento quebra a validação da cadeia. Devolve o evento
    registrado (o registro é atualizado in place).
    """
    if not isinstance(record, dict) or not isinstance(record.get("events"), list):
        raise ValidationError("record de custódia inválido", field="record")
    if record.get("status") == "encerrada":
        raise ValidationError("cadeia de custódia encerrada; não aceita eventos")
    if event_type not in EVENT_TYPES:
        raise ValidationError(
            f"tipo de evento inválido: {event_type!r}", field="event_type"
        )
    if not isinstance(agent, str) or not agent.strip():
        raise ValidationError("agent é obrigatório", field="agent")
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("reason é obrigatório", field="reason")
    timestamp = timestamp or _now_iso()
    _parse_iso(timestamp)
    previous_hash = record["events"][-1]["hash"] if record["events"] else "0" * 64
    event: dict[str, Any] = {
        "type": event_type,
        "agent": agent.strip(),
        "timestamp": timestamp,
        "reason": reason.strip(),
        "location": location,
        "recipient": recipient,
        "previous_hash": previous_hash,
    }
    event["hash"] = _event_hash(previous_hash, event)
    record["events"].append(event)
    record["head_hash"] = event["hash"]
    if event_type in ("devolucao", "descarte"):
        record["status"] = "encerrada"
    return event


def generate_custody_report(record: dict[str, Any]) -> dict[str, Any]:
    """Gera o relatório completo da cadeia de custódia.

    Inclui resumo (nº de eventos, período, agentes envolvidos), a lista
    de eventos e o resultado da validação de integridade.
    """
    if not isinstance(record, dict) or not isinstance(record.get("events"), list):
        raise ValidationError("record de custódia inválido", field="record")
    events = record["events"]
    validation = validate_custody_chain(record)
    agents: list[str] = []
    for event in events:
        if event.get("agent") not in agents:
            agents.append(event["agent"])
    return {
        "record_id": record.get("id"),
        "item_id": record.get("item_id"),
        "case_id": record.get("case_id"),
        "status": record.get("status"),
        "event_count": len(events),
        "first_event": events[0]["timestamp"] if events else None,
        "last_event": events[-1]["timestamp"] if events else None,
        "agents": agents,
        "head_hash": record.get("head_hash"),
        "validation": validation,
        "events": [dict(event) for event in events],
    }


def export_custody_chain_json(
    record: dict[str, Any], *, secret: bytes | str
) -> dict[str, Any]:
    """Exporta a cadeia de custódia em JSON assinado com HMAC-SHA256.

    A assinatura cobre o JSON canônico do registro; quem recebe pode
    verificar com a mesma chave. A chave nunca aparece na saída.
    """
    if not isinstance(record, dict) or not isinstance(record.get("events"), list):
        raise ValidationError("record de custódia inválido", field="record")
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not secret:
        raise ValidationError("secret (chave HMAC) é obrigatório", field="secret")
    payload = json.dumps(record, sort_keys=True, ensure_ascii=False)
    signature = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"format": "garbeige-custody-chain/v1", "payload": record, "hmac_sha256": signature}


def validate_custody_chain(record: dict[str, Any]) -> dict[str, Any]:
    """Valida a continuidade e a integridade da cadeia de custódia.

    Recalcula cada hash encadeado, confere o encadeamento
    ``previous_hash`` e a ordem cronológica dos eventos. Devolve
    ``{"valid": bool, "problems": [...]}``.
    """
    problems: list[str] = []
    if not isinstance(record, dict) or not isinstance(record.get("events"), list):
        return {"valid": False, "problems": ["registro de custódia inválido"]}
    events = record["events"]
    if not events:
        return {"valid": False, "problems": ["cadeia sem eventos"]}
    previous_hash = "0" * 64
    previous_time: datetime | None = None
    for index, event in enumerate(events):
        if event.get("previous_hash") != previous_hash:
            problems.append(f"evento {index}: previous_hash não confere")
        stored = event.get("hash")
        recomputed = _event_hash(
            event.get("previous_hash", ""),
            {k: v for k, v in event.items() if k != "hash"},
        )
        if stored != recomputed:
            problems.append(f"evento {index}: hash não confere (possível adulteração)")
        try:
            moment = _parse_iso(event["timestamp"])
        except ValidationError:
            problems.append(f"evento {index}: timestamp inválido")
            continue
        if previous_time is not None and moment < previous_time:
            problems.append(f"evento {index}: fora de ordem cronológica")
        previous_time = moment
        previous_hash = stored if isinstance(stored, str) else previous_hash
    if record.get("head_hash") and events and record["head_hash"] != events[-1].get("hash"):
        problems.append("head_hash não confere com o último evento")
    return {"valid": not problems, "problems": problems}


def detect_custody_gap(
    record: dict[str, Any], *, max_gap_seconds: int = 86400
) -> dict[str, Any]:
    """Detecta lacunas temporais na cadeia de custódia.

    Qualquer intervalo entre eventos consecutivos maior que
    ``max_gap_seconds`` (padrão: 24 h) é reportado como lacuna, com
    início, fim e duração em segundos.
    """
    if not isinstance(record, dict) or not isinstance(record.get("events"), list):
        raise ValidationError("record de custódia inválido", field="record")
    if max_gap_seconds <= 0:
        raise ValidationError("max_gap_seconds deve ser positivo", field="max_gap_seconds")
    gaps: list[dict[str, Any]] = []
    events = record["events"]
    for before, after in zip(events, events[1:]):
        start = _parse_iso(before["timestamp"])
        end = _parse_iso(after["timestamp"])
        delta = (end - start).total_seconds()
        if delta > max_gap_seconds:
            gaps.append(
                {
                    "from_event": before["type"],
                    "to_event": after["type"],
                    "start": before["timestamp"],
                    "end": after["timestamp"],
                    "gap_seconds": int(delta),
                }
            )
    return {"gaps": gaps, "gap_count": len(gaps), "max_gap_seconds": max_gap_seconds}


def timestamp_custody_event(
    event: dict[str, Any], *, authority: str = "local", timestamp: str | None = None
) -> dict[str, Any]:
    """Aplica um carimbo de tempo a um evento de custódia.

    Gera um token local no espírito da RFC 3161: SHA-256 do hash do
    evento concatenado ao instante do carimbo e à autoridade. Não faz
    rede nem consulta TSA externa; para valor probatório pleno, o token
    deve ser substituído por um carimbo de TSA qualificada.
    """
    if not isinstance(event, dict) or not event.get("hash"):
        raise ValidationError("event precisa de hash para carimbar", field="event")
    if not authority or not str(authority).strip():
        raise ValidationError("authority é obrigatória", field="authority")
    stamp_time = timestamp or _now_iso()
    _parse_iso(stamp_time)
    token = hashlib.sha256(
        f"{event['hash']}|{stamp_time}|{authority}".encode("utf-8")
    ).hexdigest()
    return {
        "event_hash": event["hash"],
        "timestamp": stamp_time,
        "authority": authority,
        "algorithm": "sha256",
        "token": token,
    }


def witness_custody_event(
    event: dict[str, Any],
    witness_name: str,
    *,
    role: str = "testemunha",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Registra uma testemunha de um evento de custódia.

    A testemunha é anexada à lista ``witnesses`` do evento. Devolve o
    registro da testemunha criado.
    """
    if not isinstance(event, dict):
        raise ValidationError("event inválido", field="event")
    if not isinstance(witness_name, str) or not witness_name.strip():
        raise ValidationError("witness_name é obrigatório", field="witness_name")
    stamp = timestamp or _now_iso()
    _parse_iso(stamp)
    witness = {
        "name": witness_name.strip(),
        "role": role,
        "timestamp": stamp,
    }
    event.setdefault("witnesses", []).append(witness)
    return witness
