"""Operações de incidente — lote G03 (grupo G).

Contenção, erradicação e recuperação: registro de decisões de
contenção, planos de contenção/erradicação (só orientação
textual), verificação de isolamento e de remoção de malware nos
registros, revogação e rotação de credenciais, escopo de ativos
e de impacto, identificação do paciente zero, priorização de
recuperação, checklist, validação de backup, evidências de
erradicação e fechamento/reabertura de incidentes.

Tudo é offline e em memória: os dados chegam como dicts
entregues pelo operador. NADA aqui executa ação em sistema
nenhum — isolar host, revogar credencial ou restaurar backup
são ações do operador; o módulo só registra, planeja e verifica
registros.

Limitação LGPD: este módulo só organiza registros internos do
próprio operador sobre incidentes do seu ambiente. Os registros
podem conter nomes de conta e endereços IP internos; nada aqui
busca dados de terceiros, nada sai do host e nada serve para
doxxing.
"""

from __future__ import annotations

import json
import statistics
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError
from ..offline_common import clean_text

_MAX_ITEMS = 10_000

_CONTAINMENT_ACTIONS = {
    "isolate_host": "Isolar o host da rede (ação do operador)",
    "block_ip": "Bloquear o IP no perímetro (ação do operador)",
    "block_domain": "Bloquear o domínio no DNS/proxy (ação do operador)",
    "disable_account": "Desabilitar a conta comprometida (ação do operador)",
    "revoke_session": "Revogar sessões ativas da conta (ação do operador)",
    "quarantine_file": "Colocar o arquivo em quarentena (ação do operador)",
    "snapshot": "Preservar snapshot/evidência antes de agir",
}

_ERADICATION_STEPS = [
    "remover o artefato malicioso de todos os hosts afetados",
    "remover mecanismos de persistência (tarefas, chaves de registro, serviços)",
    "redefinir credenciais comprometidas",
    "corrigir a vulnerabilidade explorada",
    "validar que o artefato não voltou após reinício",
]

_CRITICALITY_ORDER = {"critica": 0, "alta": 1, "media": 2, "baixa": 3}


def _require_list(value: Any, what: str) -> list[Any]:
    """Valida uma lista (ou JSON) dentro do limite."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}") from exc
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{what} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ITEMS} itens")
    return list(value)


def _require_dict(value: Any, what: str) -> dict[str, Any]:
    """Valida um dicionário (ou JSON) de entrada."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{what} precisa ser um dicionário")
    return value


def _require_text(value: Any, what: str) -> str:
    """Valida um texto não vazio."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{what} precisa ser um texto não vazio")
    return clean_text(value.strip())


def _parse_dt(value: Any, what: str) -> datetime:
    """Converte um valor para datetime UTC ou levanta ValidationError."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError as exc:
            raise ValidationError(f"{what} precisa ser um timestamp válido") from exc
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    raise ValidationError(f"{what} precisa ser um timestamp válido")


def _iso(moment: datetime | None) -> str | None:
    """Datetime UTC para ISO 8601 com ``Z``."""
    if moment is None:
        return None
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_ts(value: Any) -> datetime | None:
    """Converte um valor de tempo para datetime UTC; None se inválido."""
    try:
        return _parse_dt(value, "timestamp")
    except ValidationError:
        return None


def _criticality(value: Any) -> str:
    """Normaliza a criticidade para critica/alta/media/baixa."""
    text = str(value or "media").strip().lower()
    return text if text in _CRITICALITY_ORDER else "media"


# ---------------------------------------------------------------------------
# Contenção


def record_containment_decision(incident_id: Any, decision: Any,
                                justification: Any, approver: Any,
                                action: Any = None) -> dict[str, Any]:
    """Registra decisão de contenção com justificativa e aprovador.

    Apenas registra a decisão tomada pela equipe — não executa
    nenhuma ação de contenção. ``action`` deve ser uma das
    ações conhecidas (isolate_host, block_ip, block_domain,
    disable_account, revoke_session, quarantine_file, snapshot).
    """
    incident = _require_text(incident_id, "incident_id")
    decision = _require_text(decision, "decision")
    justification = _require_text(justification, "justification")
    approver = _require_text(approver, "approver")
    if action is not None:
        action = str(action).strip().lower()
        if action not in _CONTAINMENT_ACTIONS:
            raise ValidationError(
                f"action desconhecida: {action!r}. "
                f"Use uma de: {sorted(_CONTAINMENT_ACTIONS)}")
    return {
        "incident_id": incident,
        "decision": decision,
        "justification": justification,
        "approver": approver,
        "action": action,
        "action_description": _CONTAINMENT_ACTIONS.get(action) if action else None,
        "recorded_at": _iso(datetime.now(timezone.utc)),
        "status": "registrada",
    }


def plan_containment_steps(incident: Any,
                           affected_assets: Any = None) -> dict[str, Any]:
    """Planeja passos de contenção em ordem, só como orientação textual.

    Devolve a sequência recomendada de passos de contenção para
    o tipo de incidente, sem executar nada. A ordem prioriza
    preservar evidências antes de isolar.
    """
    incident = _require_dict(incident, "incident")
    assets = (_require_list(affected_assets, "affected_assets")
              if affected_assets is not None else [])
    incident_type = str(incident.get("type") or "generico").strip().lower()
    steps = [
        "preservar evidências (snapshot, logs, memória) antes de agir",
        "isolar os hosts afetados da rede",
        "bloquear indicadores (IP, domínio, hash) no perímetro",
        "desabilitar contas comprometidas e revogar sessões",
        "comunicar as partes interessadas conforme o plano",
        "validar que a contenção segurou a propagação",
    ]
    if incident_type == "phishing":
        steps.insert(2, "bloquear o remetente e os links maliciosos")
    if incident_type == "ransomware":
        steps.insert(1, "desconectar compartilhamentos e backups da rede")
    return {
        "incident_id": str(incident.get("id") or incident.get("incident_id")
                           or "sem id"),
        "incident_type": incident_type,
        "steps": steps,
        "affected_assets": [str(a) for a in assets],
        "note": "Plano textual: nenhuma ação é executada por este módulo.",
    }


def verify_host_isolation_status(hosts: Any, isolation_records: Any) -> dict[str, Any]:
    """Verifica nos registros se um host isolado permanece isolado.

    ``hosts`` é a lista de hosts a verificar e
    ``isolation_records`` os registros de isolamento
    (``{"host": ..., "isolated": true, "verified_at": ...}``).
    Hosts sem registro ou com registro antigo são sinalizados.
    """
    host_list = _require_list(hosts, "hosts")
    record_list = _require_list(isolation_records, "isolation_records")
    records: dict[str, dict[str, Any]] = {}
    for record in record_list:
        if not isinstance(record, dict):
            raise ValidationError("cada registro de isolamento precisa ser um dicionário")
        host = str(record.get("host") or "").strip().lower()
        if host:
            records[host] = record
    results: list[dict[str, Any]] = []
    still_isolated = 0
    for host in host_list:
        name = str(host.get("hostname") or host.get("host") or host) \
            if isinstance(host, dict) else str(host)
        key = name.strip().lower()
        record = records.get(key)
        if record is None:
            results.append({"host": name, "isolated": False,
                            "status": "sem_registro"})
        elif record.get("isolated") is True:
            still_isolated += 1
            results.append({"host": name, "isolated": True,
                            "status": "isolado",
                            "verified_at": record.get("verified_at")})
        else:
            results.append({"host": name, "isolated": False,
                            "status": "nao_isolado",
                            "verified_at": record.get("verified_at")})
    return {
        "hosts": results,
        "host_count": len(results),
        "isolated_count": still_isolated,
        "not_isolated": [r["host"] for r in results if not r["isolated"]],
    }


# ---------------------------------------------------------------------------
# Credenciais


def revoke_compromised_credentials(credentials: Any) -> dict[str, Any]:
    """Registra credenciais comprometidas a revogar e acompanha a revogação.

    Cada credencial é ``{"id": ..., "type": "password"|"token"|
    "api_key"|"certificate", "owner": ..., "revoked": bool}``.
    O módulo apenas registra e acompanha — a revogação em si é
    feita pelo operador no sistema de identidade.
    """
    credential_list = _require_list(credentials, "credentials")
    allowed = {"password", "token", "api_key", "certificate", "ssh_key"}
    tracked: list[dict[str, Any]] = []
    revoked = 0
    pending: list[str] = []
    for credential in credential_list:
        if not isinstance(credential, dict):
            raise ValidationError("cada credencial precisa ser um dicionário")
        cred_type = str(credential.get("type") or "password").strip().lower()
        if cred_type not in allowed:
            raise ValidationError(f"tipo de credencial inválido: {cred_type!r}")
        cred_id = _require_text(credential.get("id"), "id da credencial")
        is_revoked = bool(credential.get("revoked"))
        if is_revoked:
            revoked += 1
        else:
            pending.append(cred_id)
        tracked.append({
            "id": cred_id,
            "type": cred_type,
            "owner": clean_text(str(credential.get("owner") or "sem dono")),
            "revoked": is_revoked,
        })
    return {
        "credentials": tracked,
        "credential_count": len(tracked),
        "revoked_count": revoked,
        "pending": pending,
        "pending_count": len(pending),
        "all_revoked": bool(tracked) and not pending,
    }


def plan_password_reset_scope(groups: Any, affected_users: Any = None) -> dict[str, Any]:
    """Define o escopo de redefinição de senhas por grupo afetado.

    ``groups`` é a lista de grupos (dicts com ``name`` e
    ``users``) e ``affected_users`` a lista de usuários
    sabidamente afetados. O escopo inclui os grupos afetados e
    os usuários afetados, com prioridade para contas
    privilegiadas (``admin``, ``root``, ``service`` no nome).
    """
    group_list = _require_list(groups, "groups")
    affected = (_require_list(affected_users, "affected_users")
                if affected_users is not None else [])
    scope: dict[str, list[str]] = {}
    privileged: list[str] = []
    for group in group_list:
        if not isinstance(group, dict):
            raise ValidationError("cada grupo precisa ser um dicionário")
        name = _require_text(group.get("name"), "name do grupo")
        users = [str(u) for u in group.get("users", [])]
        scope[name] = users
        for user in users:
            lowered = user.lower()
            if any(term in lowered for term in ("admin", "root", "service",
                                                "svc", "privileg")):
                privileged.append(user)
    affected_users = [str(u) for u in affected]
    all_users = {user for users in scope.values() for user in users}
    all_users.update(affected_users)
    return {
        "scope_by_group": scope,
        "affected_users": affected_users,
        "total_users": len(all_users),
        "privileged_users": sorted(set(privileged)),
        "privileged_count": len(set(privileged)),
    }


def plan_credential_rotation(credentials: Any) -> dict[str, Any]:
    """Planeja a rotação de credenciais e segredos afetados por prioridade.

    Ordena as credenciais por criticidade (critica > alta >
    media > baixa) e por idade (mais antigas primeiro dentro da
    mesma criticidade). Devolve a ordem de rotação e o prazo
    sugerido por criticidade.
    """
    credential_list = _require_list(credentials, "credentials")
    deadlines = {"critica": "imediato", "alta": "24h",
                 "media": "7 dias", "baixa": "30 dias"}
    normalized: list[dict[str, Any]] = []
    for credential in credential_list:
        if not isinstance(credential, dict):
            raise ValidationError("cada credencial precisa ser um dicionário")
        crit = _criticality(credential.get("criticality"))
        last_rotated = credential.get("last_rotated")
        last_dt = _parse_ts(last_rotated) if last_rotated is not None else None
        normalized.append({
            "id": _require_text(credential.get("id"), "id da credencial"),
            "type": str(credential.get("type") or "password"),
            "criticality": crit,
            "last_rotated": _iso(last_dt),
            "_age_rank": last_dt or datetime.min.replace(tzinfo=timezone.utc),
        })
    normalized.sort(key=lambda c: (_CRITICALITY_ORDER[c["criticality"]],
                                   c["_age_rank"]))
    plan = []
    for order, credential in enumerate(normalized, 1):
        plan.append({
            "order": order,
            "id": credential["id"],
            "type": credential["type"],
            "criticality": credential["criticality"],
            "last_rotated": credential["last_rotated"],
            "deadline": deadlines[credential["criticality"]],
        })
    return {"rotation_plan": plan, "credential_count": len(plan)}


# ---------------------------------------------------------------------------
# Escopo e origem


def list_affected_assets(incident: Any, assets: Any = None) -> dict[str, Any]:
    """Lista ativos afetados ou possivelmente afetados pelo incidente.

    ``incident`` pode trazer ``assets`` e ``possibly_affected``;
    ``assets`` (parâmetro) é a lista do inventário com
    ``{"name": ..., "status": "afetado"|"possivelmente_afetado"|
    "nao_afetado", "criticality": ...}``. Devolve os afetados,
    os possivelmente afetados e a contagem por criticidade.
    """
    incident = _require_dict(incident, "incident")
    asset_list: list[Any] = []
    if assets is not None:
        asset_list = _require_list(assets, "assets")
    else:
        asset_list = list(incident.get("assets") or [])
        asset_list += list(incident.get("possibly_affected") or [])
    affected: list[dict[str, Any]] = []
    possible: list[dict[str, Any]] = []
    by_criticality: dict[str, int] = {}
    for asset in asset_list:
        if isinstance(asset, str):
            affected.append({"name": asset, "status": "afetado",
                             "criticality": "media"})
            by_criticality["media"] = by_criticality.get("media", 0) + 1
            continue
        if not isinstance(asset, dict):
            raise ValidationError("cada ativo precisa ser dicionário ou texto")
        status = str(asset.get("status") or "afetado").strip().lower()
        crit = _criticality(asset.get("criticality"))
        record = {"name": _require_text(asset.get("name"), "name do ativo"),
                  "status": status, "criticality": crit}
        if status == "afetado":
            affected.append(record)
        elif status in ("possivelmente_afetado", "possivel", "suspeito"):
            possible.append(record)
        else:
            continue
        by_criticality[crit] = by_criticality.get(crit, 0) + 1
    return {
        "affected": affected,
        "affected_count": len(affected),
        "possibly_affected": possible,
        "possibly_affected_count": len(possible),
        "by_criticality": by_criticality,
    }


def scope_incident_blast_radius(incident: Any, entities: Any = None) -> dict[str, Any]:
    """Estima o raio de impacto do incidente a partir das entidades ligadas.

    ``entities`` é a lista de entidades ligadas ao incidente
    (hosts, usuários, serviços, dados) com ``{"name": ...,
    "kind": "host"|"user"|"service"|"data", "criticality": ...}``.
    O raio é classificado como limitado, moderado ou amplo
    pela quantidade e criticidade das entidades ligadas.
    """
    incident = _require_dict(incident, "incident")
    entity_list = (_require_list(entities, "entities")
                   if entities is not None
                   else list(incident.get("entities") or []))
    by_kind: dict[str, int] = {}
    critical = 0
    for entity in entity_list:
        if isinstance(entity, str):
            by_kind["desconhecido"] = by_kind.get("desconhecido", 0) + 1
            continue
        if not isinstance(entity, dict):
            raise ValidationError("cada entidade precisa ser dicionário ou texto")
        kind = str(entity.get("kind") or "desconhecido").strip().lower()
        by_kind[kind] = by_kind.get(kind, 0) + 1
        if _criticality(entity.get("criticality")) == "critica":
            critical += 1
    total = len(entity_list)
    if total >= 20 or critical >= 5:
        radius = "amplo"
    elif total >= 5 or critical >= 1:
        radius = "moderado"
    else:
        radius = "limitado"
    return {
        "incident_id": str(incident.get("id") or incident.get("incident_id")
                           or "sem id"),
        "blast_radius": radius,
        "entity_count": total,
        "critical_entity_count": critical,
        "by_kind": by_kind,
    }


def identify_patient_zero(events: Any) -> dict[str, Any]:
    """Aponta o provável ponto inicial da infecção a partir da linha do tempo.

    Usa o primeiro evento da linha do tempo ordenada (acesso
    inicial, logon suspeito, phishing ou execução) como
    candidato a paciente zero, com o host/usuário associado.
    É uma hipótese — não uma certeza — e precisa de confirmação.
    """
    event_list = _require_list(events, "events")
    if not event_list:
        raise ValidationError("a linha do tempo está vazia")
    parsed: list[tuple[datetime, dict[str, Any]]] = []
    for event in event_list:
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dicionário")
        moment = _parse_ts(event.get("timestamp") or event.get("time")
                           or event.get("event_time"))
        if moment is None:
            continue
        parsed.append((moment, event))
    if not parsed:
        raise ValidationError("nenhum evento com timestamp interpretável")
    parsed.sort(key=lambda item: item[0])
    moment, first = parsed[0]
    host = first.get("host") or first.get("hostname") or first.get("computer")
    user = first.get("user") or first.get("account") or first.get("username")
    return {
        "patient_zero": {
            "host": host,
            "user": user,
            "first_event_time": _iso(moment),
            "first_event_kind": str(first.get("kind") or first.get("type")
                                   or "evento"),
            "description": clean_text(str(first.get("description")
                                          or first.get("message") or "")),
        },
        "confidence": "baixa",
        "note": "Hipótese baseada no primeiro evento da linha do tempo; "
                "confirmar com análise forense.",
    }


# ---------------------------------------------------------------------------
# Erradicação


def plan_eradication_steps(incident: Any,
                           artifacts: Any = None) -> dict[str, Any]:
    """Planeja passos de erradicação em ordem, só como orientação textual.

    Devolve a sequência recomendada de passos de erradicação
    para os artefatos informados, sem executar nada.
    """
    incident = _require_dict(incident, "incident")
    artifact_list = (_require_list(artifacts, "artifacts")
                     if artifacts is not None else [])
    steps = list(_ERADICATION_STEPS)
    if artifact_list:
        steps.append(
            f"validar a remoção de {len(artifact_list)} artefato(s) "
            "em todos os hosts listados")
    return {
        "incident_id": str(incident.get("id") or incident.get("incident_id")
                           or "sem id"),
        "steps": steps,
        "artifacts": [str(a) for a in artifact_list],
        "note": "Plano textual: nenhuma ação é executada por este módulo.",
    }


def verify_malware_removal(hosts: Any, removal_records: Any,
                           artifact: Any = None) -> dict[str, Any]:
    """Verifica nos registros se o artefato malicioso foi removido dos hosts.

    ``removal_records`` é a lista de ``{"host": ..., "artifact":
    ..., "removed": bool, "verified_at": ...}``. Devolve, por
    host, se a remoção foi confirmada e quais hosts ainda
    precisam de verificação.
    """
    host_list = _require_list(hosts, "hosts")
    record_list = _require_list(removal_records, "removal_records")
    by_host: dict[str, dict[str, Any]] = {}
    for record in record_list:
        if not isinstance(record, dict):
            raise ValidationError("cada registro de remoção precisa ser um dicionário")
        host = str(record.get("host") or "").strip().lower()
        if artifact is not None and record.get("artifact") is not None:
            if str(record["artifact"]) != str(artifact):
                continue
        if host:
            by_host[host] = record
    results: list[dict[str, Any]] = []
    removed = 0
    for host in host_list:
        name = str(host.get("hostname") or host.get("host") or host) \
            if isinstance(host, dict) else str(host)
        record = by_host.get(name.strip().lower())
        if record is None:
            results.append({"host": name, "removed": False,
                            "status": "sem_registro"})
        elif record.get("removed") is True:
            removed += 1
            results.append({"host": name, "removed": True,
                            "status": "removido",
                            "verified_at": record.get("verified_at")})
        else:
            results.append({"host": name, "removed": False,
                            "status": "nao_removido",
                            "verified_at": record.get("verified_at")})
    return {
        "hosts": results,
        "host_count": len(results),
        "removed_count": removed,
        "pending": [r["host"] for r in results if not r["removed"]],
        "all_removed": bool(results) and removed == len(results),
    }


def record_eradication_evidence(host: Any, evidence: Any,
                                artifact: Any = None) -> dict[str, Any]:
    """Registra evidências de que a erradicação foi concluída por host.

    ``evidence`` é a lista de evidências (texto ou dict com
    ``type`` e ``detail``). Devolve o registro com o host, o
    artefato, as evidências e o horário do registro.
    """
    host = _require_text(host, "host")
    evidence_list = _require_list(evidence, "evidence")
    if not evidence_list:
        raise ValidationError("evidence não pode ser vazia")
    normalized: list[dict[str, Any]] = []
    for item in evidence_list:
        if isinstance(item, dict):
            normalized.append({
                "type": clean_text(str(item.get("type") or "evidência")),
                "detail": clean_text(str(item.get("detail") or "")),
            })
        else:
            normalized.append({"type": "evidência", "detail": clean_text(str(item))})
    return {
        "host": host,
        "artifact": clean_text(str(artifact)) if artifact else None,
        "evidence": normalized,
        "evidence_count": len(normalized),
        "recorded_at": _iso(datetime.now(timezone.utc)),
        "status": "erradicacao_registrada",
    }


# ---------------------------------------------------------------------------
# Recuperação


def verify_service_restoration(services: Any, restoration_records: Any) -> dict[str, Any]:
    """Verifica nos registros se serviços restaurados voltaram ao estado esperado.

    ``services`` é a lista de serviços (dicts com ``name`` e
    ``expected_state``) e ``restoration_records`` os registros
    de restauração (``{"service": ..., "state": ...,
    "verified_at": ...}``). Devolve, por serviço, se o estado
    atual bate com o esperado.
    """
    service_list = _require_list(services, "services")
    record_list = _require_list(restoration_records, "restoration_records")
    records: dict[str, dict[str, Any]] = {}
    for record in record_list:
        if not isinstance(record, dict):
            raise ValidationError(
                "cada registro de restauração precisa ser um dicionário")
        name = str(record.get("service") or "").strip().lower()
        if name:
            records[name] = record
    results: list[dict[str, Any]] = []
    restored = 0
    for service in service_list:
        if isinstance(service, str):
            name, expected = service, "operacional"
        elif isinstance(service, dict):
            name = _require_text(service.get("name"), "name do serviço")
            expected = str(service.get("expected_state") or "operacional")
        else:
            raise ValidationError("cada serviço precisa ser dicionário ou texto")
        record = records.get(name.strip().lower())
        if record is None:
            results.append({"service": name, "restored": False,
                            "status": "sem_registro",
                            "expected_state": expected})
        else:
            state = str(record.get("state") or "")
            ok = state.strip().lower() == expected.strip().lower()
            if ok:
                restored += 1
            results.append({"service": name, "restored": ok,
                            "status": "restaurado" if ok else "estado_diferente",
                            "expected_state": expected,
                            "current_state": state,
                            "verified_at": record.get("verified_at")})
    return {
        "services": results,
        "service_count": len(results),
        "restored_count": restored,
        "not_restored": [r["service"] for r in results if not r["restored"]],
        "all_restored": bool(results) and restored == len(results),
    }


def prioritize_recovery_by_criticality(services: Any) -> dict[str, Any]:
    """Prioriza a recuperação de serviços pela criticidade para o negócio.

    Ordena por criticidade (critica > alta > media > baixa) e,
    dentro da mesma criticidade, por dependências (serviços
    dos quais outros dependem primeiro, via ``depends_on``).
    """
    service_list = _require_list(services, "services")
    normalized: list[dict[str, Any]] = []
    for service in service_list:
        if isinstance(service, str):
            normalized.append({"name": service, "criticality": "media",
                               "depends_on": []})
        elif isinstance(service, dict):
            normalized.append({
                "name": _require_text(service.get("name"), "name do serviço"),
                "criticality": _criticality(service.get("criticality")),
                "depends_on": [str(d) for d in service.get("depends_on", [])],
            })
        else:
            raise ValidationError("cada serviço precisa ser dicionário ou texto")
    dependents: dict[str, int] = {}
    for service in normalized:
        for dependency in service["depends_on"]:
            dependents[dependency] = dependents.get(dependency, 0) + 1
    normalized.sort(key=lambda s: (_CRITICALITY_ORDER[s["criticality"]],
                                   -dependents.get(s["name"], 0),
                                   s["name"]))
    plan = []
    for order, service in enumerate(normalized, 1):
        plan.append({
            "order": order,
            "service": service["name"],
            "criticality": service["criticality"],
            "dependents": dependents.get(service["name"], 0),
        })
    return {"recovery_order": plan, "service_count": len(plan)}


def track_recovery_checklist(checklist: Any) -> dict[str, Any]:
    """Acompanha o checklist de recuperação item a item com responsável.

    Cada item é ``{"item": ..., "owner": ..., "done": bool}``.
    Devolve o progresso, os itens pendentes e a taxa de
    conclusão.
    """
    item_list = _require_list(checklist, "checklist")
    items: list[dict[str, Any]] = []
    done = 0
    pending: list[str] = []
    for item in item_list:
        if not isinstance(item, dict):
            raise ValidationError("cada item do checklist precisa ser um dicionário")
        text = _require_text(item.get("item"), "item do checklist")
        is_done = bool(item.get("done"))
        if is_done:
            done += 1
        else:
            pending.append(text)
        items.append({
            "item": text,
            "owner": clean_text(str(item.get("owner") or "sem responsável")),
            "done": is_done,
        })
    return {
        "items": items,
        "item_count": len(items),
        "done_count": done,
        "pending": pending,
        "pending_count": len(pending),
        "completion_rate": round(done / len(items), 4) if items else 0.0,
        "complete": bool(items) and done == len(items),
    }


def validate_backup_before_restore(backup: Any) -> dict[str, Any]:
    """Verifica integridade e data do backup antes de autorizar a restauração.

    ``backup`` é ``{"id": ..., "date": ..., "integrity_ok":
    bool, "tested": bool, "age_days": ...}``. O backup só é
    aprovado se a integridade estiver ok, o teste de restore
    tiver passado e a idade estiver dentro do limite
    (``max_age_days``, padrão 30).
    """
    backup = _require_dict(backup, "backup")
    backup_id = _require_text(backup.get("id"), "id do backup")
    integrity_ok = bool(backup.get("integrity_ok"))
    tested = bool(backup.get("tested"))
    max_age = backup.get("max_age_days", 30)
    try:
        max_age = int(max_age)
    except (TypeError, ValueError) as exc:
        raise ValidationError("max_age_days precisa ser um número") from exc
    if max_age < 0:
        raise ValidationError("max_age_days não pode ser negativo")
    date = backup.get("date")
    age_days: float | None = None
    if date is not None:
        date_dt = _parse_dt(date, "date")
        age_days = (datetime.now(timezone.utc) - date_dt).total_seconds() / 86400
    elif backup.get("age_days") is not None:
        try:
            age_days = float(backup["age_days"])
        except (TypeError, ValueError) as exc:
            raise ValidationError("age_days precisa ser um número") from exc
    issues: list[str] = []
    if not integrity_ok:
        issues.append("integridade do backup não confirmada")
    if not tested:
        issues.append("teste de restore não realizado")
    if age_days is not None and age_days > max_age:
        issues.append(f"backup com {age_days:.1f} dias, acima do limite de {max_age}")
    if age_days is not None and age_days < 0:
        issues.append("data do backup está no futuro")
    approved = not issues
    return {
        "backup_id": backup_id,
        "approved": approved,
        "integrity_ok": integrity_ok,
        "tested": tested,
        "age_days": round(age_days, 2) if age_days is not None else None,
        "max_age_days": max_age,
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# Fechamento


def close_incident_with_signoff(incident: Any, reviewer: Any,
                                criteria_met: Any = None) -> dict[str, Any]:
    """Fecha incidente com assinatura de quem revisou e critérios atendidos.

    ``criteria_met`` é a lista de critérios de fechamento
    atendidos (ex.: "erradicação confirmada", "backup validado").
    O fechamento só é válido se houver ao menos um critério e
    um revisor informado.
    """
    incident = _require_dict(incident, "incident")
    reviewer = _require_text(reviewer, "reviewer")
    criteria = (_require_list(criteria_met, "criteria_met")
                if criteria_met is not None else [])
    if not criteria:
        raise ValidationError(
            "é preciso informar ao menos um critério de fechamento atendido")
    return {
        "incident_id": str(incident.get("id") or incident.get("incident_id")
                           or "sem id"),
        "status": "fechado",
        "reviewer": reviewer,
        "criteria_met": [clean_text(str(c)) for c in criteria],
        "criteria_count": len(criteria),
        "closed_at": _iso(datetime.now(timezone.utc)),
    }


def reopen_closed_incident(incident: Any, reason: Any,
                           new_indicators: Any = None) -> dict[str, Any]:
    """Reabre incidente fechado quando surgem novos indicadores.

    ``new_indicators`` é a lista de novos indicadores (hash,
    IP, domínio...) que motivam a reabertura. O incidente
    volta para o status ``reaberto`` com o motivo registrado.
    """
    incident = _require_dict(incident, "incident")
    reason = _require_text(reason, "reason")
    indicators = (_require_list(new_indicators, "new_indicators")
                  if new_indicators is not None else [])
    if not indicators:
        raise ValidationError(
            "é preciso informar ao menos um novo indicador para reabrir")
    return {
        "incident_id": str(incident.get("id") or incident.get("incident_id")
                           or "sem id"),
        "status": "reaberto",
        "reason": reason,
        "new_indicators": [clean_text(str(i)) for i in indicators],
        "new_indicator_count": len(indicators),
        "reopened_at": _iso(datetime.now(timezone.utc)),
    }


__all__ = [
    "record_containment_decision",
    "plan_containment_steps",
    "verify_host_isolation_status",
    "revoke_compromised_credentials",
    "list_affected_assets",
    "scope_incident_blast_radius",
    "identify_patient_zero",
    "plan_eradication_steps",
    "verify_malware_removal",
    "plan_password_reset_scope",
    "plan_credential_rotation",
    "verify_service_restoration",
    "prioritize_recovery_by_criticality",
    "track_recovery_checklist",
    "validate_backup_before_restore",
    "record_eradication_evidence",
    "close_incident_with_signoff",
    "reopen_closed_incident",
]
