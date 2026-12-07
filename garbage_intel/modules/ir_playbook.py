"""Playbooks de resposta a incidentes e exercícios — lote G03 (grupo G).

Modelos de playbook de hunting e de resposta a incidentes,
exercícios de tabletop e simulados, lições aprendidas, itens de
ação pós-incidente, postmortem, biblioteca de padrões de
incidentes, controles preventivos e revisão periódica.

Tudo é offline e somente leitura/escrita em memória: os dados
chegam como dicts entregues pelo operador. Nada acessa rede ou
disco, nada executa ação em sistema nenhum — os playbooks são
orientação textual para a equipe.

Limitação LGPD: este módulo só organiza registros internos do
próprio operador sobre incidentes do seu ambiente. Nada aqui
busca dados de terceiros, nada sai do host e nada serve para
doxxing. O resumo de postmortem remove campos sensíveis antes
de publicar.
"""

from __future__ import annotations

import json
import math
import statistics
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError
from ..offline_common import clean_text

_MAX_ITEMS = 10_000

_INCIDENT_TYPES = {
    "malware": {
        "name": "Malware",
        "phases": ["identificacao", "contencao", "erradicacao",
                   "recuperacao", "licoes_aprendidas"],
        "steps": ["isolar o host afetado", "coletar artefatos para análise",
                  "identificar a família do malware",
                  "remover o artefato de todos os hosts",
                  "redefinir credenciais expostas",
                  "restaurar a partir de backup íntegro"],
    },
    "phishing": {
        "name": "Phishing",
        "phases": ["identificacao", "contencao", "erradicacao",
                   "recuperacao", "licoes_aprendidas"],
        "steps": ["preservar o e-mail original com cabeçalhos",
                  "identificar quem clicou ou respondeu",
                  "bloquear o remetente e os links",
                  "redefinir credenciais das contas afetadas",
                  "orientar os usuários atingidos"],
    },
    "ransomware": {
        "name": "Ransomware",
        "phases": ["identificacao", "contencao", "erradicacao",
                   "recuperacao", "licoes_aprendidas"],
        "steps": ["isolar imediatamente os hosts afetados",
                  "não pagar o resgate sem decisão formal registrada",
                  "identificar o vetor de entrada",
                  "verificar a integridade dos backups",
                  "restaurar sistemas por criticidade",
                  "comunicar as partes afetadas"],
    },
    "vazamento_dados": {
        "name": "Vazamento de dados",
        "phases": ["identificacao", "contencao", "erradicacao",
                   "recuperacao", "licoes_aprendidas"],
        "steps": ["identificar quais dados foram expostos",
                  "revogar o acesso que permitiu o vazamento",
                  "avaliar a obrigação de notificação (LGPD)",
                  "notificar os titulares afetados, se aplicável",
                  "revisar controles de acesso aos dados"],
    },
    "acesso_nao_autorizado": {
        "name": "Acesso não autorizado",
        "phases": ["identificacao", "contencao", "erradicacao",
                   "recuperacao", "licoes_aprendidas"],
        "steps": ["revogar as sessões e credenciais comprometidas",
                  "identificar o ponto de entrada",
                  "revisar logs de autenticação",
                  "reforçar a autenticação multifator",
                  "monitorar recorrência por 30 dias"],
    },
    "ddos": {
        "name": "DDoS",
        "phases": ["identificacao", "contencao", "erradicacao",
                   "recuperacao", "licoes_aprendidas"],
        "steps": ["confirmar que é ataque e não pico legítimo",
                  "acionar a mitigação do provedor/CDN",
                  "bloquear as origens no perímetro",
                  "monitorar a capacidade dos serviços",
                  "documentar o padrão do ataque"],
    },
    "generico": {
        "name": "Genérico",
        "phases": ["identificacao", "contencao", "erradicacao",
                   "recuperacao", "licoes_aprendidas"],
        "steps": ["confirmar o incidente e registrar o horário",
                  "preservar evidências antes de qualquer ação",
                  "conter o impacto",
                  "erradicar a causa",
                  "restaurar o serviço",
                  "registrar lições aprendidas"],
    },
}

_ROOT_CAUSE_CATEGORIES = {
    "falha_humana": ("phishing", "clique", "engenharia social", "erro",
                     "senha fraca", "compartilhamento"),
    "falha_tecnica": ("vulnerabilidade", "patch", "configuração",
                      "atualização", "bug", "falha de software"),
    "falha_processo": ("procedimento", "política", "treinamento",
                       "falta de processo", "aprovação"),
    "falha_controle": ("mfa", "segmentação", "monitoramento", "alerta",
                       "backup", "antivírus", "edr"),
    "fator_externo": ("fornecedor", "terceiro", "cadeia de suprimentos",
                      "0-day", "zero-day"),
}

_CONTROL_SUGGESTIONS = {
    "falha_humana": ["treinamento de conscientização recorrente",
                     "simulação de phishing trimestral",
                     "política de senhas e gerenciador de senhas"],
    "falha_tecnica": ["gestão de patches com prazo por criticidade",
                      "varredura de vulnerabilidades periódica",
                      "revisão de configuração (hardening)"],
    "falha_processo": ["documentar o procedimento e revisar anualmente",
                       "checklist de aprovação para mudanças",
                       "treinamento do processo para a equipe"],
    "falha_controle": ["ativar autenticação multifator em todos os acessos",
                       "revisar regras de alerta e cobertura de detecção",
                       "testar o restore de backup regularmente"],
    "fator_externo": ["avaliar a segurança de fornecedores",
                      "monitorar avisos de vulnerabilidade 0-day",
                      "plano de contingência para falha de terceiro"],
}

_SENSITIVE_KEYS = ("password", "senha", "token", "secret", "segredo",
                   "api_key", "cpf", "cnpj", "credit_card", "cartao",
                   "ssn", "private_key", "chave_privada")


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


def _score_to_level(score: float) -> str:
    """Converte uma pontuação 0-100 em nível de prontidão."""
    if score >= 85:
        return "excelente"
    if score >= 70:
        return "bom"
    if score >= 50:
        return "regular"
    return "insuficiente"


# ---------------------------------------------------------------------------
# Playbooks


def create_hunt_playbook(hypothesis: Any, queries: Any = None,
                         exit_criteria: Any = None,
                         name: Any = None) -> dict[str, Any]:
    """Cria playbook de hunting com hipótese, consultas e critérios de saída.

    ``hypothesis`` é a hipótese a testar; ``queries`` é a lista
    de consultas (texto ou dict com ``name`` e ``query``) e
    ``exit_criteria`` a lista de critérios que encerram a caça
    (ex.: "nenhum evento em 7 dias" ou "hipótese confirmada").
    """
    hypothesis = _require_text(hypothesis, "hypothesis")
    query_list = _require_list(queries, "queries") if queries is not None else []
    criteria = (_require_list(exit_criteria, "exit_criteria")
                if exit_criteria is not None else [])
    normalized_queries = []
    for query in query_list:
        if isinstance(query, dict):
            normalized_queries.append({
                "name": str(query.get("name") or "consulta"),
                "query": str(query.get("query") or ""),
            })
        else:
            normalized_queries.append({"name": "consulta", "query": str(query)})
    return {
        "name": clean_text(name) if name else f"Hunt: {hypothesis[:60]}",
        "type": "hunt_playbook",
        "hypothesis": hypothesis,
        "queries": normalized_queries,
        "exit_criteria": [str(c) for c in criteria],
        "status": "rascunho",
        "steps": [
            "validar a hipótese contra os dados disponíveis",
            "executar as consultas em ordem",
            "registrar achados e falsos positivos",
            "encerrar quando um critério de saída for atendido",
        ],
    }


def create_ir_playbook_template(incident_type: Any,
                                name: Any = None) -> dict[str, Any]:
    """Cria modelo de playbook de resposta por tipo de incidente.

    Tipos conhecidos: malware, phishing, ransomware,
    vazamento_dados, acesso_nao_autorizado, ddos. Tipos
    desconhecidos caem no modelo genérico.
    """
    key = str(incident_type or "generico").strip().lower()
    template = _INCIDENT_TYPES.get(key, _INCIDENT_TYPES["generico"])
    return {
        "name": clean_text(name) if name else f"Playbook: {template['name']}",
        "type": "ir_playbook",
        "incident_type": key if key in _INCIDENT_TYPES else "generico",
        "phases": list(template["phases"]),
        "steps": list(template["steps"]),
        "roles": ["incident_commander", "analista", "comunicacao",
                  "infraestrutura"],
        "checklist": [f"{phase}: {step}" for phase, step in
                      zip(template["phases"], template["steps"])],
        "status": "rascunho",
        "version": 1,
    }


# ---------------------------------------------------------------------------
# Tabletop


def simulate_tabletop_scenario(incident: Any,
                               scenario_name: Any = None) -> dict[str, Any]:
    """Simula cenário de tabletop a partir de um incidente passado.

    Recebe o registro do incidente (dict com ``type``,
    ``description``, ``timeline`` ou ``events``) e gera um
    cenário de exercício com contexto, injeções (eventos que
    surgem durante o exercício) e perguntas de discussão.
    """
    incident = _require_dict(incident, "incident")
    incident_type = str(incident.get("type") or incident.get("incident_type")
                        or "generico").strip().lower()
    template = _INCIDENT_TYPES.get(incident_type, _INCIDENT_TYPES["generico"])
    description = clean_text(str(incident.get("description")
                                 or incident.get("summary")
                                 or "incidente passado sem descrição"))
    events = incident.get("events") or incident.get("timeline") or []
    injections: list[dict[str, Any]] = []
    if isinstance(events, (list, tuple)):
        for index, event in enumerate(events[:5]):
            if isinstance(event, dict):
                injections.append({
                    "order": index + 1,
                    "event": clean_text(str(event.get("description")
                                            or event.get("kind")
                                            or "evento")),
                    "prompt": "O que a equipe faz agora?",
                })
    if not injections:
        injections.append({
            "order": 1,
            "event": "Primeiro alerta chega ao time de plantão.",
            "prompt": "Quem é acionado primeiro e como?",
        })
    return {
        "scenario_name": (clean_text(scenario_name) if scenario_name
                          else f"Tabletop: {template['name']}"),
        "incident_type": incident_type,
        "context": description,
        "injections": injections,
        "discussion_questions": [
            "Quem decide a contenção e com qual autoridade?",
            "Quais evidências precisam ser preservadas antes de agir?",
            "Quem comunica o incidente e para quem?",
            "O que faríamos diferente na próxima vez?",
        ],
        "expected_phases": list(template["phases"]),
    }


def run_tabletop_exercise(scenario: Any, decisions: Any,
                          participants: Any = None) -> dict[str, Any]:
    """Conduz exercício de tabletop registrando decisões e tempos.

    ``scenario`` é o cenário (dict, ver
    :func:`simulate_tabletop_scenario`); ``decisions`` é a
    lista de ``{"decision": ..., "by": ..., "minutes": ...}``
    tomadas durante o exercício. Devolve o registro com duração
    total, decisões ordenadas e cobertura das fases esperadas.
    """
    scenario = _require_dict(scenario, "scenario")
    decision_list = _require_list(decisions, "decisions")
    participant_list = (_require_list(participants, "participants")
                        if participants is not None else [])
    recorded: list[dict[str, Any]] = []
    total_minutes = 0.0
    for decision in decision_list:
        if not isinstance(decision, dict):
            raise ValidationError("cada decisão precisa ser um dicionário")
        minutes = decision.get("minutes", decision.get("elapsed_minutes", 0))
        try:
            minutes = float(minutes)
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                "minutes de cada decisão precisa ser um número") from exc
        if minutes < 0:
            raise ValidationError("minutes não pode ser negativo")
        total_minutes += minutes
        recorded.append({
            "decision": clean_text(str(decision.get("decision") or "")),
            "by": clean_text(str(decision.get("by") or "não informado")),
            "minutes": minutes,
        })
    expected = scenario.get("expected_phases") or []
    covered = []
    if isinstance(expected, (list, tuple)):
        text = " ".join(d["decision"].lower() for d in recorded)
        for phase in expected:
            if str(phase).lower() in text:
                covered.append(str(phase))
    return {
        "scenario_name": str(scenario.get("scenario_name") or "sem nome"),
        "participants": [str(p) for p in participant_list],
        "participant_count": len(participant_list),
        "decisions": recorded,
        "decision_count": len(recorded),
        "total_minutes": total_minutes,
        "phases_covered": covered,
        "phases_expected": list(expected) if isinstance(expected, list) else [],
    }


def score_tabletop_readiness(exercises: Any) -> dict[str, Any]:
    """Pontua a prontidão da equipe a partir dos exercícios realizados.

    Cada exercício (resultado de :func:`run_tabletop_exercise`)
    contribui com: cobertura de fases (40%), decisões
    registradas (30%) e participação (30%). Devolve a pontuação
    0-100, o nível e o detalhe por exercício.
    """
    exercise_list = _require_list(exercises, "exercises")
    if not exercise_list:
        return {"score": 0.0, "level": "insuficiente",
                "exercise_count": 0, "details": []}
    details: list[dict[str, Any]] = []
    scores: list[float] = []
    for exercise in exercise_list:
        if not isinstance(exercise, dict):
            raise ValidationError("cada exercício precisa ser um dicionário")
        expected = exercise.get("phases_expected") or []
        covered = exercise.get("phases_covered") or []
        phase_score = (len(covered) / len(expected) * 40
                       if expected else 20.0)
        decision_count = exercise.get("decision_count", 0)
        decision_score = min(decision_count / 5, 1.0) * 30
        participant_count = exercise.get("participant_count", 0)
        participant_score = min(participant_count / 4, 1.0) * 30
        total = round(phase_score + decision_score + participant_score, 2)
        scores.append(total)
        details.append({
            "scenario_name": str(exercise.get("scenario_name") or "sem nome"),
            "score": total,
            "level": _score_to_level(total),
            "phases_covered": len(covered),
            "phases_expected": len(expected),
            "decision_count": decision_count,
            "participant_count": participant_count,
        })
    average = round(statistics.mean(scores), 2)
    return {
        "score": average,
        "level": _score_to_level(average),
        "exercise_count": len(exercise_list),
        "details": details,
    }


def record_tabletop_findings(exercise: Any, findings: Any) -> dict[str, Any]:
    """Registra achados e lacunas descobertos no exercício de tabletop.

    ``findings`` é a lista de ``{"finding": ..., "severity":
    "baixa"|"media"|"alta"|"critica", "area": ...}``. Devolve o
    registro com os achados classificados por severidade.
    """
    exercise = _require_dict(exercise, "exercise")
    finding_list = _require_list(findings, "findings")
    allowed = {"baixa", "media", "alta", "critica"}
    recorded: list[dict[str, Any]] = []
    by_severity: dict[str, int] = {level: 0 for level in allowed}
    for finding in finding_list:
        if not isinstance(finding, dict):
            raise ValidationError("cada achado precisa ser um dicionário")
        severity = str(finding.get("severity") or "media").strip().lower()
        if severity not in allowed:
            raise ValidationError(f"severity inválida: {severity!r}")
        by_severity[severity] += 1
        recorded.append({
            "finding": clean_text(str(finding.get("finding") or "")),
            "severity": severity,
            "area": clean_text(str(finding.get("area") or "geral")),
        })
    return {
        "scenario_name": str(exercise.get("scenario_name") or "sem nome"),
        "findings": recorded,
        "finding_count": len(recorded),
        "by_severity": by_severity,
        "critical_count": by_severity["critica"],
    }


# ---------------------------------------------------------------------------
# Drills, adoção e melhoria


def schedule_ir_drill(scenario_name: Any, date: Any,
                      participants: Any = None,
                      scenario_type: Any = None) -> dict[str, Any]:
    """Agenda simulado de resposta com cenário, participantes e data.

    A data precisa ser um timestamp válido. Não envia convites
    nem cria eventos de calendário — apenas registra o
    agendamento.
    """
    name = _require_text(scenario_name, "scenario_name")
    moment = _parse_dt(date, "date")
    participant_list = (_require_list(participants, "participants")
                        if participants is not None else [])
    return {
        "scenario_name": name,
        "scenario_type": clean_text(scenario_type) if scenario_type else "tabletop",
        "date": _iso(moment),
        "participants": [str(p) for p in participant_list],
        "participant_count": len(participant_list),
        "status": "agendado",
    }


def track_playbook_adoption(playbooks: Any, incidents: Any) -> dict[str, Any]:
    """Acompanha quais playbooks foram de fato usados em incidentes.

    ``playbooks`` é a lista de playbooks (dicts com ``name`` ou
    ``id``) e ``incidents`` a lista de incidentes (dicts com
    ``playbook`` ou ``playbook_id``). Devolve, por playbook, em
    quantos incidentes ele foi usado e a taxa de adoção.
    """
    playbook_list = _require_list(playbooks, "playbooks")
    incident_list = _require_list(incidents, "incidents")
    usage: dict[str, int] = {}
    for incident in incident_list:
        if not isinstance(incident, dict):
            raise ValidationError("cada incidente precisa ser um dicionário")
        key = incident.get("playbook") or incident.get("playbook_id")
        if key is not None:
            usage[str(key)] = usage.get(str(key), 0) + 1
    total_incidents = len(incident_list)
    result: list[dict[str, Any]] = []
    used = 0
    for playbook in playbook_list:
        if not isinstance(playbook, dict):
            raise ValidationError("cada playbook precisa ser um dicionário")
        key = str(playbook.get("id") or playbook.get("name") or "")
        count = usage.get(key, 0)
        if count:
            used += 1
        result.append({
            "playbook": key,
            "used_in_incidents": count,
            "adoption_rate": round(count / total_incidents, 4)
            if total_incidents else 0.0,
        })
    return {
        "playbooks": result,
        "playbook_count": len(playbook_list),
        "incident_count": total_incidents,
        "used_playbook_count": used,
        "overall_adoption_rate": round(used / len(playbook_list), 4)
        if playbook_list else 0.0,
    }


def suggest_playbook_improvement(playbook: Any, deviations: Any) -> dict[str, Any]:
    """Sugere melhorias no playbook a partir de desvios observados no uso.

    ``deviations`` é a lista de ``{"step": ..., "deviation":
    ..., "reason": ...}``. Agrupa os desvios por passo e sugere
    revisar os passos com mais desvios e os motivos repetidos.
    """
    playbook = _require_dict(playbook, "playbook")
    deviation_list = _require_list(deviations, "deviations")
    by_step: dict[str, list[str]] = {}
    reasons: dict[str, int] = {}
    for deviation in deviation_list:
        if not isinstance(deviation, dict):
            raise ValidationError("cada desvio precisa ser um dicionário")
        step = clean_text(str(deviation.get("step") or "passo não informado"))
        reason = clean_text(str(deviation.get("reason") or "sem motivo"))
        by_step.setdefault(step, []).append(
            clean_text(str(deviation.get("deviation") or "")))
        reasons[reason] = reasons.get(reason, 0) + 1
    suggestions: list[dict[str, Any]] = []
    for step, items in sorted(by_step.items(),
                              key=lambda kv: len(kv[1]), reverse=True):
        suggestions.append({
            "step": step,
            "deviation_count": len(items),
            "suggestion": (f"Revisar o passo '{step}': {len(items)} desvio(s) "
                           "observado(s) no uso real."),
        })
    top_reasons = sorted(reasons.items(), key=lambda kv: kv[1], reverse=True)[:3]
    return {
        "playbook": str(playbook.get("name") or playbook.get("id") or "sem nome"),
        "deviation_count": len(deviation_list),
        "suggestions": suggestions,
        "top_reasons": [{"reason": reason, "count": count}
                        for reason, count in top_reasons],
    }


# ---------------------------------------------------------------------------
# Lições aprendidas e ações


def draft_lessons_learned(incident: Any, findings: Any = None) -> dict[str, Any]:
    """Redige rascunho de lições aprendidas ao fim do incidente.

    Combina o registro do incidente com os achados informados
    e gera seções de "o que funcionou", "o que não funcionou"
    e "o que mudar", a partir de campos do incidente
    (``worked``, ``failed``, ``changes``) ou dos achados.
    """
    incident = _require_dict(incident, "incident")
    finding_list = (_require_list(findings, "findings")
                    if findings is not None else [])
    worked = list(incident.get("worked") or [])
    failed = list(incident.get("failed") or [])
    changes = list(incident.get("changes") or [])
    for finding in finding_list:
        if isinstance(finding, dict):
            text = clean_text(str(finding.get("finding") or ""))
            severity = str(finding.get("severity") or "media").lower()
            if severity in ("alta", "critica"):
                failed.append(text)
                changes.append(f"Corrigir: {text}")
            else:
                worked.append(text)
        else:
            worked.append(clean_text(str(finding)))
    return {
        "incident_id": str(incident.get("id") or incident.get("incident_id")
                           or "sem id"),
        "title": f"Lições aprendidas — {incident.get('type') or 'incidente'}",
        "what_worked": [str(item) for item in worked if item],
        "what_failed": [str(item) for item in failed if item],
        "what_to_change": [str(item) for item in changes if item],
        "status": "rascunho",
    }


def categorize_root_causes(incidents: Any) -> dict[str, Any]:
    """Categoriza causas-raiz dos incidentes para análise de padrões.

    Classifica cada incidente pela causa-raiz informada
    (``root_cause``) em falha humana, técnica, de processo, de
    controle ou fator externo, por palavras-chave. Incidentes
    sem causa informada ficam em ``nao_informada``.
    """
    incident_list = _require_list(incidents, "incidents")
    by_category: dict[str, list[str]] = {name: [] for name in
                                         list(_ROOT_CAUSE_CATEGORIES)
                                         + ["nao_informada", "outra"]}
    for incident in incident_list:
        if not isinstance(incident, dict):
            raise ValidationError("cada incidente precisa ser um dicionário")
        cause = str(incident.get("root_cause") or "").strip().lower()
        incident_id = str(incident.get("id") or incident.get("incident_id")
                          or "sem id")
        if not cause:
            by_category["nao_informada"].append(incident_id)
            continue
        matched = None
        for category, keywords in _ROOT_CAUSE_CATEGORIES.items():
            if any(keyword in cause for keyword in keywords):
                matched = category
                break
        by_category[matched or "outra"].append(incident_id)
    counts = {category: len(ids) for category, ids in by_category.items()}
    top = max(counts.items(), key=lambda kv: kv[1])[0] if incident_list else None
    return {
        "by_category": by_category,
        "counts": counts,
        "incident_count": len(incident_list),
        "top_category": top,
    }


def track_action_items(action_items: Any) -> dict[str, Any]:
    """Acompanha itens de ação pós-incidente com dono e prazo.

    Cada item é ``{"title": ..., "owner": ..., "due": ...,
    "status": "aberto"|"em_andamento"|"concluido"|"atrasado"}``.
    Devolve contagens por status, itens vencidos (prazo passado
    e não concluído) e a taxa de conclusão.
    """
    item_list = _require_list(action_items, "action_items")
    now = datetime.now(timezone.utc)
    by_status: dict[str, int] = {}
    overdue: list[dict[str, Any]] = []
    normalized: list[dict[str, Any]] = []
    done = 0
    for item in item_list:
        if not isinstance(item, dict):
            raise ValidationError("cada item de ação precisa ser um dicionário")
        status = str(item.get("status") or "aberto").strip().lower()
        if status not in ("aberto", "em_andamento", "concluido", "atrasado"):
            raise ValidationError(f"status inválido: {status!r}")
        due = item.get("due") or item.get("due_date")
        due_dt = _parse_dt(due, "due") if due is not None else None
        record = {
            "title": clean_text(str(item.get("title") or "sem título")),
            "owner": clean_text(str(item.get("owner") or "sem dono")),
            "due": _iso(due_dt),
            "status": status,
        }
        normalized.append(record)
        by_status[status] = by_status.get(status, 0) + 1
        if status == "concluido":
            done += 1
        elif due_dt is not None and due_dt < now:
            overdue.append(record)
    return {
        "items": normalized,
        "item_count": len(normalized),
        "by_status": by_status,
        "overdue": overdue,
        "overdue_count": len(overdue),
        "completion_rate": round(done / len(normalized), 4)
        if normalized else 0.0,
    }


def verify_action_item_closure(action_items: Any) -> dict[str, Any]:
    """Verifica se itens de ação foram fechados com evidência.

    Um item concluído precisa ter ``evidence`` (descrição ou
    referência da evidência); itens concluídos sem evidência
    são sinalizados como fechamento inválido.
    """
    item_list = _require_list(action_items, "action_items")
    verified: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    open_items = 0
    for item in item_list:
        if not isinstance(item, dict):
            raise ValidationError("cada item de ação precisa ser um dicionário")
        status = str(item.get("status") or "aberto").strip().lower()
        title = clean_text(str(item.get("title") or "sem título"))
        if status != "concluido":
            open_items += 1
            continue
        evidence = item.get("evidence")
        if evidence is not None and str(evidence).strip():
            verified.append({"title": title,
                             "evidence": clean_text(str(evidence))})
        else:
            invalid.append({"title": title,
                            "reason": "concluído sem evidência registrada"})
    return {
        "verified": verified,
        "verified_count": len(verified),
        "invalid_closures": invalid,
        "invalid_count": len(invalid),
        "open_count": open_items,
    }


# ---------------------------------------------------------------------------
# Postmortem, padrões e controles


def publish_postmortem_summary(incident: Any, lessons: Any = None) -> dict[str, Any]:
    """Publica resumo de postmortem sem dados sensíveis para a organização.

    Monta o resumo a partir do incidente e das lições
    aprendidas, removendo chaves sensíveis (senhas, tokens,
    CPF, chaves privadas) e campos que identifiquem pessoas
    (``reporter``, ``owner`` com dados pessoais). O resultado é
    seguro para circulação interna.
    """
    incident = _require_dict(incident, "incident")
    lesson_list = (_require_list(lessons, "lessons")
                   if lessons is not None else [])

    def _sanitize(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: _sanitize(v) for k, v in value.items()
                    if not any(s in str(k).lower() for s in _SENSITIVE_KEYS)}
        if isinstance(value, list):
            return [_sanitize(v) for v in value]
        return value

    summary = _sanitize({
        "incident_id": incident.get("id") or incident.get("incident_id"),
        "type": incident.get("type") or incident.get("incident_type"),
        "title": incident.get("title") or incident.get("summary"),
        "severity": incident.get("severity"),
        "started": incident.get("started") or incident.get("start"),
        "resolved": incident.get("resolved") or incident.get("end"),
        "impact": incident.get("impact"),
        "root_cause": incident.get("root_cause"),
    })
    summary = {k: v for k, v in summary.items() if v is not None}
    return {
        "postmortem": summary,
        "lessons": [clean_text(str(lesson)) if not isinstance(lesson, dict)
                    else _sanitize(lesson) for lesson in lesson_list],
        "sensitive_fields_removed": True,
        "status": "publicado",
    }


def compare_incidents_for_patterns(incidents: Any) -> dict[str, Any]:
    """Compara incidentes encerrados para achar padrões recorrentes.

    Agrupa por tipo, causa-raiz, vetor e ativo afetado e
    destaca os valores que aparecem em mais de um incidente,
    com contagem e taxa de recorrência.
    """
    incident_list = _require_list(incidents, "incidents")
    fields = ("type", "root_cause", "vector", "asset", "severity")
    patterns: dict[str, dict[str, int]] = {field: {} for field in fields}
    for incident in incident_list:
        if not isinstance(incident, dict):
            raise ValidationError("cada incidente precisa ser um dicionário")
        for field in fields:
            value = incident.get(field) or incident.get(
                {"type": "incident_type"}.get(field, field))
            if value is None or str(value).strip() == "":
                continue
            key = str(value).strip().lower()
            patterns[field][key] = patterns[field].get(key, 0) + 1
    recurring: dict[str, list[dict[str, Any]]] = {}
    for field, counts in patterns.items():
        recurring[field] = [
            {"value": value, "count": count,
             "recurrence_rate": round(count / len(incident_list), 4)}
            for value, count in sorted(counts.items(),
                                       key=lambda kv: kv[1], reverse=True)
            if count > 1
        ]
    total_recurring = sum(len(items) for items in recurring.values())
    return {
        "incident_count": len(incident_list),
        "recurring_patterns": recurring,
        "recurring_pattern_count": total_recurring,
    }


def build_incident_pattern_library(incidents: Any) -> dict[str, Any]:
    """Monta biblioteca de padrões de incidentes observados no ambiente.

    Para cada combinação (tipo, causa-raiz) cria um padrão com
    descrição, frequência, severidade típica e os incidentes
    que o exemplificam. Padrões com um único incidente são
    marcados como emergentes.
    """
    incident_list = _require_list(incidents, "incidents")
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for incident in incident_list:
        if not isinstance(incident, dict):
            raise ValidationError("cada incidente precisa ser um dicionário")
        key = (str(incident.get("type") or "desconhecido").strip().lower(),
               str(incident.get("root_cause") or "desconhecida").strip().lower())
        groups.setdefault(key, []).append(incident)
    patterns: list[dict[str, Any]] = []
    for (incident_type, root_cause), members in sorted(groups.items()):
        severities = [str(m.get("severity") or "").lower() for m in members]
        typical = statistics.mode(severities) if severities else None
        patterns.append({
            "pattern_id": f"{incident_type}::{root_cause}",
            "type": incident_type,
            "root_cause": root_cause,
            "occurrence_count": len(members),
            "typical_severity": typical,
            "incident_ids": [str(m.get("id") or m.get("incident_id")
                                 or "sem id") for m in members],
            "emerging": len(members) == 1,
            "description": (f"Padrão de {incident_type} com causa-raiz "
                            f"'{root_cause}', visto {len(members)} vez(es)."),
        })
    patterns.sort(key=lambda p: p["occurrence_count"], reverse=True)
    return {
        "patterns": patterns,
        "pattern_count": len(patterns),
        "incident_count": len(incident_list),
    }


def suggest_preventive_controls(root_causes: Any) -> dict[str, Any]:
    """Sugere controles preventivos a partir das causas-raiz registradas.

    ``root_causes`` é a lista de causas (texto ou dict com
    ``category``/``root_cause``). Cada categoria de causa-raiz
    mapeia para controles sugeridos; controles repetidos são
    priorizados pela frequência da causa.
    """
    cause_list = _require_list(root_causes, "root_causes")
    counts: dict[str, int] = {}
    for cause in cause_list:
        if isinstance(cause, dict):
            text = str(cause.get("category") or cause.get("root_cause") or "")
        else:
            text = str(cause)
        text = text.strip().lower()
        if not text:
            continue
        matched = None
        if text in _CONTROL_SUGGESTIONS:
            matched = text
        else:
            for category, keywords in _ROOT_CAUSE_CATEGORIES.items():
                if any(keyword in text for keyword in keywords):
                    matched = category
                    break
        counts[matched or "outra"] = counts.get(matched or "outra", 0) + 1
    suggestions: list[dict[str, Any]] = []
    for category, count in sorted(counts.items(),
                                  key=lambda kv: kv[1], reverse=True):
        controls = _CONTROL_SUGGESTIONS.get(category)
        if controls is None:
            controls = ["revisar o processo relacionado e documentar a causa"]
        suggestions.append({
            "root_cause_category": category,
            "occurrence_count": count,
            "controls": list(controls),
        })
    return {
        "suggestions": suggestions,
        "suggestion_count": len(suggestions),
        "root_cause_count": len(cause_list),
    }


def map_lessons_to_controls(lessons: Any, controls: Any) -> dict[str, Any]:
    """Mapeia cada lição aprendida aos controles que ela reforça ou cria.

    ``lessons`` é a lista de lições (texto ou dict) e
    ``controls`` a lista de controles (dict com ``name`` e
    ``keywords``). A ligação é feita por palavras-chave em
    comum; lições sem controle correspondente são listadas
    como órfãs.
    """
    lesson_list = _require_list(lessons, "lessons")
    control_list = _require_list(controls, "controls")
    normalized_controls: list[dict[str, Any]] = []
    for control in control_list:
        if not isinstance(control, dict):
            raise ValidationError("cada controle precisa ser um dicionário")
        name = clean_text(str(control.get("name") or "sem nome"))
        keywords = [str(k).lower() for k in control.get("keywords", ())]
        if not keywords:
            keywords = [word for word in name.lower().split() if len(word) > 3]
        normalized_controls.append({"name": name, "keywords": keywords})
    mappings: list[dict[str, Any]] = []
    orphan_lessons: list[str] = []
    for lesson in lesson_list:
        text = clean_text(str(lesson.get("finding") or lesson.get("lesson")
                              or lesson)) if isinstance(lesson, dict) \
            else clean_text(str(lesson))
        lowered = text.lower()
        matched = [c["name"] for c in normalized_controls
                   if any(keyword in lowered for keyword in c["keywords"])]
        if matched:
            mappings.append({"lesson": text, "controls": matched})
        else:
            orphan_lessons.append(text)
    return {
        "mappings": mappings,
        "mapped_count": len(mappings),
        "orphan_lessons": orphan_lessons,
        "orphan_count": len(orphan_lessons),
    }


# ---------------------------------------------------------------------------
# Revisão e arquivamento


def review_playbook_quarterly(playbooks: Any, quarter: Any = None,
                              year: Any = None) -> dict[str, Any]:
    """Agenda revisão trimestral de playbooks com checklist de validade.

    Para cada playbook, verifica a idade da última revisão
    (``last_reviewed``) e gera um checklist: playbook
    desatualizado (mais de 90 dias), sem dono, sem versão ou
    sem data de revisão. Devolve o agendamento da revisão do
    trimestre e os playbooks que precisam de atenção.
    """
    playbook_list = _require_list(playbooks, "playbooks")
    now = datetime.now(timezone.utc)
    if quarter is None:
        quarter = (now.month - 1) // 3 + 1
    if year is None:
        year = now.year
    try:
        quarter = int(quarter)
        year = int(year)
    except (TypeError, ValueError) as exc:
        raise ValidationError("quarter e year precisam ser números") from exc
    if not 1 <= quarter <= 4:
        raise ValidationError("quarter precisa estar entre 1 e 4")
    review_start = datetime(year, (quarter - 1) * 3 + 1, 1, tzinfo=timezone.utc)
    needs_attention: list[dict[str, Any]] = []
    for playbook in playbook_list:
        if not isinstance(playbook, dict):
            raise ValidationError("cada playbook precisa ser um dicionário")
        issues: list[str] = []
        last = playbook.get("last_reviewed") or playbook.get("updated")
        if last is None:
            issues.append("sem data de última revisão")
        else:
            last_dt = _parse_dt(last, "last_reviewed")
            if (now - last_dt).days > 90:
                issues.append(
                    f"última revisão há {(now - last_dt).days} dias")
        if not playbook.get("owner"):
            issues.append("sem dono definido")
        if playbook.get("version") is None:
            issues.append("sem versão registrada")
        if issues:
            needs_attention.append({
                "playbook": str(playbook.get("name") or playbook.get("id")
                                or "sem nome"),
                "issues": issues,
            })
    return {
        "quarter": quarter,
        "year": year,
        "review_start": _iso(review_start),
        "checklist": ["validar passos contra incidentes recentes",
                      "confirmar dono e versão de cada playbook",
                      "incorporar lições aprendidas do trimestre",
                      "arquivar playbooks obsoletos"],
        "playbook_count": len(playbook_list),
        "needs_attention": needs_attention,
        "needs_attention_count": len(needs_attention),
    }


def archive_old_playbooks(playbooks: Any, cutoff_date: Any) -> dict[str, Any]:
    """Arquiva playbooks obsoletos mantendo histórico de versões.

    Playbooks cuja última atualização (``updated`` ou
    ``last_reviewed``) é anterior a ``cutoff_date`` — ou sem
    data de atualização — são arquivados com a versão
    preservada; os demais permanecem ativos.
    """
    playbook_list = _require_list(playbooks, "playbooks")
    cutoff = _parse_dt(cutoff_date, "cutoff_date")
    archived: list[dict[str, Any]] = []
    active: list[dict[str, Any]] = []
    for playbook in playbook_list:
        if not isinstance(playbook, dict):
            raise ValidationError("cada playbook precisa ser um dicionário")
        last = playbook.get("updated") or playbook.get("last_reviewed")
        last_dt = _parse_dt(last, "updated") if last is not None else None
        record = {
            "name": str(playbook.get("name") or playbook.get("id")
                        or "sem nome"),
            "version": playbook.get("version"),
            "last_updated": _iso(last_dt),
        }
        if last_dt is None or last_dt < cutoff:
            archived.append(record)
        else:
            active.append(record)
    return {
        "archived": archived,
        "archived_count": len(archived),
        "active": active,
        "active_count": len(active),
        "cutoff_date": _iso(cutoff),
    }


__all__ = [
    "create_hunt_playbook",
    "create_ir_playbook_template",
    "simulate_tabletop_scenario",
    "run_tabletop_exercise",
    "score_tabletop_readiness",
    "record_tabletop_findings",
    "schedule_ir_drill",
    "track_playbook_adoption",
    "suggest_playbook_improvement",
    "draft_lessons_learned",
    "categorize_root_causes",
    "track_action_items",
    "verify_action_item_closure",
    "publish_postmortem_summary",
    "compare_incidents_for_patterns",
    "build_incident_pattern_library",
    "suggest_preventive_controls",
    "map_lessons_to_controls",
    "review_playbook_quarterly",
    "archive_old_playbooks",
]
