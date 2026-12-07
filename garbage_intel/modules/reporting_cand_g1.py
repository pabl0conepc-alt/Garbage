"""Relatórios de hunting e de resposta a incidentes (grupo G, lote G04).

Gera o relatório de campanha de hunting (hipóteses e achados), o
relatório final do incidente (linha do tempo e lições) e o resumo
executivo de incidentes para liderança, em linguagem simples e sem
jargão técnico.

Tudo aqui é offline e só biblioteca padrão: os dados entram como dicts
já fornecidos pelo operador; nenhuma função faz requisição de rede nem
executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: os relatórios reproduzem apenas os dados do incidente
ou da caça fornecidos pelo operador. Antes de circular um relatório
fora da equipe, remova dados pessoais com as funções de redação do
módulo de dossiê; nenhuma função aqui resolve pessoas nem busca dados
pessoais.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "render_hunt_report",
    "render_incident_report",
    "generate_executive_ir_summary",
]

_SEVERITY_ORDER = {"P1": 0, "critical": 0, "crítica": 0,
                   "P2": 1, "high": 1, "alta": 1,
                   "P3": 2, "medium": 2, "média": 2,
                   "P4": 3, "low": 3, "baixa": 3}
_SEVERITY_LABEL = {"P1": "crítica", "critical": "crítica", "crítica": "crítica",
                   "P2": "alta", "high": "alta", "alta": "alta",
                   "P3": "média", "medium": "média", "média": "média",
                   "P4": "baixa", "low": "baixa", "baixa": "baixa"}


def _require_mapping(value: Any, name: str) -> dict[str, Any]:
    """Valida que ``value`` é um dict e devolve uma cópia profunda."""
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida que ``value`` é uma lista e devolve uma cópia profunda."""
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list")
    return copy.deepcopy(value)


def _clean(value: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))[:limit]


def _section(lines: list[str], title: str) -> None:
    """Adiciona um título de seção Markdown à lista de linhas."""
    lines += ["", f"## {title}", ""]


def _bullet_list(lines: list[str], items: list[Any], empty: str = "(vazio)") -> None:
    """Adiciona uma lista de itens como marcadores, ou o texto de vazio."""
    if not items:
        lines.append(empty)
        return
    for item in items:
        if isinstance(item, dict):
            text = _clean(item.get("description") or item.get("title") or
                          item.get("name") or item.get("text") or "")
            extra = _clean(item.get("detail") or item.get("value") or "")
            lines.append(f"- {text}" + (f" — {extra}" if extra and extra != text else ""))
        else:
            lines.append(f"- {_clean(item)}")


def render_hunt_report(hunt: Any) -> str:
    """Gera o relatório de campanha de hunting com hipóteses e achados.

    ``hunt`` traz ``name`` e ``hypothesis`` (obrigatórios) e, quando
    houver, ``scope``, ``techniques``, ``findings``, ``indicators``,
    ``conclusion``, ``analyst`` e datas de início/fim. O relatório sai
    em Markdown com objetivo, hipótese, escopo, técnicas investigadas,
    achados, indicadores e conclusão.
    """
    hunt = _require_mapping(hunt, "hunt")
    name = str(hunt.get("name") or hunt.get("title") or "").strip()
    if not name:
        raise ValidationError("hunt must have a non-empty 'name'")
    hypothesis = str(hunt.get("hypothesis") or "").strip()
    if not hypothesis:
        raise ValidationError("hunt must have a non-empty 'hypothesis'")
    lines = [f"# Relatório de hunting — {_clean(name)}", ""]
    analyst = str(hunt.get("analyst") or "").strip()
    started = str(hunt.get("started_at") or hunt.get("start") or "").strip()
    ended = str(hunt.get("ended_at") or hunt.get("end") or "").strip()
    if analyst:
        lines.append(f"**Analista:** {_clean(analyst)}")
    if started or ended:
        lines.append(f"**Período:** {_clean(started) or '?'} a {_clean(ended) or '?'}")
    if lines[-1] != "":
        lines.append("")
    _section(lines, "Hipótese")
    lines.append(_clean(hypothesis))
    _section(lines, "Escopo")
    scope = hunt.get("scope")
    if isinstance(scope, list):
        _bullet_list(lines, scope, "(escopo não informado)")
    elif scope:
        lines.append(_clean(scope))
    else:
        lines.append("(escopo não informado)")
    _section(lines, "Técnicas investigadas")
    _bullet_list(lines, hunt.get("techniques", []) or [], "(nenhuma técnica registrada)")
    _section(lines, "Achados")
    findings = hunt.get("findings", []) or []
    _bullet_list(lines, findings, "(nenhum achado — hipótese não confirmada)")
    _section(lines, "Indicadores")
    _bullet_list(lines, hunt.get("indicators", []) or hunt.get("iocs", []) or [],
                 "(nenhum indicador coletado)")
    _section(lines, "Conclusão")
    lines.append(_clean(hunt.get("conclusion") or
                        ("Hipótese confirmada." if findings else "Hipótese não confirmada.")))
    return "\n".join(lines) + "\n"


def render_incident_report(incident: Any) -> str:
    """Gera o relatório final do incidente com linha do tempo e lições.

    ``incident`` traz ``id`` e ``title`` (obrigatórios) e, quando houver,
    ``severity``, ``status``, ``summary``, ``timeline``, ``impact``,
    ``root_cause``, ``iocs``, ``assets``, ``actions`` e
    ``lessons_learned``. O relatório sai em Markdown com resumo, linha
    do tempo em tabela, impacto, causa raiz, ações e lições aprendidas.
    """
    incident = _require_mapping(incident, "incident")
    incident_id = str(incident.get("id") or "").strip()
    if not incident_id:
        raise ValidationError("incident must have a non-empty 'id'")
    title = str(incident.get("title") or "").strip()
    if not title:
        raise ValidationError("incident must have a non-empty 'title'")
    lines = [f"# Relatório de incidente {incident_id} — {_clean(title)}", "",
             f"- **Severidade:** {_clean(incident.get('severity') or '')}",
             f"- **Status:** {_clean(incident.get('status') or '')}",
             f"- **Aberto em:** {_clean(incident.get('opened_at') or incident.get('timestamp') or '')}",
             ""]
    _section(lines, "Resumo")
    lines.append(_clean(incident.get("summary") or incident.get("description") or "(sem resumo)"))
    _section(lines, "Linha do tempo")
    timeline = incident.get("timeline", []) or []
    if timeline:
        lines.append("| Quando | Evento |")
        lines.append("| --- | --- |")
        for event in timeline:
            if isinstance(event, dict):
                lines.append(f"| {_clean(event.get('timestamp') or event.get('time') or '')} | "
                             f"{_clean(event.get('description') or event.get('event') or '')} |")
    else:
        lines.append("(vazio)")
    _section(lines, "Impacto")
    impact = incident.get("impact")
    if isinstance(impact, dict):
        for key in ("confidentiality", "integrity", "availability", "total"):
            if key in impact:
                lines.append(f"- **{key}:** {_clean(impact[key])}")
        if impact.get("impact"):
            lines.append(f"- **Avaliação:** {_clean(impact['impact'])}")
    elif impact:
        lines.append(_clean(impact))
    else:
        lines.append("(impacto não avaliado)")
    _section(lines, "Causa raiz")
    lines.append(_clean(incident.get("root_cause") or "(causa raiz não determinada)"))
    _section(lines, "Indicadores de comprometimento")
    _bullet_list(lines, incident.get("iocs", []) or incident.get("indicators", []) or [],
                 "(nenhum indicador registrado)")
    _section(lines, "Ativos afetados")
    _bullet_list(lines, incident.get("assets", []) or [], "(nenhum ativo registrado)")
    _section(lines, "Ações tomadas")
    _bullet_list(lines, incident.get("actions", []) or [], "(nenhuma ação registrada)")
    _section(lines, "Lições aprendidas")
    _bullet_list(lines, incident.get("lessons_learned", []) or incident.get("lessons") or [],
                 "(nenhuma lição registrada)")
    return "\n".join(lines) + "\n"


def generate_executive_ir_summary(incidents: Any) -> dict[str, Any]:
    """Gera o resumo executivo de incidentes para liderança, sem jargão.

    ``incidents`` é a lista de incidentes (dicts com ``id``, ``title``,
    ``severity`` e ``status``). O texto usa linguagem simples — severidade
    vira ``crítica/alta/média/baixa`` e o status vira ``aberto``/``em
    andamento``/``resolvido`` — e destaca os incidentes mais graves.
    Devolve o texto, os totais por severidade e os principais incidentes.
    Sem incidentes, devolve um resumo de período sem ocorrências.
    """
    incidents = _require_list(incidents, "incidents")
    by_severity: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for incident in incidents:
        if not isinstance(incident, dict):
            raise ValidationError("incidents must be dicts")
        severity = _SEVERITY_LABEL.get(str(incident.get("severity") or "").strip(), "média")
        by_severity[severity] = by_severity.get(severity, 0) + 1
        status = str(incident.get("status") or "").strip().lower()
        status_label = ("resolvido" if status in ("closed", "fechado", "recovered", "recuperado")
                        else "em andamento" if status in ("investigating", "contained", "open", "aberto", "em investigação", "contido")
                        else "aberto")
        by_status[status_label] = by_status.get(status_label, 0) + 1
    ranked = sorted(
        incidents,
        key=lambda i: (_SEVERITY_ORDER.get(str(i.get("severity") or "").strip(), 2),
                       str(i.get("id") or "")))
    top = [{"id": str(i.get("id") or ""), "title": str(i.get("title") or ""),
            "severity": _SEVERITY_LABEL.get(str(i.get("severity") or "").strip(), "média"),
            "status": str(i.get("status") or "")} for i in ranked[:3]]
    lines = ["# Resumo executivo — incidentes de segurança", ""]
    if not incidents:
        lines.append("Nenhum incidente registrado no período.")
    else:
        lines.append(f"Foram registrados {len(incidents)} incidente(s) no período: "
                     + ", ".join(f"{count} de gravidade {label}"
                                 for label, count in sorted(by_severity.items())) + ".")
        open_count = by_status.get("em andamento", 0) + by_status.get("aberto", 0)
        lines.append(f"{open_count} ainda precisam de atenção; "
                     f"{by_status.get('resolvido', 0)} já foram resolvidos.")
        if top:
            lines.append("")
            lines.append("Principais casos:")
            for item in top:
                lines.append(f"- {item['id']} ({item['severity']}): {item['title']}.")
    return {"text": "\n".join(lines) + "\n",
            "total": len(incidents),
            "by_severity": dict(sorted(by_severity.items())),
            "by_status": dict(sorted(by_status.items())),
            "top_incidents": top}
