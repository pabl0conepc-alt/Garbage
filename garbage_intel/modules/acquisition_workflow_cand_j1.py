"""Auditoria do fluxo de aquisição de ponta a ponta (lote J05, grupo J).

Um único verificador que percorre as etapas do fluxo de aquisição
(planejamento, bloqueio de escrita, imagem, hash, recibo, custódia)
e emite achados e veredito. Só analisa os registros fornecidos;
não acessa dispositivos nem executa ferramentas.

Limitação LGPD: os achados citam apenas identificadores de etapa e
hashes; nenhum dado pessoal de titulares aparece no relatório.
"""

from __future__ import annotations

from typing import Any

from ..errors import ValidationError

__all__ = ["audit_acquisition_workflow"]

_REQUIRED_STEPS = ["planejamento", "bloqueio_escrita", "imagem", "hash", "recibo", "custodia"]


def audit_acquisition_workflow(steps: list[dict[str, Any]]) -> dict[str, Any]:
    """Audita o fluxo de aquisição de ponta a ponta.

    Cada etapa informa ``name``, ``status`` (``ok``/``falha``/
    ``pendente``) e, quando aplicável, ``hash`` e ``operator``.
    Devolve achados por etapa, etapas ausentes e o veredito geral.
    """
    if not isinstance(steps, list) or not steps:
        raise ValidationError("steps precisa ser uma lista não vazia")
    findings: list[dict[str, str]] = []
    seen: list[str] = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict) or "name" not in step or "status" not in step:
            raise ValidationError(f"etapa {index} inválida")
        name = step["name"]
        seen.append(name)
        status = step["status"]
        if status not in {"ok", "falha", "pendente"}:
            raise ValidationError(f"status inválido na etapa {name}: {status}")
        if status == "falha":
            findings.append({"step": name, "severity": "alta", "finding": "etapa com falha registrada"})
        elif status == "pendente":
            findings.append({"step": name, "severity": "media", "finding": "etapa pendente de execução"})
        if name in {"imagem", "hash", "recibo"} and status == "ok" and not step.get("hash"):
            findings.append({"step": name, "severity": "alta", "finding": "etapa concluída sem hash registrado"})
        if status == "ok" and not step.get("operator"):
            findings.append({"step": name, "severity": "baixa", "finding": "etapa sem operador responsável registrado"})
    missing = [s for s in _REQUIRED_STEPS if s not in seen]
    for step_name in missing:
        findings.append({"step": step_name, "severity": "alta", "finding": "etapa obrigatória ausente do fluxo"})
    duplicates = sorted({s for s in seen if seen.count(s) > 1})
    for step_name in duplicates:
        findings.append({"step": step_name, "severity": "media", "finding": "etapa registrada mais de uma vez"})
    high = sum(1 for f in findings if f["severity"] == "alta")
    verdict = "reprovado" if high else "aprovado_com_ressalvas" if findings else "aprovado"
    return {
        "steps_checked": len(steps),
        "missing_steps": missing,
        "duplicate_steps": duplicates,
        "findings": findings,
        "findings_count": len(findings),
        "verdict": verdict,
    }
