"""Modelos de prompt reutilizáveis do assistente (lote J05, grupo J).

Modelos em memória (dicionário passado pelo chamador): nada é persistido
nem enviado a provedor remoto por este módulo. As variáveis de um modelo
são marcadas como ``{nome}`` no corpo do texto.

Limitação LGPD: modelos não devem conter dados pessoais de titulares;
só texto genérico de instrução e variáveis preenchidas pelo operador
no momento do uso, com base legal do caso.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_prompt_template",
    "list_prompt_templates",
    "share_prompt_template",
    "evaluate_prompt_template",
    "suggest_prompt_improvement",
]

_VARIABLE_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_MAX_BODY = 20000


def _check_store(store: Any) -> dict:
    """Valida que a loja de modelos é um dicionário."""
    if not isinstance(store, dict):
        raise ValidationError("store precisa ser um dicionário")
    return store


def create_prompt_template(
    store: dict,
    name: str,
    category: str,
    body: str,
    variables: list[str] | None = None,
    description: str = "",
) -> dict[str, Any]:
    """Cria um modelo de prompt reutilizável com variáveis.

    As variáveis declaradas precisam cobrir todos os marcadores
    ``{nome}`` presentes no corpo; marcadores não declarados causam
    ``ValidationError``.
    """
    _check_store(store)
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name não pode ser vazio")
    if not isinstance(category, str) or not category.strip():
        raise ValidationError("category não pode ser vazia")
    if not isinstance(body, str) or not body.strip():
        raise ValidationError("body não pode ser vazio")
    if len(body) > _MAX_BODY:
        raise ValidationError("body excede o tamanho máximo permitido")
    declared = list(variables or [])
    if len(set(declared)) != len(declared):
        raise ValidationError("variables contém nomes repetidos")
    used = sorted(set(_VARIABLE_RE.findall(body)))
    missing = [v for v in used if v not in declared]
    if missing:
        raise ValidationError(f"variáveis usadas e não declaradas: {missing}")
    unused = [v for v in declared if v not in used]
    key = name.strip()
    if key in store:
        raise ValidationError(f"modelo já existe: {key}")
    template = {
        "name": key,
        "category": category.strip(),
        "body": body,
        "variables": declared,
        "unused_variables": unused,
        "description": description,
        "version": 1,
    }
    store[key] = template
    return dict(template)


def list_prompt_templates(store: dict, category: str | None = None) -> list[dict[str, Any]]:
    """Lista modelos de prompt, opcionalmente filtrados por categoria."""
    _check_store(store)
    items = [dict(t) for t in store.values()]
    if category is not None:
        items = [t for t in items if t["category"] == category]
    return sorted(items, key=lambda t: (t["category"], t["name"]))


def share_prompt_template(
    template: dict, case_id: str, operator: str, note: str = ""
) -> dict[str, Any]:
    """Compartilha um modelo de prompt com um caso.

    Devolve apenas um registro de compartilhamento (quem, quando e com
    qual caso); o corpo do modelo não é copiado para fora da loja.
    """
    if not isinstance(template, dict) or "name" not in template:
        raise ValidationError("template inválido")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValidationError("case_id não pode ser vazio")
    if not isinstance(operator, str) or not operator.strip():
        raise ValidationError("operator não pode ser vazio")
    return {
        "template": template["name"],
        "template_version": template.get("version", 1),
        "case_id": case_id.strip(),
        "shared_by": operator.strip(),
        "note": note,
        "shared": True,
    }


def evaluate_prompt_template(
    template: dict, examples: list[dict[str, Any]]
) -> dict[str, Any]:
    """Avalia a qualidade de um modelo com exemplos de teste.

    Cada exemplo tem ``inputs`` (valores das variáveis) e ``expected``
    (palavras-chave esperadas na saída). Como não há modelo aqui, a
    avaliação é estrutural: renderização sem variável faltante e
    cobertura das palavras-chave no corpo renderizado.
    """
    if not isinstance(template, dict) or "body" not in template:
        raise ValidationError("template inválido")
    if not isinstance(examples, list) or not examples:
        raise ValidationError("examples precisa ser uma lista não vazia")
    body = template["body"]
    rendered_ok = 0
    keyword_hits = 0
    keyword_total = 0
    failures: list[str] = []
    for index, example in enumerate(examples):
        if not isinstance(example, dict):
            raise ValidationError(f"exemplo {index} inválido")
        inputs = example.get("inputs") or {}
        try:
            rendered = body.format(**inputs)
        except KeyError as exc:
            failures.append(f"exemplo {index}: variável ausente {exc}")
            continue
        rendered_ok += 1
        expected = example.get("expected") or []
        lowered = rendered.lower()
        for keyword in expected:
            keyword_total += 1
            if str(keyword).lower() in lowered:
                keyword_hits += 1
    total = len(examples)
    coverage = keyword_hits / keyword_total if keyword_total else 1.0
    score = round(100 * (0.5 * rendered_ok / total + 0.5 * coverage), 2)
    return {
        "template": template.get("name"),
        "examples": total,
        "rendered_ok": rendered_ok,
        "keyword_hits": keyword_hits,
        "keyword_total": keyword_total,
        "coverage": round(coverage, 4),
        "score": score,
        "failures": failures,
        "verdict": "bom" if score >= 80 else "regular" if score >= 50 else "ruim",
    }


def suggest_prompt_improvement(
    template: dict, responses: list[str]
) -> list[dict[str, str]]:
    """Sugere melhorias de prompt com base nas respostas observadas.

    Heurísticas locais, sem LLM: respostas vazias, muito longas,
    variáveis não usadas e corpo sem instrução explícita geram
    sugestões concretas.
    """
    if not isinstance(template, dict) or "body" not in template:
        raise ValidationError("template inválido")
    if not isinstance(responses, list):
        raise ValidationError("responses precisa ser uma lista")
    suggestions: list[dict[str, str]] = []
    body = template["body"]
    if template.get("unused_variables"):
        suggestions.append({
            "type": "variavel_nao_usada",
            "suggestion": f"Remover ou usar as variáveis: {', '.join(template['unused_variables'])}",
        })
    if not re.search(r"(?i)\b(responda|liste|explique|classifique|resuma|identifique)\b", body):
        suggestions.append({
            "type": "sem_verbo_de_instrucao",
            "suggestion": "Incluir um verbo de instrução explícito (ex.: 'Resuma...', 'Liste...').",
        })
    if responses:
        empty = sum(1 for r in responses if not str(r).strip())
        if empty:
            suggestions.append({
                "type": "respostas_vazias",
                "suggestion": f"{empty} resposta(s) vazia(s): explicitar o formato esperado no prompt.",
            })
        lengths = [len(str(r)) for r in responses]
        avg = sum(lengths) / len(lengths)
        if avg > 2000:
            suggestions.append({
                "type": "respostas_longas",
                "suggestion": "Respostas em média muito longas: pedir limite de tamanho ou formato em tópicos.",
            })
        if len(set(str(r).strip().lower() for r in responses)) == 1 and len(responses) > 1:
            suggestions.append({
                "type": "respostas_identicas",
                "suggestion": "Respostas idênticas: variar os exemplos ou pedir justificativa por item.",
            })
    if not suggestions:
        suggestions.append({
            "type": "sem_achados",
            "suggestion": "Nenhum problema detectado nas heurísticas locais.",
        })
    return suggestions
