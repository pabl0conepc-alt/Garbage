"""Modelos de relatório da workstation.

Modelos com seções e variáveis ``{{nome}}`` que geram rascunhos de
relatório a partir de um caso, com capa, sumário automático e legendas
numeradas de figuras e tabelas. Tudo em memória, só biblioteca padrão.
"""

from __future__ import annotations

import copy
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_report_template",
    "clone_report_template",
    "validate_report_template",
    "apply_report_template",
    "create_report_cover_page",
    "add_table_of_contents",
    "add_figure_caption",
    "add_table_caption",
]

_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")

# Variáveis que todo relatório pode usar.
BUILTIN_VARIABLES = frozenset(
    {"titulo", "caso_id", "operador", "data", "classificacao", "versao"}
)


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _variables_in(text: str) -> set[str]:
    """Devolve o conjunto de variáveis ``{{x}}`` presentes no texto."""
    return set(_VAR_RE.findall(text or ""))


def create_report_template(
    name: str,
    sections: list[dict[str, Any]],
    *,
    variables: list[str] | None = None,
    description: str = "",
) -> dict[str, Any]:
    """Cria um modelo de relatório com seções e variáveis.

    Cada seção é ``{"title": str, "body": str}`` e o corpo pode usar
    variáveis ``{{nome}}``. As variáveis declaradas somam-se às
    embutidas (titulo, caso_id, operador, data, classificacao, versao).
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name é obrigatório", field="name")
    if not isinstance(sections, list) or not sections:
        raise ValidationError("sections não pode ser vazio", field="sections")
    titles: list[str] = []
    for section in sections:
        if not isinstance(section, dict) or not section.get("title"):
            raise ValidationError("cada seção precisa de 'title'", field="sections")
        if not isinstance(section.get("body", ""), str):
            raise ValidationError("o 'body' da seção deve ser texto", field="sections")
        titles.append(section["title"])
    if len(set(titles)) != len(titles):
        raise ValidationError("títulos de seção duplicados", field="sections")
    declared = set(variables or [])
    for var in declared:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var):
            raise ValidationError(f"variável inválida: {var!r}", field="variables")
    used: set[str] = set()
    for section in sections:
        used |= _variables_in(section.get("body", ""))
    available = set(BUILTIN_VARIABLES) | declared
    unknown = used - available
    if unknown:
        raise ValidationError(
            f"variáveis usadas mas não declaradas: {sorted(unknown)}", field="variables"
        )
    return {
        "id": f"tpl-{uuid.uuid4().hex[:12]}",
        "name": name.strip(),
        "description": description,
        "sections": copy.deepcopy(sections),
        "variables": sorted(available),
        "created_at": _now_iso(),
        "version": 1,
    }


def clone_report_template(
    template: dict[str, Any], *, new_name: str | None = None
) -> dict[str, Any]:
    """Duplica um modelo para adaptação, sem alterar o original."""
    if not isinstance(template, dict) or not template.get("sections"):
        raise ValidationError("template inválido", field="template")
    clone = copy.deepcopy(template)
    clone["id"] = f"tpl-{uuid.uuid4().hex[:12]}"
    clone["name"] = new_name.strip() if new_name and new_name.strip() else f"{template['name']} (cópia)"
    clone["created_at"] = _now_iso()
    clone["version"] = 1
    return clone


def validate_report_template(
    template: dict[str, Any], *, available_variables: list[str] | None = None
) -> dict[str, Any]:
    """Valida o modelo contra o esquema e as variáveis disponíveis.

    Confere nome, seções (título e corpo), variáveis declaradas e se
    todas as variáveis usadas no corpo existem no conjunto disponível
    (declaradas + embutidas + ``available_variables``). Devolve
    ``{"valid": bool, "problems": [...]}``.
    """
    problems: list[str] = []
    if not isinstance(template, dict):
        return {"valid": False, "problems": ["template deve ser um dicionário"]}
    if not template.get("name"):
        problems.append("name é obrigatório")
    sections = template.get("sections")
    if not isinstance(sections, list) or not sections:
        problems.append("sections não pode ser vazio")
        return {"valid": False, "problems": problems}
    titles: list[str] = []
    used: set[str] = set()
    for index, section in enumerate(sections):
        if not isinstance(section, dict):
            problems.append(f"seção {index}: deve ser um dicionário")
            continue
        if not section.get("title"):
            problems.append(f"seção {index}: title é obrigatório")
        else:
            titles.append(section["title"])
        if not isinstance(section.get("body", ""), str):
            problems.append(f"seção {index}: body deve ser texto")
        used |= _variables_in(section.get("body", ""))
    if len(set(titles)) != len(titles):
        problems.append("títulos de seção duplicados")
    available = set(template.get("variables") or []) | set(BUILTIN_VARIABLES)
    available |= set(available_variables or [])
    unknown = used - available
    if unknown:
        problems.append(f"variáveis desconhecidas: {sorted(unknown)}")
    return {"valid": not problems, "problems": problems}


def apply_report_template(
    template: dict[str, Any], case_data: dict[str, Any]
) -> dict[str, Any]:
    """Aplica o modelo a um caso, gerando um rascunho.

    Substitui cada ``{{variavel}}`` pelo valor de ``case_data`` (ou
    pelo valor padrão vazio). Variáveis sem valor são listadas em
    ``missing_variables``; o rascunho marca o trecho como
    ``{{variavel}}`` para revisão do operador.
    """
    validation = validate_report_template(template)
    if not validation["valid"]:
        raise ValidationError(
            "template inválido: " + "; ".join(validation["problems"]), field="template"
        )
    if not isinstance(case_data, dict):
        raise ValidationError("case_data deve ser um dicionário", field="case_data")
    missing: set[str] = set()
    rendered_sections: list[dict[str, Any]] = []
    for section in template["sections"]:
        def _replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in case_data:
                missing.add(name)
                return match.group(0)
            return str(case_data[name])

        rendered_sections.append(
            {
                "title": section["title"],
                "body": _VAR_RE.sub(_replace, section.get("body", "")),
            }
        )
    return {
        "template_id": template.get("id"),
        "template_name": template.get("name"),
        "case_id": case_data.get("caso_id"),
        "generated_at": _now_iso(),
        "status": "rascunho",
        "sections": rendered_sections,
        "missing_variables": sorted(missing),
    }


def create_report_cover_page(
    title: str,
    *,
    classification: str = "interno",
    case_id: str | None = None,
    operator: str | None = None,
    version: str = "1.0",
    date: str | None = None,
) -> dict[str, Any]:
    """Gera a capa do relatório com título, classificação e controle.

    A classificação deve ser uma de ``publico``, ``interno``,
    ``confidencial`` ou ``restrito``.
    """
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("title é obrigatório", field="title")
    allowed = frozenset({"publico", "interno", "confidencial", "restrito"})
    if classification not in allowed:
        raise ValidationError(f"classificacao inválida: {classification!r}", field="classification")
    return {
        "title": title.strip(),
        "classification": classification,
        "case_id": case_id,
        "operator": operator,
        "version": version,
        "date": date or _now_iso()[:10],
    }


def add_table_of_contents(
    sections: list[dict[str, Any]], *, start_page: int = 1
) -> list[dict[str, Any]]:
    """Gera o sumário automático do relatório.

    Cada entrada tem título, nível (``level`` da seção, padrão 1) e
    página estimada (1 página por seção, a partir de ``start_page``).
    """
    if not isinstance(sections, list) or not sections:
        raise ValidationError("sections não pode ser vazio", field="sections")
    if not isinstance(start_page, int) or start_page < 1:
        raise ValidationError("start_page deve ser >= 1", field="start_page")
    toc: list[dict[str, Any]] = []
    page = start_page
    for section in sections:
        if not isinstance(section, dict) or not section.get("title"):
            raise ValidationError("cada seção precisa de 'title'", field="sections")
        level = section.get("level", 1)
        if not isinstance(level, int) or level < 1:
            raise ValidationError("level da seção deve ser >= 1", field="sections")
        toc.append({"title": section["title"], "level": level, "page": page})
        page += 1
    return toc


def add_figure_caption(
    state: dict[str, Any], description: str, *, title: str | None = None
) -> dict[str, Any]:
    """Adiciona uma legenda numerada a uma figura do relatório.

    O contador ``figure_count`` vive em ``state`` (atualizado in place)
    e a legenda sai como ``"Figura N: descrição"``.
    """
    if not isinstance(state, dict):
        raise ValidationError("state deve ser um dicionário", field="state")
    if not isinstance(description, str) or not description.strip():
        raise ValidationError("description é obrigatória", field="description")
    count = int(state.get("figure_count", 0)) + 1
    state["figure_count"] = count
    caption = f"Figura {count}: {description.strip()}"
    if title:
        caption = f"Figura {count} — {title.strip()}: {description.strip()}"
    entry = {"kind": "figura", "number": count, "caption": caption}
    state.setdefault("captions", []).append(entry)
    return entry


def add_table_caption(
    state: dict[str, Any], description: str, *, title: str | None = None
) -> dict[str, Any]:
    """Adiciona uma legenda numerada a uma tabela do relatório.

    O contador ``table_count`` vive em ``state`` (atualizado in place)
    e a legenda sai como ``"Tabela N: descrição"``.
    """
    if not isinstance(state, dict):
        raise ValidationError("state deve ser um dicionário", field="state")
    if not isinstance(description, str) or not description.strip():
        raise ValidationError("description é obrigatória", field="description")
    count = int(state.get("table_count", 0)) + 1
    state["table_count"] = count
    caption = f"Tabela {count}: {description.strip()}"
    if title:
        caption = f"Tabela {count} — {title.strip()}: {description.strip()}"
    entry = {"kind": "tabela", "number": count, "caption": caption}
    state.setdefault("captions", []).append(entry)
    return entry
