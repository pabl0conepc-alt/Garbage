"""Construção de dossiês de investigação (grupo J, lote J03).

Estruturas em memória, offline, só biblioteca padrão: estrutura de
capítulos e seções, anexo de evidências com hash e referência de
custódia, citações de fonte com paginação e data de acesso, bibliografia,
exportação/importação de pacote verificável por hash, mescla de dossiês
e arquivamento com selo de integridade.

Limitação LGPD: o dossiê só reúne material que o operador já coletou
por meios lícitos; nada aqui coleta dado novo nem expõe dado pessoal
além do conteúdo que o operador inseriu.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ..errors import NotFoundError, ValidationError

__all__ = [
    "create_dossier_outline",
    "add_dossier_section",
    "reorder_dossier_sections",
    "attach_evidence_to_dossier",
    "cite_source_in_dossier",
    "build_source_bibliography",
    "export_dossier_as_package",
    "import_dossier_package",
    "merge_dossiers",
    "archive_completed_dossier",
]

_MAX_SECTIONS = 500
_MAX_EVIDENCE = 1_000
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _timestamp(value: Any, field: str = "timestamp") -> str:
    """Normaliza carimbo ISO 8601; sem valor, usa o instante atual (UTC)."""
    if value is None:
        return datetime.now(timezone.utc).isoformat()
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be an ISO 8601 string")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"{field} must be ISO 8601") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.isoformat()


def _canonical_hash(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _dossier(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or "sections" not in value or "evidence" not in value:
        raise ValidationError("dossier must be a mapping created by create_dossier_outline")
    return value  # type: ignore[return-value]


def _new_id() -> str:
    return uuid.uuid4().hex


def create_dossier_outline(
    case_id: Any,
    title: Any,
    *,
    chapters: Any = None,
    author: Any = None,
) -> dict[str, Any]:
    """Cria estrutura de dossiê com capítulos e ordem.

    ``chapters`` opcional é a lista de títulos de capítulo na ordem
    desejada; cada capítulo vira uma seção vazia de tipo ``chapter``.
    Devolve o dossiê com id único, caso, título, autor, seções e lista
    de evidências vazia.
    """
    case_id = _text(case_id, "case_id")
    title = _text(title, "title")
    if author is not None:
        author = _text(author, "author")
    dossier: dict[str, Any] = {
        "id": _new_id(),
        "case_id": case_id,
        "title": title,
        "author": author,
        "status": "draft",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "sections": [],
        "evidence": [],
    }
    if chapters is not None:
        if isinstance(chapters, (str, bytes, Mapping)) or not isinstance(chapters, Iterable):
            raise ValidationError("chapters must be a sequence of strings")
        for chapter in chapters:
            add_dossier_section(dossier, _text(chapter, "chapter"), "",
                                section_type="chapter")
    return dossier


def add_dossier_section(
    dossier: Any,
    title: Any,
    content: Any,
    *,
    source: Any = None,
    chapter: Any = None,
    section_type: str = "section",
) -> dict[str, Any]:
    """Adiciona seção ao dossiê com fonte e conteúdo.

    ``source`` opcional identifica a origem do conteúdo (nome da fonte
    ou referência); ``chapter`` agrupa a seção sob um capítulo. Devolve
    a seção criada, com id único e lista de citações vazia.
    """
    doc = _dossier(dossier)
    title = _text(title, "title")
    if not isinstance(content, str):
        raise ValidationError("content must be a string")
    if len(content) > 1_000_000:
        raise ValidationError("content exceeds the 1000000 character limit")
    if source is not None:
        source = _text(source, "source")
    if chapter is not None:
        chapter = _text(chapter, "chapter")
    if section_type not in ("section", "chapter"):
        raise ValidationError("section_type must be 'section' or 'chapter'")
    if len(doc["sections"]) >= _MAX_SECTIONS:
        raise ValidationError(f"dossier exceeds the {_MAX_SECTIONS} section limit")
    section = {
        "id": _new_id(),
        "title": title,
        "content": content,
        "source": source,
        "chapter": chapter,
        "section_type": section_type,
        "citations": [],
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    doc["sections"].append(section)
    return section


def reorder_dossier_sections(dossier: Any, order: Any) -> dict[str, Any]:
    """Reordena seções do dossiê.

    ``order`` é a lista completa dos ids das seções, na nova ordem;
    precisa conter exatamente os ids atuais, sem faltar nem repetir.
    Devolve o dossiê reordenado.
    """
    doc = _dossier(dossier)
    if isinstance(order, (str, bytes, Mapping)) or not isinstance(order, Iterable):
        raise ValidationError("order must be a sequence of section ids")
    order = [_text(item, "section id") for item in order]
    current = [section["id"] for section in doc["sections"]]
    if sorted(order) != sorted(current):
        raise ValidationError("order must contain exactly the current section ids")
    if len(set(order)) != len(order):
        raise ValidationError("order has duplicate section ids")
    by_id = {section["id"]: section for section in doc["sections"]}
    doc["sections"] = [by_id[section_id] for section_id in order]
    return doc


def attach_evidence_to_dossier(
    dossier: Any,
    evidence_id: Any,
    *,
    sha256: Any,
    custody_ref: Any = None,
    description: Any = None,
) -> dict[str, Any]:
    """Anexa evidência com hash e referência de custódia.

    ``sha256`` precisa ser um digest hexadecimal válido (64 caracteres);
    a mesma evidência não pode ser anexada duas vezes. Devolve o anexo
    criado. O conteúdo da evidência não é copiado — só id, hash e
    referência de custódia.
    """
    doc = _dossier(dossier)
    evidence_id = _text(evidence_id, "evidence_id")
    if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
        raise ValidationError("sha256 must be a 64-character hex digest")
    if custody_ref is not None:
        custody_ref = _text(custody_ref, "custody_ref")
    if description is not None:
        description = _text(description, "description")
    for item in doc["evidence"]:
        if item["evidence_id"] == evidence_id:
            raise ValidationError(f"evidence already attached: {evidence_id}")
    if len(doc["evidence"]) >= _MAX_EVIDENCE:
        raise ValidationError(f"dossier exceeds the {_MAX_EVIDENCE} evidence limit")
    attachment = {
        "evidence_id": evidence_id,
        "sha256": sha256.lower(),
        "custody_ref": custody_ref,
        "description": description,
        "attached_at": datetime.now(timezone.utc).isoformat(),
    }
    doc["evidence"].append(attachment)
    return attachment


def _find_section(doc: dict[str, Any], section_id: str) -> dict[str, Any]:
    for section in doc["sections"]:
        if section["id"] == section_id:
            return section
    raise NotFoundError(f"section not found: {section_id}")


def cite_source_in_dossier(
    dossier: Any,
    section_id: Any,
    source: Any,
    *,
    page: Any = None,
    accessed_at: Any = None,
    url: Any = None,
) -> dict[str, Any]:
    """Insere citação de fonte com paginação e data de acesso.

    A citação é anexada à seção indicada (``section_id`` precisa
    existir). ``page`` pode ser número ou intervalo ("12-14");
    ``accessed_at`` é a data de acesso à fonte, em ISO 8601. Devolve a
    citação criada.
    """
    doc = _dossier(dossier)
    section_id = _text(section_id, "section_id")
    source = _text(source, "source")
    if page is not None:
        if isinstance(page, bool) or not isinstance(page, (int, str)):
            raise ValidationError("page must be an integer or a string")
        if isinstance(page, int) and page < 1:
            raise ValidationError("page must be a positive integer")
        if isinstance(page, str) and not page.strip():
            raise ValidationError("page must not be empty")
    if url is not None:
        url = _text(url, "url")
        if not url.startswith(("http://", "https://")):
            raise ValidationError("url must start with http:// or https://")
    section = _find_section(doc, section_id)
    citation = {
        "id": _new_id(),
        "source": source,
        "page": page,
        "accessed_at": _timestamp(accessed_at, "accessed_at"),
        "url": url,
    }
    section["citations"].append(citation)
    return citation


def build_source_bibliography(dossier: Any) -> dict[str, Any]:
    """Gera bibliografia de todas as fontes do dossiê.

    Coleta as fontes das seções e das citações, deduplica por fonte
    (mantendo a primeira data de acesso) e ordena alfabeticamente.
    Devolve a lista de entradas ``{source, url, first_accessed_at,
    citation_count}`` e a contagem total.
    """
    doc = _dossier(dossier)
    entries: dict[str, dict[str, Any]] = {}
    for section in doc["sections"]:
        if section.get("source"):
            entry = entries.setdefault(section["source"], {
                "source": section["source"], "url": None,
                "first_accessed_at": None, "citation_count": 0,
            })
            entry["citation_count"] += 0
        for citation in section.get("citations", []):
            entry = entries.setdefault(citation["source"], {
                "source": citation["source"], "url": citation.get("url"),
                "first_accessed_at": citation.get("accessed_at"), "citation_count": 0,
            })
            entry["citation_count"] += 1
            if citation.get("url") and not entry["url"]:
                entry["url"] = citation["url"]
            if citation.get("accessed_at") and (
                entry["first_accessed_at"] is None
                or citation["accessed_at"] < entry["first_accessed_at"]
            ):
                entry["first_accessed_at"] = citation["accessed_at"]
    ordered = [entries[key] for key in sorted(entries, key=str.lower)]
    return {"source_count": len(ordered), "sources": ordered}


def export_dossier_as_package(dossier: Any) -> dict[str, Any]:
    """Exporta dossiê completo como pacote verificável.

    Devolve ``{dossier, package_hash, exported_at}`` onde
    ``package_hash`` é o SHA-256 do conteúdo canônico do dossiê,
    permitindo verificar integridade na importação. O dossiê dentro do
    pacote é uma cópia profunda.
    """
    doc = _dossier(dossier)
    snapshot = copy.deepcopy(doc)
    return {
        "dossier": snapshot,
        "package_hash": _canonical_hash(snapshot),
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "format_version": 1,
    }


def import_dossier_package(package: Any) -> dict[str, Any]:
    """Importa pacote de dossiê validando integridade.

    Recalcula o hash do dossiê e compara com ``package_hash``; rejeita
    o pacote quando o hash diverge ou quando a estrutura é inválida.
    Devolve o dossiê importado (cópia), com status preservado.
    """
    if not isinstance(package, Mapping):
        raise ValidationError("package must be a mapping")
    dossier = package.get("dossier")
    if not isinstance(dossier, Mapping):
        raise ValidationError("package must contain a dossier mapping")
    expected = package.get("package_hash")
    if not isinstance(expected, str) or not _SHA256_RE.match(expected):
        raise ValidationError("package_hash must be a 64-character hex digest")
    actual = _canonical_hash(dict(dossier))
    if actual != expected.lower():
        raise ValidationError("package_hash mismatch: package may be tampered")
    doc = copy.deepcopy(dict(dossier))
    _dossier(doc)
    _text(doc.get("case_id"), "case_id")
    _text(doc.get("title"), "title")
    return doc


def merge_dossiers(
    first: Any,
    second: Any,
    *,
    conflict: str = "keep_first",
) -> dict[str, Any]:
    """Mescla dois dossiês com resolução de conflitos.

    Seções com o mesmo título são conflito: ``keep_first`` mantém a do
    primeiro, ``keep_second`` a do segundo e ``keep_both`` mantém as
    duas (a segunda ganha sufixo no título). Evidências com o mesmo id
    e hash igual são deduplicadas; com hash diferente, contam como
    conflito e seguem a mesma regra. Devolve o dossiê mesclado e o
    relatório de conflitos.
    """
    doc_a = _dossier(first)
    doc_b = _dossier(second)
    if conflict not in ("keep_first", "keep_second", "keep_both"):
        raise ValidationError("conflict must be keep_first, keep_second or keep_both")
    merged = copy.deepcopy(doc_a)
    merged["id"] = _new_id()
    merged["title"] = f"{doc_a.get('title')} + {doc_b.get('title')}"
    merged["status"] = "draft"
    conflicts: list[dict[str, Any]] = []
    titles = {section["title"] for section in merged["sections"]}
    for section in doc_b["sections"]:
        if section["title"] in titles:
            conflicts.append({"kind": "section_title", "title": section["title"],
                              "resolution": conflict})
            if conflict == "keep_second":
                merged["sections"] = [item for item in merged["sections"]
                                      if item["title"] != section["title"]]
                new_section = copy.deepcopy(section)
                new_section["id"] = _new_id()
                merged["sections"].append(new_section)
            elif conflict == "keep_both":
                new_section = copy.deepcopy(section)
                new_section["id"] = _new_id()
                new_section["title"] = f"{section['title']} (2)"
                merged["sections"].append(new_section)
                titles.add(new_section["title"])
        else:
            new_section = copy.deepcopy(section)
            new_section["id"] = _new_id()
            merged["sections"].append(new_section)
            titles.add(section["title"])
    by_id = {item["evidence_id"]: item for item in merged["evidence"]}
    for item in doc_b["evidence"]:
        existing = by_id.get(item["evidence_id"])
        if existing is None:
            merged["evidence"].append(copy.deepcopy(item))
            by_id[item["evidence_id"]] = item
        elif existing["sha256"] == item["sha256"]:
            continue
        else:
            conflicts.append({"kind": "evidence_hash", "evidence_id": item["evidence_id"],
                              "resolution": conflict})
            if conflict == "keep_second":
                merged["evidence"] = [entry for entry in merged["evidence"]
                                      if entry["evidence_id"] != item["evidence_id"]]
                merged["evidence"].append(copy.deepcopy(item))
    merged["merged_at"] = datetime.now(timezone.utc).isoformat()
    return {"dossier": merged, "conflicts": conflicts, "conflict_count": len(conflicts)}


def archive_completed_dossier(dossier: Any, *, archived_by: Any = None) -> dict[str, Any]:
    """Arquiva dossiê concluído com selo de integridade.

    O dossiê precisa ter ao menos uma seção; o status vira
    ``archived`` e o selo é o SHA-256 do conteúdo canônico no momento
    do arquivamento. Devolve o dossiê arquivado (cópia). O original não
    é modificado.
    """
    doc = _dossier(dossier)
    if not doc["sections"]:
        raise ValidationError("cannot archive a dossier without sections")
    if archived_by is not None:
        archived_by = _text(archived_by, "archived_by")
    archived = copy.deepcopy(doc)
    archived["status"] = "archived"
    archived["archived_by"] = archived_by
    archived["archived_at"] = datetime.now(timezone.utc).isoformat()
    archived["integrity_seal"] = _canonical_hash(archived)
    return archived
