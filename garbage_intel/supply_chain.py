"""Análise offline de SBOM, VEX, atestações e proveniência (área 14).

Este módulo complementa :mod:`garbage_intel.sbom` (que já importa CycloneDX e
SPDX — G-0651 a G-0653) com comparação, identificadores, licenças, VEX/VDR,
atestações e proveniência. Nenhuma função abre socket, busca esquema remoto,
executa código do artefato ou consulta pessoas: tudo é inferido apenas dos
dados fornecidos pelo chamador.

Limites explícitos:

* presença de assinatura não implica confiança; ``verified`` significa apenas
  que a assinatura DSSE confere com a chave pública **fornecida pelo operador**;
* ausência de evidência em um pacote não prova que a etapa não ocorreu;
* licenças desconhecidas nunca são classificadas como proibidas;
* obrigações de licença são um resumo local, não parecer jurídico.

As verificações criptográficas usam somente a biblioteca padrão: RSA
PKCS#1 v1.5 com SHA-256 sobre o payload DSSE, com chave JWK ou PEM RSA.
Outros algoritmos/kits retornam ``unverifiable`` em vez de falso positivo.

Unified offline implementations from:
- w3_14b
Inspeção offline de cadeia de suprimentos e BOMs especializados.

Cobre os itens G-0676 a G-0700 do catálogo (área 14). Todas as funções
recebem dados fornecidos pelo operador (texto de workflow, manifests,
inventários, BOMs) e apenas os leem, normalizam e comparam. Nenhuma função
abre socket, executa código de projeto, baixa esquema, consulta registro ou
invoca `git`/`npm`/`cargo`. As verificações de assinatura são de *política*
sobre metadados declarados — não substituem verificação criptográfica.

Os resultados são ``@dataclass(frozen=True)`` leves com ``as_dict()`` e acesso
por chave, no mesmo estilo de :mod:`garbage_intel.sbom`, cujos ``Component`` e
``SbomDocument`` são reutilizados (somente leitura) pelos itens de filtro,
índice e diff de SBOM."""

from __future__ import annotations

import ast
import base64
import binascii
import copy
import hashlib
import hmac
import json
import re
import sys

from .errors import ValidationError
from .sbom import (
    Component,
    SbomDocument,
    import_cyclonedx_json,
    import_cyclonedx_xml,
    import_spdx_json,
    import_spdx_rdf,
    import_spdx_tag_value,
)
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence
from urllib.parse import quote, unquote, urlparse

SbomError = ValidationError

_MAX_DEPTH = 8

_MAX_ITEMS = 2000

_HASH_ALGORITHMS = {
    "MD5": "md5",
    "SHA1": "sha1",
    "SHA-1": "sha1",
    "SHA224": "sha224",
    "SHA-224": "sha224",
    "SHA256": "sha256",
    "SHA-256": "sha256",
    "SHA384": "sha384",
    "SHA-384": "sha384",
    "SHA512": "sha512",
    "SHA-512": "sha512",
    "SHA3-256": "sha3_256",
    "SHA3-512": "sha3_512",
    "BLAKE2B-256": "blake2b",
    "BLAKE2B-512": "blake2b",
}

_DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")

_COMPLETENESS_KEYS = frozenset({
    "completeness", "completenessstatus", "cdx:sbom:completeness",
    "sbom:completeness", "data:completeness",
})

_COMPLETENESS_VALUES = {
    "complete": "complete", "yes": "complete", "true": "complete",
    "incomplete": "incomplete", "partial": "incomplete", "false": "incomplete",
    "unknown": "unknown", "unspecified": "unknown",
}

_SUPPORTED_CDX_DECLARATIONS = ("claim", "affirmation", "identity", "evidence", "target", "negative")

SUPPORTED_CDX_DECLARATIONS = _SUPPORTED_CDX_DECLARATIONS


# Tabela local e pequena: IDs SPDX comuns e obrigações resumidas. Não é uma
# lista completa nem autoritativa; IDs fora dela ficam como "unrecognized".
_KNOWN_IDS = (
    "0BSD", "Apache-2.0", "Artistic-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "BSD-4-Clause", "BSL-1.0", "CC-BY-4.0", "CC-BY-SA-4.0", "CC0-1.0",
    "EPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only",
    "GPL-3.0-or-later", "ISC", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MPL-2.0", "Unlicense",
    "Zlib", "Python-2.0", "PostgreSQL", "OFL-1.1", "WTFPL", "EUPL-1.2",
)

KNOWN_SPDX_IDS = frozenset(_KNOWN_IDS)

_NOTICE = "notice"

_ATTRIBUTION = "attribution"

_SOURCE = "source-disclosure"

_COPYLEFT = "copyleft"

_PATENT = "patent-grant"

LICENSE_OBLIGATIONS: dict[str, tuple[str, ...]] = {
    "MIT": (_NOTICE,),
    "0BSD": (),
    "ISC": (_NOTICE,),
    "Zlib": (_NOTICE,),
    "Unlicense": (),
    "WTFPL": (),
    "CC0-1.0": (),
    "Apache-2.0": (_NOTICE, _ATTRIBUTION, _PATENT),
    "BSD-2-Clause": (_NOTICE,),
    "BSD-3-Clause": (_NOTICE,),
    "BSD-4-Clause": (_NOTICE, _ATTRIBUTION),
    "BSL-1.0": (_NOTICE,),
    "Python-2.0": (_NOTICE, _ATTRIBUTION),
    "PostgreSQL": (_NOTICE,),
    "Artistic-2.0": (_NOTICE,),
    "OFL-1.1": (_NOTICE,),
    "CC-BY-4.0": (_NOTICE, _ATTRIBUTION),
    "CC-BY-SA-4.0": (_NOTICE, _ATTRIBUTION, _COPYLEFT),
    "EPL-2.0": (_NOTICE, _SOURCE, _COPYLEFT, _PATENT),
    "MPL-2.0": (_NOTICE, _SOURCE, _COPYLEFT, _PATENT),
    "LGPL-2.1-only": (_NOTICE, _SOURCE, _COPYLEFT),
    "LGPL-2.1-or-later": (_NOTICE, _SOURCE, _COPYLEFT),
    "LGPL-3.0-only": (_NOTICE, _SOURCE, _COPYLEFT),
    "LGPL-3.0-or-later": (_NOTICE, _SOURCE, _COPYLEFT),
    "GPL-2.0-only": (_NOTICE, _SOURCE, _COPYLEFT),
    "GPL-2.0-or-later": (_NOTICE, _SOURCE, _COPYLEFT),
    "GPL-3.0-only": (_NOTICE, _SOURCE, _COPYLEFT, _PATENT),
    "GPL-3.0-or-later": (_NOTICE, _SOURCE, _COPYLEFT, _PATENT),
    "EUPL-1.2": (_NOTICE, _SOURCE, _COPYLEFT, _PATENT),
}



# ---------------------------------------------------------------------------
# Base comum
# ---------------------------------------------------------------------------

def _jsonable(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {item.name: _jsonable(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return [_jsonable(item) for item in sorted(value, key=str)]
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    return str(value)

@dataclass(frozen=True)
class _Record:
    """Record com ``as_dict()`` serializável e determinístico."""

    def as_dict(self) -> dict[str, Any]:
        return {item.name: _jsonable(getattr(self, item.name)) for item in fields(self)}

def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""

def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{label} must be an object")
    return dict(value)

def _sequence(value: Any, label: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (list, tuple)):
        raise ValidationError(f"{label} must be an array")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{label} exceeds {_MAX_ITEMS} items")
    return list(value)

def _texts(value: Any) -> tuple[str, ...]:
    result: list[str] = []
    if isinstance(value, str):
        if value.strip():
            result.append(value.strip())
    elif isinstance(value, Mapping):
        for item in value.values():
            result.extend(_texts(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            result.extend(_texts(item))
    return tuple(dict.fromkeys(result))

def _deep(value: Any) -> Any:
    return copy.deepcopy(value)

def as_sbom_document(value: Any) -> SbomDocument:
    """Aceita ``SbomDocument`` ou um BOM CycloneDX/SPDX JSON cru."""
    if isinstance(value, SbomDocument):
        return value
    if isinstance(value, Mapping):
        if value.get("bomFormat") == "CycloneDX":
            return import_cyclonedx_json(value)
        if value.get("spdxVersion"):
            return import_spdx_json(value)
    raise ValidationError("expected an SbomDocument or a CycloneDX/SPDX JSON BOM")

def component_label(component: Any) -> str:
    name = _text(getattr(component, "name", ""))
    version = _text(getattr(component, "version", ""))
    return f"{name}@{version}" if version else name

def component_identity(component: Any) -> str:
    """Identidade estável **sem versão** para comparar SBOMs.

    Usa a base do purl (tipo/namespace/nome), preservando a caixa; sem purl,
    usa o nome exato. Qualificadores, subpath e versão não fazem parte da
    identidade — suas mudanças são detectadas como atualização.
    """
    purl = _text(getattr(component, "purl", ""))
    if purl.lower().startswith("pkg:"):
        return normalize_identifier(purl).parts["identity"]
    return component_label(component).rsplit("@", 1)[0]

def _component_ref(component: Any) -> str:
    extra = getattr(component, "extra", {})
    for key in ("bom-ref", "SPDXID", "spdxId", "id"):
        if isinstance(extra, Mapping) and _text(extra.get(key)):
            return _text(extra[key])
    purl = _text(getattr(component, "purl", ""))
    return purl or component_label(component)

def _component_references(component: Any) -> set[str]:
    refs = {_component_ref(component), component_label(component), _text(getattr(component, "name", ""))}
    purl = _text(getattr(component, "purl", ""))
    if purl:
        refs.add(purl)
        refs.add(component_identity(component))
    extra = getattr(component, "extra", {})
    if isinstance(extra, Mapping):
        for key in ("bom-ref", "SPDXID", "spdxId", "id", "cpe", "cpe23"):
            value = _text(extra.get(key))
            if value:
                refs.add(value)
        refs.update(_texts(extra.get("externalRefs")))
    refs.discard("")
    return refs

def _find_artifact(artifacts: Mapping[str, Any], component: Any) -> Any:
    for ref in sorted(_component_references(component), key=lambda item: (item != _component_ref(component), item)):
        if ref in artifacts:
            return artifacts[ref]
    return None

def _hash_algorithm(algorithm: Any) -> str | None:
    key = _text(algorithm).upper().replace("_", "").replace(" ", "")
    return _HASH_ALGORITHMS.get(key)

def _digest_status(actual: bytes, declared: Any, algorithm: Any) -> tuple[str, str]:
    name = _hash_algorithm(algorithm)
    if not name:
        return "unsupported", ""
    try:
        digest = hashlib.new(name, actual).hexdigest()
    except (ValueError, TypeError):
        return "unsupported", ""
    expected = _text(declared).lower()
    return ("match" if hmac.compare_digest(digest, expected) else "mismatch"), digest

def _digest_key(algorithm: Any, digest: Any) -> str:
    """Chave comum entre digests in-toto e hashes CycloneDX/SPDX.

    In-toto usa ``sha256``; os adaptadores de SBOM normalizam para ``SHA-256``.
    Sem a normalização, um material com o mesmo digest mas outro nome nunca
    seria casado (G-0673).
    """
    name = _hash_algorithm(algorithm) or _text(algorithm).lower().replace("_", "-")
    return f"digest:{name}:{_text(digest).lower()}"



# ---------------------------------------------------------------------------
# G-0654 — comparação de SBOMs
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ComponentChange(_Record):
    identity: str
    kind: str
    before: Any
    after: Any
    changes: tuple[str, ...]

@dataclass(frozen=True)
class SbomDiff(_Record):
    left: str
    right: str
    added: tuple[ComponentChange, ...]
    removed: tuple[ComponentChange, ...]
    updated: tuple[ComponentChange, ...]
    unchanged: tuple[str, ...]

    @property
    def divergent(self) -> bool:
        return bool(self.added or self.removed or self.updated)

def _component_fields(component: Any) -> dict[str, Any]:
    return {
        "version": _text(getattr(component, "version", "")),
        "purl": _text(getattr(component, "purl", "")),
        "hashes": tuple(getattr(component, "hashes", ())),
        "licenses": tuple(getattr(component, "licenses", ())),
        "supplier": _text(getattr(component, "supplier", "")),
    }

def compare_sboms(left: Any, right: Any) -> SbomDiff:
    """G-0654: componentes adicionados, removidos, atualizados e inalterados."""
    first, second = as_sbom_document(left), as_sbom_document(right)
    groups_left: dict[str, list[Any]] = {}
    groups_right: dict[str, list[Any]] = {}
    for component in first.components:
        groups_left.setdefault(component_identity(component), []).append(component)
    for component in second.components:
        groups_right.setdefault(component_identity(component), []).append(component)

    added: list[ComponentChange] = []
    removed: list[ComponentChange] = []
    updated: list[ComponentChange] = []
    unchanged: list[str] = []
    for identity in sorted(set(groups_left) | set(groups_right)):
        before_list = sorted(groups_left.get(identity, []), key=component_label)
        after_list = sorted(groups_right.get(identity, []), key=component_label)
        for extra_component in before_list[len(after_list):]:
            removed.append(ComponentChange(identity, "removed", extra_component, None, ()))
        for extra_component in after_list[len(before_list):]:
            added.append(ComponentChange(identity, "added", None, extra_component, ()))
        for before, after in zip(before_list, after_list):
            old, new = _component_fields(before), _component_fields(after)
            changes = tuple(key for key in ("version", "purl", "hashes", "licenses", "supplier") if old[key] != new[key])
            if changes:
                updated.append(ComponentChange(identity, "updated", before, after, changes))
            else:
                unchanged.append(identity)
    return SbomDiff(
        left=first.name, right=second.name,
        added=tuple(added), removed=tuple(removed), updated=tuple(updated), unchanged=tuple(unchanged),
    )



# ---------------------------------------------------------------------------
# G-0655 — árvore de dependências transitivas
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SbomDependencyNode(_Record):
    ref: str
    label: str
    children: tuple[str, ...]
    parents: tuple[str, ...]
    declared: bool
DependencyNode = SbomDependencyNode  # W8-FIX-01: compat alias for the pre-disambiguation name

@dataclass(frozen=True)
class DependencyGraph(_Record):
    roots: tuple[str, ...]
    nodes: Mapping[str, SbomDependencyNode]
    cycles: tuple[tuple[str, ...], ...]
    missing_refs: tuple[str, ...]

    def transitive(self, ref: str) -> tuple[str, ...]:
        """Todos os descendentes de ``ref``, sem repetição e sem travar em ciclos."""
        seen: set[str] = set()
        pending = list(self.nodes.get(ref, SbomDependencyNode(ref, ref, (), (), False)).children)
        while pending:
            item = pending.pop(0)
            if item in seen or item == ref:
                continue
            seen.add(item)
            pending.extend(self.nodes.get(item, SbomDependencyNode(item, item, (), (), False)).children)
        return tuple(sorted(seen))

    def as_dict(self) -> dict[str, Any]:
        return {
            "roots": list(self.roots),
            "nodes": {key: value.as_dict() for key, value in self.nodes.items()},
            "cycles": [list(cycle) for cycle in self.cycles],
            "missing_refs": list(self.missing_refs),
        }

def _relation_pairs(document: SbomDocument) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for entry in _sequence(document.extra.get("dependencies"), "dependencies"):
        if not isinstance(entry, Mapping):
            continue
        source = _text(entry.get("ref"))
        for target in _texts(entry.get("dependsOn")):
            if source and target:
                pairs.append((source, target))
    for entry in _sequence(document.extra.get("relationships"), "relationships"):
        if not isinstance(entry, Mapping):
            continue
        kind = _text(entry.get("relationshipType")).upper()
        if kind not in {"DEPENDS_ON", "CONTAINS", "BUILD_DEPENDENCY_OF", "DEV_DEPENDENCY_OF"}:
            continue
        source = _text(entry.get("relatedSpdxElement")) if kind.endswith("_OF") else _text(entry.get("spdxElementId"))
        target = _text(entry.get("spdxElementId")) if kind.endswith("_OF") else _text(entry.get("relatedSpdxElement"))
        if source and target:
            pairs.append((source, target))
    for component in document.components:
        parent = _text((component.extra or {}).get("parent_bom_ref"))
        if parent:
            pairs.append((parent, _component_ref(component)))
    return pairs

def build_dependency_graph(document: Any, root: str | None = None) -> DependencyGraph:
    """G-0655: reconstrói a árvore a partir de relações declaradas no SBOM."""
    doc = as_sbom_document(document)
    labels: dict[str, str] = {}
    for component in doc.components:
        for ref in sorted(_component_references(component)):
            labels.setdefault(ref, component_label(component) or ref)
    component_refs = set(labels)
    children: dict[str, set[str]] = {}
    parents: dict[str, set[str]] = {}
    missing: set[str] = set()
    for source, target in _relation_pairs(doc):
        labels.setdefault(source, source)
        labels.setdefault(target, target)
        children.setdefault(source, set()).add(target)
        parents.setdefault(target, set()).add(source)
        if target not in component_refs:
            missing.add(target)
    refs = sorted(labels)
    for ref in refs:
        children.setdefault(ref, set())
        parents.setdefault(ref, set())
    roots = sorted(ref for ref in refs if not parents[ref]) if root is None else ([root] if root in labels else [])
    if root is not None and root not in labels:
        raise ValidationError(f"unknown dependency root: {root}")

    cycles: list[tuple[str, ...]] = []
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(ref: str) -> None:
        state[ref] = 1
        stack.append(ref)
        for child in sorted(children[ref]):
            if state.get(child, 0) == 0:
                visit(child)
            elif state.get(child) == 1 and child in stack:
                cycle = tuple(stack[stack.index(child):] + [child])
                if cycle not in cycles:
                    cycles.append(cycle)
        stack.pop()
        state[ref] = 2

    for ref in refs:
        if state.get(ref, 0) == 0:
            visit(ref)
    nodes = {
        ref: SbomDependencyNode(ref, labels[ref], tuple(sorted(children[ref])), tuple(sorted(parents[ref])), ref in component_refs)
        for ref in refs
    }
    return DependencyGraph(tuple(roots), nodes, tuple(cycles), tuple(sorted(missing)))



# ---------------------------------------------------------------------------
# G-0656 / G-0657 / G-0658 — campos ausentes e completude
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ComponentIssue(_Record):
    component: str
    purl: str
    reasons: tuple[str, ...]
    detail: str

def find_unidentified_components(document: Any) -> tuple[ComponentIssue, ...]:
    """G-0656: componentes sem versão ou sem identificador de pacote."""
    doc = as_sbom_document(document)
    issues: list[ComponentIssue] = []
    for component in doc.components:
        reasons: list[str] = []
        if not _text(getattr(component, "version", "")):
            reasons.append("missing_version")
        identifiers = component_identifiers(component)
        package_ids = [item for item in identifiers if item.kind in {"purl", "cpe", "swid"}]
        if not package_ids:
            reasons.append("missing_package_identifier")
        if reasons:
            issues.append(ComponentIssue(
                component=component_label(component), purl=_text(getattr(component, "purl", "")),
                reasons=tuple(reasons), detail="; ".join(reasons),
            ))
    return tuple(issues)

@dataclass(frozen=True)
class Completeness(_Record):
    status: str
    source: str
    raw: Any

def _completeness_markers(node: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(node, Mapping):
        for key, value in node.items():
            name = str(key)
            child = f"{path}.{name}" if path else name
            if name.lower() in _COMPLETENESS_KEYS:
                yield child, value
            elif isinstance(value, Mapping) and name.lower() in {"name", "key", "property"}:
                continue
            if isinstance(value, (Mapping, list, tuple)) and path.count(".") < _MAX_DEPTH:
                yield from _completeness_markers(value, child)
        if any(str(key).lower() in {"name", "key", "property"} for key in node):
            label = _text(node.get("name") or node.get("key") or node.get("property"))
            if label.lower() in _COMPLETENESS_KEYS and "value" in node:
                yield f"{path}.value" if path else "value", node["value"]
    elif isinstance(node, (list, tuple)) and path.count(".") < _MAX_DEPTH:
        for index, value in enumerate(node):
            yield from _completeness_markers(value, f"{path}[{index}]")

def completeness(document: Any) -> Completeness:
    """G-0657: complete, incomplete ou unknown (padrão quando não declarado)."""
    doc = as_sbom_document(document)
    candidates: dict[str, Any] = {}
    for path, value in _completeness_markers(doc.extra):
        normalized = _text(value).lower()
        if isinstance(value, bool):
            normalized = "true" if value else "false"
        if normalized in _COMPLETENESS_VALUES:
            candidates[path] = _COMPLETENESS_VALUES[normalized]
    if not candidates:
        return Completeness("unknown", "", None)
    statuses = set(candidates.values())
    if len(statuses) > 1:
        return Completeness("unknown", "conflicting declarations", _deep({key: str(value) for key, value in candidates.items()}))
    path = sorted(candidates)[0]
    return Completeness(candidates[path], path, _deep(doc.extra))

def find_components_missing_metadata(
    document: Any, require: Sequence[str] = ("supplier", "license", "hash")
) -> tuple[ComponentIssue, ...]:
    """G-0658: mostra componentes sem fornecedor, licença ou hash relevantes."""
    wanted = tuple(dict.fromkeys(str(item).strip().lower() for item in require))
    allowed = {"supplier", "license", "hash"}
    unknown = [item for item in wanted if item not in allowed]
    if unknown:
        raise ValidationError(f"unsupported metadata fields: {', '.join(unknown)}")
    doc = as_sbom_document(document)
    issues: list[ComponentIssue] = []
    for component in doc.components:
        reasons = []
        if "supplier" in wanted and not _text(getattr(component, "supplier", "")):
            reasons.append("missing_supplier")
        if "license" in wanted and not tuple(getattr(component, "licenses", ())):
            reasons.append("missing_license")
        if "hash" in wanted and not tuple(getattr(component, "hashes", ())):
            reasons.append("missing_hash")
        if reasons:
            issues.append(ComponentIssue(
                component=component_label(component), purl=_text(getattr(component, "purl", "")),
                reasons=tuple(reasons), detail="; ".join(reasons),
            ))
    return tuple(issues)



# ---------------------------------------------------------------------------
# G-0659 — identificadores normalizados sem fusão
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Identifier(_Record):
    kind: str
    value: str
    key: str
    parts: Mapping[str, Any]

def normalize_identifier(value: Any) -> Identifier:
    """G-0659: normaliza purl/CPE/SWID mantendo caixa e forma distintos.

    A chave canônica preserva caixa de namespace/nome/versão e a diferença
    entre CPE 2.2 e 2.3; purl perde apenas a versão em ``parts["identity"]``.
    """
    text = _text(value)
    if text.lower().startswith("pkg:"):
        url, separator, qualifier_text = text.partition("?")
        qualifiers: dict[str, str] = {}
        if separator:
            subpath = ""
            if "#" in qualifier_text:
                qualifier_text, _, subpath = qualifier_text.partition("#")
            for item in qualifier_text.split("&"):
                if not item:
                    continue
                key, equal, item_value = item.partition("=")
                if equal:
                    qualifiers[key.strip().lower()] = item_value.strip()
        else:
            subpath = ""
            if "#" in url:
                url, _, subpath = url.partition("#")
        location = url[4:]
        name_part, at, version = location.rpartition("@")
        if not at:
            name_part, version = location, ""
        segments = name_part.split("/")
        kind_type = segments[0].lower()
        namespace = "/".join(segments[1:-1])
        name = segments[-1] if segments else ""
        base = "/".join(part for part in (kind_type, namespace, name) if part)
        canonical_qualifiers = "&".join(f"{key}={value}" for key, value in sorted(qualifiers.items()))
        parts = {
            "type": kind_type, "namespace": namespace, "name": name,
            "identity": f"purl:{base}", "qualifiers": dict(sorted(qualifiers.items())),
            "subpath": subpath,
        }
        canonical_location = base + (f"@{version}" if at else "")
        key = f"purl:{canonical_location}" + (f"?{canonical_qualifiers}" if separator else "")
        return Identifier("purl", text, key, parts)
    if text.lower().startswith("cpe:2.3:"):
        fields_cpe = text.split(":")
        return Identifier(
            "cpe", text, f"cpe23:{'|'.join(fields_cpe[2:])}",
            {"version": "2.3", "fields": fields_cpe[2:], "identity": f"cpe23:{'|'.join(fields_cpe[2:])}"},
        )
    if text.lower().startswith("cpe:/"):
        return Identifier("cpe", text, f"cpe22:{text}", {"version": "2.2", "identity": f"cpe22:{text}"})
    if text.lower().startswith("swid:"):
        return Identifier("swid", text, f"swid:{text}", {"identity": f"swid:{text}"})
    return Identifier("unknown", text, f"raw:{text}", {"identity": f"raw:{text}"})

def normalize_swid(data: Mapping[str, Any]) -> Identifier:
    """Normaliza uma tag SWID estruturada sem fundir tagId/name/versão."""
    record = _mapping(data, "SWID tag")
    tag_id = _text(record.get("tagId") or record.get("tagID") or record.get("id"))
    name = _text(record.get("name"))
    version = _text(record.get("version"))
    tag_version = _text(record.get("tagVersion"))
    if not any((tag_id, name, version, tag_version)):
        return Identifier("swid", "", "swid:", {"identity": "swid:"})
    values = (tag_id, name, version, tag_version)
    key = "swid:" + "|".join(values)
    return Identifier("swid", key[5:], key, {
        "tagId": tag_id, "name": name, "version": version, "tagVersion": tag_version,
        "identity": key,
    })

def component_identifiers(component: Any) -> tuple[Identifier, ...]:
    """Coleta purl/CPE/SWID declarados, deduplicados pela chave canônica."""
    found: dict[str, Identifier] = {}
    candidates: list[Any] = [_text(getattr(component, "purl", ""))]
    extra = getattr(component, "extra", {})
    if isinstance(extra, Mapping):
        for key in ("cpe", "cpe23", "swid", "swidTag"):
            candidates.append(extra.get(key))
        for ref in extra.get("externalRefs") or []:
            if isinstance(ref, Mapping):
                kind = _text(ref.get("referenceType")).lower()
                if "cpe" in kind or "swid" in kind:
                    candidates.append(ref.get("referenceLocator"))
    for item in candidates:
        if isinstance(item, Mapping):
            identifier = normalize_swid(item)
        elif isinstance(item, (list, tuple)):
            for nested in item:
                identifier = normalize_identifier(nested)
                found.setdefault(identifier.key, identifier)
            continue
        else:
            identifier = normalize_identifier(item)
        if identifier.kind != "unknown" and identifier.value:
            found.setdefault(identifier.key, identifier)
    return tuple(found[key] for key in sorted(found))



# ---------------------------------------------------------------------------
# G-0660 — hashes declarados versus artefatos fornecidos
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HashCheck(_Record):
    component: str
    algorithm: str
    declared: str
    actual: str
    status: str

def verify_component_hashes(document: Any, artifacts: Mapping[str, Any]) -> tuple[HashCheck, ...]:
    """G-0660: confere hashes declarados com bytes fornecidos pelo operador.

    ``artifacts`` mapeia rótulos do componente (purl, nome, ``nome@versão`` ou
    bom-ref/SPDXID) para bytes (ou ``{"data": bytes}``).
    """
    doc = as_sbom_document(document)
    if not isinstance(artifacts, Mapping):
        raise ValidationError("artifacts must be a mapping of labels to bytes")
    checks: list[HashCheck] = []
    for component in doc.components:
        artifact = _find_artifact(artifacts, component)
        data = artifact.get("data") if isinstance(artifact, Mapping) else artifact
        valid = isinstance(data, (bytes, bytearray, memoryview))
        for algorithm, declared in getattr(component, "hashes", ()):
            if not valid:
                status, actual = "missing-artifact" if artifact is None else "invalid-artifact", ""
            else:
                status, actual = _digest_status(bytes(data), declared, algorithm)
            checks.append(HashCheck(component_label(component), str(algorithm), str(declared), actual, status))
    return tuple(checks)



# ---------------------------------------------------------------------------
# G-0661 — um componente, múltiplos identificadores
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MultiIdentifier(_Record):
    basis: str
    identity: str
    identifiers: tuple[Identifier, ...]
    components: tuple[str, ...]
    note: str

@dataclass(frozen=True)
class MultiIdentifierReport(_Record):
    within: tuple[MultiIdentifier, ...]
    across: tuple[MultiIdentifier, ...]

def find_multi_identifier_components(document: Any) -> MultiIdentifierReport:
    """G-0661: aponta aliases e declarações duplicadas com identificadores distintos."""
    doc = as_sbom_document(document)
    within: list[MultiIdentifier] = []
    across: list[MultiIdentifier] = []
    by_name: dict[tuple[str, str], list[Any]] = {}
    by_digest: dict[tuple[str, str], list[Any]] = {}
    for component in doc.components:
        identifiers = component_identifiers(component)
        if len({item.key for item in identifiers}) > 1:
            within.append(MultiIdentifier(
                "declared-aliases", component_identity(component), identifiers,
                (component_label(component),), "aliases preserved separately; not fused",
            ))
        name_key = (_text(getattr(component, "name", "")).lower(), _text(getattr(component, "version", "")))
        if name_key[0]:
            by_name.setdefault(name_key, []).append(component)
        for algorithm, digest in getattr(component, "hashes", ()):
            by_digest.setdefault((str(algorithm).upper(), str(digest).lower()), []).append(component)

    seen: set[tuple[str, tuple[str, ...]]] = set()
    for basis, groups in (("name-version", by_name), ("shared-digest", by_digest)):
        for identity, group in groups.items():
            unique = {id(component): component for component in group}
            if len(unique) < 2:
                continue
            keysets = [frozenset(item.key for item in component_identifiers(component)) for component in unique.values()]
            if len(set(keysets)) < 2 or not any(keysets):
                continue
            signature = ("|".join(str(part) for part in identity), tuple(sorted(key for keys in keysets for key in keys)))
            if signature in seen:
                continue
            seen.add(signature)
            by_key = {
                item.key: item
                for component in unique.values()
                for item in component_identifiers(component)
            }
            identifiers = tuple(by_key[key] for key in sorted(by_key))
            across.append(MultiIdentifier(
                basis, str(identity), identifiers,
                tuple(component_label(component) for component in unique.values()),
                "candidate duplicate; identifiers kept distinct",
            ))
    return MultiIdentifierReport(within=tuple(within), across=tuple(across))



# ---------------------------------------------------------------------------
# G-0662 / G-0663 / G-0664 — licenças
# ---------------------------------------------------------------------------

_LICENSE_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9][A-Za-z0-9.+_-]*)")

def parse_license_expression(expression: str) -> Any:
    """Analisa expressões SPDX simples sem ``eval``: AND, OR, WITH, parênteses."""
    text = _text(expression)
    if not text:
        raise ValidationError("empty license expression")
    tokens: list[str] = []
    position = 0
    for match in _LICENSE_TOKEN.finditer(text):
        if text[position:match.start()].strip():
            raise ValidationError(f"invalid license expression: {expression}")
        tokens.append(match.group(1))
        position = match.end()
    if text[position:].strip():
        raise ValidationError(f"invalid license expression: {expression}")
    index = 0

    def peek() -> str:
        return tokens[index].upper() if index < len(tokens) else ""

    def take() -> str:
        nonlocal index
        if index >= len(tokens):
            raise ValidationError(f"invalid license expression: {expression}")
        token = tokens[index]
        index += 1
        return token

    def atom() -> Any:
        if peek() == "(":
            take()
            node = or_expression()
            if peek() != ")":
                raise ValidationError(f"unclosed parenthesis in: {expression}")
            take()
            return node
        token = take()
        upper = token.upper()
        if upper in {"AND", "OR", "WITH", ")"}:
            raise ValidationError(f"invalid license expression: {expression}")
        if peek() == "WITH":
            take()
            node = take()
            return ("id", f"{token} WITH {node}")
        return ("id", token)

    def and_expression() -> Any:
        node = atom()
        while peek() == "AND":
            take()
            node = ("and", node, atom())
        return node

    def or_expression() -> Any:
        node = and_expression()
        while peek() == "OR":
            take()
            node = ("or", node, and_expression())
        return node

    parsed = or_expression()
    if index != len(tokens):
        raise ValidationError(f"invalid license expression: {expression}")
    return parsed

def license_ids(node: Any) -> tuple[str, ...]:
    if not isinstance(node, tuple):
        return ()
    if node[0] == "id":
        return (node[1],)
    return tuple(dict.fromkeys(license_ids(node[1]) + license_ids(node[2])))

def _license_lookup(identifier: str, known: frozenset[str]) -> str | None:
    candidates = [identifier]
    if identifier.upper().endswith(" WITH"):
        candidates.append(identifier.split(" WITH", 1)[0].strip())
    if " WITH " in identifier:
        candidates.append(identifier.split(" WITH ", 1)[0].strip())
    if identifier.endswith("+"):
        candidates.append(identifier[:-1])
    for candidate in candidates:
        if candidate in known:
            return candidate
    return None

@dataclass(frozen=True)
class LicenseDecision(_Record):
    component: str
    expression: str
    status: str
    identifiers: tuple[str, ...]
    notes: tuple[str, ...]

@dataclass(frozen=True)
class LicensePolicyReport(_Record):
    default: str
    decisions: tuple[LicenseDecision, ...]
    counts: Mapping[str, int]

def check_license_policy(document: Any, policy: Mapping[str, Any]) -> LicensePolicyReport:
    """G-0662: compara licenças declaradas com a política fornecida pelo dono."""
    doc = as_sbom_document(document)
    rules = _mapping(policy, "license policy")
    default = str(rules.get("default", "review")).lower()
    default_status = {"allow": "allowed", "deny": "denied", "allowed": "allowed", "denied": "denied"}.get(default, "review")
    sets = {
        name: frozenset(str(item) for item in _sequence(rules.get(name), f"license policy.{name}"))
        for name in ("allow", "deny", "review")
    }
    conflicts = sets["allow"] & sets["deny"]

    def decide(identifier: str) -> tuple[str, str]:
        base = _license_lookup(identifier, sets["deny"])
        if base:
            return "denied", ""
        base = _license_lookup(identifier, sets["allow"])
        if base:
            return "allowed", "conflicting policy entry" if identifier in conflicts else ""
        base = _license_lookup(identifier, sets["review"])
        if base:
            return "review", ""
        return default_status, "no policy entry"

    def evaluate(node: Any) -> tuple[str, tuple[str, ...]]:
        if node[0] == "id":
            status, note = decide(node[1])
            return status, (note,) if note else ()
        left, left_notes = evaluate(node[1])
        right, right_notes = evaluate(node[2])
        notes = tuple(dict.fromkeys(left_notes + right_notes))
        if node[0] == "and":
            if "denied" in (left, right):
                return "denied", notes
            if "review" in (left, right):
                return "review", notes
            return "allowed", notes
        if "allowed" in (left, right):
            return "allowed", notes
        if left == right == "denied":
            return "denied", notes
        return "review", notes

    decisions: list[LicenseDecision] = []
    for component in doc.components:
        for expression in getattr(component, "licenses", ()):
            node = parse_license_expression(str(expression))
            status, notes = evaluate(node)
            decisions.append(LicenseDecision(
                component_label(component), str(expression), status, license_ids(node), notes,
            ))
    counts = {name: sum(1 for item in decisions if item.status == name) for name in ("allowed", "denied", "review")}
    return LicensePolicyReport(default=default_status, decisions=tuple(decisions), counts=counts)

@dataclass(frozen=True)
class UnknownLicense(_Record):
    component: str
    license: str
    reason: str
    status: str

def unknown_license_components(document: Any, known: Sequence[str] | None = None) -> tuple[UnknownLicense, ...]:
    """G-0663: licenças ausentes/não reconhecidas, sem rótulo de proibidas."""
    doc = as_sbom_document(document)
    catalog = frozenset(str(item) for item in known) if known is not None else KNOWN_SPDX_IDS
    result: list[UnknownLicense] = []
    for component in doc.components:
        expressions = tuple(getattr(component, "licenses", ()))
        if not expressions:
            result.append(UnknownLicense(component_label(component), "", "missing", "unclassified"))
            continue
        for expression in expressions:
            node = parse_license_expression(str(expression))
            for identifier in license_ids(node):
                if not _license_lookup(identifier, catalog):
                    result.append(UnknownLicense(component_label(component), identifier, "unrecognized", "unclassified"))
    return tuple(result)

@dataclass(frozen=True)
class LicenseObligation(_Record):
    component: str
    identifiers: tuple[str, ...]
    flags: tuple[str, ...]
    unrecognized: tuple[str, ...]

@dataclass(frozen=True)
class LicenseObligationSummary(_Record):
    basis: str
    totals: Mapping[str, int]
    components: tuple[LicenseObligation, ...]
    unrecognized: tuple[str, ...]

def license_obligations(document: Any) -> LicenseObligationSummary:
    """G-0664: resume obrigações conhecidas; desconhecidas ficam separadas."""
    doc = as_sbom_document(document)
    entries: list[LicenseObligation] = []
    unrecognized: set[str] = set()
    totals = {flag: 0 for flag in (_NOTICE, _ATTRIBUTION, _SOURCE, _COPYLEFT, _PATENT)}
    for component in doc.components:
        identifiers: list[str] = []
        flags: set[str] = set()
        unknown: list[str] = []
        for expression in getattr(component, "licenses", ()):
            node = parse_license_expression(str(expression))
            for identifier in license_ids(node):
                identifiers.append(identifier)
                resolved = _license_lookup(identifier, frozenset(LICENSE_OBLIGATIONS))
                if resolved is None:
                    unknown.append(identifier)
                    unrecognized.add(identifier)
                else:
                    flags.update(LICENSE_OBLIGATIONS[resolved])
        for flag in flags:
            totals[flag] += 1
        entries.append(LicenseObligation(
            component_label(component), tuple(dict.fromkeys(identifiers)), tuple(sorted(flags)), tuple(dict.fromkeys(unknown)),
        ))
    return LicenseObligationSummary(
        basis="conservative-union-of-declared-licenses", totals=totals,
        components=tuple(entries), unrecognized=tuple(sorted(unrecognized)),
    )



# ---------------------------------------------------------------------------
# G-0665 / G-0666 — VEX e VDR
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AffectedRef(_Record):
    ref: str
    versions: tuple[str, ...]

@dataclass(frozen=True)
class VexEntry(_Record):
    id: str
    status: str
    justification: str
    responses: tuple[str, ...]
    detail: str
    affects: tuple[AffectedRef, ...]
    extra: Mapping[str, Any]

@dataclass(frozen=True)
class VexDocument(_Record):
    format: str
    version: str
    name: str
    entries: tuple[VexEntry, ...]
    extra: Mapping[str, Any]

@dataclass(frozen=True)
class VdrEntry(_Record):
    id: str
    status: str
    justification: str
    detail: str
    responses: tuple[str, ...]
    first_issued: str
    last_updated: str
    workaround: str
    affects: tuple[AffectedRef, ...]
    extra: Mapping[str, Any]

@dataclass(frozen=True)
class VdrDocument(_Record):
    format: str
    version: str
    name: str
    entries: tuple[VdrEntry, ...]
    extra: Mapping[str, Any]

def _vulnerability_document(data: Any, label: str) -> SbomDocument:
    if isinstance(data, SbomDocument):
        return data
    if isinstance(data, (bytes, bytearray)) or (isinstance(data, str) and data.lstrip().startswith("<")):
        return import_cyclonedx_xml(data)
    return import_cyclonedx_json(data)

def _xml_records(value: Any, item_key: str, label: str) -> list[Any]:
    """Aceita a lista JSON ou o container singular devolvido pelo XML.

    ``import_cyclonedx_xml`` preserva ``{"vulnerability": {...}}`` quando há
    um único elemento (G-0652). Sem este desembrulho, VEX/VDR/attestations
    importados de XML (G-0665 a G-0667) perderiam todas as entradas.
    """
    if isinstance(value, Mapping) and item_key in value and len(value) == 1:
        value = [value[item_key]]
    return _sequence(value, label)

def _affected(raw: Any) -> tuple[AffectedRef, ...]:
    result: list[AffectedRef] = []
    for item in _xml_records(raw, "target", "vulnerability.affects"):
        if isinstance(item, Mapping):
            result.append(AffectedRef(_text(item.get("ref")), _texts(item.get("versions"))))
    return tuple(result)

def import_cyclonedx_vex(data: Any) -> VexDocument:
    """G-0665: importa VEX CycloneDX (JSON ou XML) preservando justificativas."""
    doc = _vulnerability_document(data, "VEX")
    entries: list[VexEntry] = []
    for raw in _xml_records(doc.extra.get("vulnerabilities"), "vulnerability", "vulnerabilities"):
        if not isinstance(raw, Mapping):
            continue
        analysis = raw.get("analysis") if isinstance(raw.get("analysis"), Mapping) else {}
        entries.append(VexEntry(
            id=_text(raw.get("id") or raw.get("bom-ref")),
            status=_text(analysis.get("state") or raw.get("status") or "unknown") or "unknown",
            justification=_text(analysis.get("justification") or raw.get("justification")),
            responses=_texts(analysis.get("response") or raw.get("response")),
            detail=_text(analysis.get("detail") or raw.get("description")),
            affects=_affected(raw.get("affects")),
            extra=_deep(raw),
        ))
    return VexDocument(doc.format, doc.version, doc.name, tuple(entries), _deep(doc.extra))

@dataclass(frozen=True)
class VexAssociation(_Record):
    vulnerability: str
    status: str
    component: str
    basis: str
    justification: str
    responses: tuple[str, ...]

@dataclass(frozen=True)
class VexAssociationReport(_Record):
    associations: tuple[VexAssociation, ...]
    unresolved: tuple[str, ...]

def associate_vex(vex: Any, sbom: Any) -> VexAssociationReport:
    """Associa entradas VEX a componentes por ref/purl/nome, sem inferir segurança."""
    if not isinstance(vex, VexDocument):
        raise ValidationError("expected a VexDocument")
    doc = as_sbom_document(sbom)
    by_ref: dict[str, Any] = {}
    for component in doc.components:
        for ref in _component_references(component):
            by_ref.setdefault(ref, component)
    associations: list[VexAssociation] = []
    unresolved: list[str] = []
    for entry in vex.entries:
        matched = False
        if not entry.affects:
            unresolved.append(f"{entry.id}::no-affects")
            continue
        for affected in entry.affects:
            component = by_ref.get(affected.ref)
            if component is None:
                continue
            versions = affected.versions
            basis = "bom-ref-or-purl"
            if versions and _text(getattr(component, "version", "")) not in versions:
                unresolved.append(f"{entry.id}::{affected.ref}::version-mismatch")
                continue
            if versions:
                basis += "+version"
            associations.append(VexAssociation(
                entry.id, entry.status, component_label(component), basis,
                entry.justification, entry.responses,
            ))
            matched = True
        if not matched:
            unresolved.append(f"{entry.id}::no-matching-component")
    return VexAssociationReport(tuple(associations), tuple(dict.fromkeys(unresolved)))

def import_cyclonedx_vdr(data: Any) -> VdrDocument:
    """G-0666: importa CycloneDX VDR preservando cada justificativa e campo."""
    doc = _vulnerability_document(data, "VDR")
    entries: list[VdrEntry] = []
    for raw in _xml_records(doc.extra.get("vulnerabilities"), "vulnerability", "vulnerabilities"):
        if not isinstance(raw, Mapping):
            continue
        analysis = raw.get("analysis") if isinstance(raw.get("analysis"), Mapping) else {}
        entries.append(VdrEntry(
            id=_text(raw.get("id") or raw.get("bom-ref")),
            status=_text(analysis.get("state") or raw.get("status") or "unknown") or "unknown",
            justification=" | ".join(_texts(analysis.get("justification") or raw.get("justification"))),
            detail=_text(analysis.get("detail") or raw.get("description")),
            responses=_texts(analysis.get("response")),
            first_issued=_text(analysis.get("firstIssued") or raw.get("firstIssued")),
            last_updated=_text(analysis.get("lastUpdated") or raw.get("lastUpdated")),
            workaround=_text(analysis.get("workaround") or raw.get("workaround")),
            affects=_affected(raw.get("affects")),
            extra=_deep(raw),
        ))
    return VdrDocument(doc.format, doc.version, doc.name, tuple(entries), _deep(doc.extra))



# ---------------------------------------------------------------------------
# G-0667 — CycloneDX Attestations
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Attestation(_Record):
    summary: str
    assessor: str
    designation: str
    declaration_type: str
    declaration: Mapping[str, Any]
    evidence: tuple[Any, ...]
    affiliations: tuple[Any, ...]
    extra: Mapping[str, Any]

@dataclass(frozen=True)
class UnsupportedDeclaration(_Record):
    index: int
    types: tuple[str, ...]
    reason: str

@dataclass(frozen=True)
class AttestationImport(_Record):
    entries: tuple[Attestation, ...]
    unsupported: tuple[UnsupportedDeclaration, ...]

def _assessor_name(value: Any) -> str:
    if isinstance(value, Mapping):
        for key in ("name", "organization", "individual"):
            name = _text(value.get(key))
            if name:
                return name
        return ""
    return _text(value)

def import_cyclonedx_attestations(data: Any) -> AttestationImport:
    """G-0667: interpreta apenas declarações suportadas; o resto é relatado."""
    doc = _vulnerability_document(data, "attestations")
    entries: list[Attestation] = []
    unsupported: list[UnsupportedDeclaration] = []
    raw_list = _xml_records(doc.extra.get("attestations"), "attestation", "attestations")
    for index, raw in enumerate(raw_list):
        if not isinstance(raw, Mapping):
            unsupported.append(UnsupportedDeclaration(index, (), "not-an-object"))
            continue
        declaration = raw.get("declaration") if isinstance(raw.get("declaration"), Mapping) else {}
        kinds = tuple(key for key in _SUPPORTED_CDX_DECLARATIONS if key in declaration)
        if len(kinds) != 1:
            unsupported.append(UnsupportedDeclaration(
                index, tuple(str(key) for key in declaration),
                "unsupported-or-ambiguous-declaration",
            ))
            continue
        kind = kinds[0]
        evidence = raw.get("evidence")
        evidence_items = [evidence] if isinstance(evidence, Mapping) else _sequence(evidence, "attestation.evidence")
        entries.append(Attestation(
            summary=_text(raw.get("summary")),
            assessor=_assessor_name(raw.get("assessor")),
            designation=_text((raw.get("attestation") or {}).get("designation"))
            if isinstance(raw.get("attestation"), Mapping) else "",
            declaration_type=kind,
            declaration=_deep(declaration[kind]),
            evidence=_deep(evidence_items),
            affiliations=_deep(_xml_records(raw.get("affiliations"), "affiliation", "attestation.affiliations")),
            extra=_deep(raw),
        ))
    return AttestationImport(tuple(entries), tuple(unsupported))



# ---------------------------------------------------------------------------
# G-0668 / G-0669 — proveniência SLSA e subject digests
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Subject(_Record):
    name: str
    digests: Mapping[str, str]

@dataclass(frozen=True)
class ProvenanceDocument(_Record):
    version: str
    predicate_type: str
    builder_id: str
    build_type: str
    source_uri: str
    parameters: Mapping[str, Any]
    resolved_dependencies: tuple[Any, ...]
    subjects: tuple[Subject, ...]
    extra: Mapping[str, Any]

def _subjects(raw: Any) -> tuple[Subject, ...]:
    result: list[Subject] = []
    for item in _sequence(raw, "subject"):
        if not isinstance(item, Mapping):
            continue
        digests = item.get("digest") if isinstance(item.get("digest"), Mapping) else {}
        result.append(Subject(_text(item.get("name")), {
            str(key): str(value) for key, value in digests.items()
        }))
    return tuple(result)

def _source_uri(parameters: Mapping[str, Any], resolved: Sequence[Any]) -> str:
    sources: list[Any] = []
    external = parameters.get("externalParameters")
    if isinstance(external, Mapping):
        sources.append(external.get("sourceRef") or external.get("source") or external.get("repository"))
    for dependency in resolved:
        if isinstance(dependency, Mapping) and ("git" in str(dependency.get("uri", "")).lower()
                                                or _text(dependency.get("name")).lower() in {"source", "repository"}):
            sources.append(dependency.get("uri"))
    for candidate in sources:
        if isinstance(candidate, Mapping):
            candidate = candidate.get("uri") or candidate.get("url") or candidate.get("repository")
        uri = _text(candidate)
        if uri:
            return uri
    return ""

def import_slsa_provenance(data: Any) -> ProvenanceDocument:
    """G-0668: lê SLSA v0.2/v1 (ou statement in-toto) sem verificar assinatura."""
    record = _mapping(data, "SLSA provenance")
    statement = record if "buildDefinition" in record or "buildType" in record else None
    if statement is None:
        predicate = record.get("predicate")
        if not isinstance(predicate, Mapping):
            raise ValidationError("SLSA provenance must have buildDefinition/buildType or an in-toto predicate")
        statement = dict(predicate)
    build = statement.get("buildDefinition")
    if not isinstance(build, Mapping):
        legacy = {"buildType": statement.get("buildType"), "externalParameters": statement.get("externalParameters") or {}}
        if not statement.get("buildType"):
            raise ValidationError("SLSA provenance is missing buildDefinition.buildType")
        build = legacy
    run = statement.get("runDetails")
    if not isinstance(run, Mapping):
        run = {"builder": statement.get("builder")}
    builder = run.get("builder") if isinstance(run.get("builder"), Mapping) else run.get("builder")
    builder_id = _text(builder.get("id")) if isinstance(builder, Mapping) else _text(builder)
    external = build.get("externalParameters") if isinstance(build.get("externalParameters"), Mapping) else {}
    internal = build.get("internalParameters") if isinstance(build.get("internalParameters"), Mapping) else {}
    resolved = _sequence(build.get("resolvedDependencies") or statement.get("resolvedDependencies"), "resolvedDependencies")
    predicate_type = _text(record.get("predicateType") or statement.get("predicateType"))
    if predicate_type.endswith("/v0.2"):
        version = "v0.2"
    elif predicate_type.endswith("/v1") or "externalParameters" in build:
        version = "v1"
    else:
        version = "v0.2"
    subjects = _subjects(record.get("subject") or statement.get("subject"))
    parameters = {
        "externalParameters": _deep(dict(external)),
        "internalParameters": _deep(dict(internal)),
    }
    return ProvenanceDocument(
        version=version, predicate_type=predicate_type, builder_id=builder_id,
        build_type=_text(build.get("buildType")), source_uri=_source_uri(parameters, resolved),
        parameters=parameters, resolved_dependencies=_deep(tuple(resolved)),
        subjects=subjects, extra=_deep(statement),
    )

@dataclass(frozen=True)
class SubjectCheck(_Record):
    subject: str
    algorithm: str
    declared: str
    actual: str
    status: str

def verify_provenance_subject(provenance: Any, artifacts: Mapping[str, Any]) -> tuple[SubjectCheck, ...]:
    """G-0669: confere cada digest de subject com bytes fornecidos."""
    doc = provenance if isinstance(provenance, ProvenanceDocument) else import_slsa_provenance(provenance)
    if not isinstance(artifacts, Mapping):
        if len(doc.subjects) == 1 and isinstance(artifacts, (bytes, bytearray, memoryview)):
            artifacts = {doc.subjects[0].name: bytes(artifacts)}
        else:
            raise ValidationError("artifacts must be a mapping of subject names to bytes")
    checks: list[SubjectCheck] = []
    for subject in doc.subjects:
        artifact = artifacts.get(subject.name)
        if artifact is None:
            for digest_name in sorted(subject.digests):
                if digest_name in artifacts:
                    artifact = artifacts[digest_name]
                    break
        if isinstance(artifact, Mapping):
            artifact = artifact.get("data")
        valid = isinstance(artifact, (bytes, bytearray, memoryview))
        for algorithm, declared in sorted(subject.digests.items()):
            if not valid:
                status, actual = "missing-artifact" if artifact is None else "invalid-artifact", ""
            else:
                status, actual = _digest_status(bytes(artifact), declared, algorithm)
            checks.append(SubjectCheck(subject.name, algorithm, str(declared), actual, status))
    return tuple(checks)



# ---------------------------------------------------------------------------
# G-0670 / G-0671 — assinaturas (RSA PKCS#1 v1.5/SHA-256, DSSE)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignatureVerification(_Record):
    status: str
    algorithm: str
    reason: str
    signature_count: int

@dataclass(frozen=True)
class ProvenanceClassification(_Record):
    status: str
    signature_present: bool
    reason: str
    verification: SignatureVerification | None

def _b64url_decode(value: Any) -> bytes | None:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if not isinstance(value, str):
        return None
    try:
        padding = "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(value + padding)
    except (binascii.Error, ValueError):
        return None

def _der_tlv(data: bytes, position: int) -> tuple[int, bytes, int] | None:
    if position + 2 > len(data):
        return None
    tag = data[position]
    length = data[position + 1]
    cursor = position + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or cursor + count > len(data):
            return None
        length = int.from_bytes(data[cursor:cursor + count], "big")
        cursor += count
    if cursor + length > len(data):
        return None
    return tag, data[cursor:cursor + length], cursor + length

def _der_integer(value: bytes) -> int:
    return int.from_bytes(value.lstrip(b"\x00") or b"\x00", "big")

def _rsa_key_from_der(data: bytes) -> tuple[int, int] | None:
    outer = _der_tlv(data, 0)
    if not outer or outer[0] != 0x30:
        return None
    body = outer[1]
    first = _der_tlv(body, 0)
    if not first:
        return None
    if first[0] == 0x30:  # SubjectPublicKeyInfo: AlgorithmIdentifier + BIT STRING
        bit_string = _der_tlv(body, first[2])
        if not bit_string or bit_string[0] != 0x03 or not bit_string[1]:
            return None
        inner = _der_tlv(bit_string[1][1:], 0)
        if not inner or inner[0] != 0x30:
            return None
        body = inner[1]
    items: list[bytes] = []
    cursor = 0
    while cursor < len(body):
        item = _der_tlv(body, cursor)
        if not item or item[0] != 0x02:
            return None
        items.append(item[1])
        cursor = item[2]
    if len(items) != 2:
        return None
    return _der_integer(items[0]), _der_integer(items[1])

def _rsa_public_key(public_key: Any) -> tuple[int, int] | None:
    if isinstance(public_key, Mapping):
        if _text(public_key.get("kty")).upper() != "RSA":
            return None
        modulus = _b64url_decode(public_key.get("n"))
        exponent = _b64url_decode(public_key.get("e"))
        if not modulus or not exponent or len(modulus) > 1024 or len(exponent) > 8:
            return None
        return int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")
    if isinstance(public_key, (str, bytes, bytearray)):
        text = public_key if isinstance(public_key, str) else bytes(public_key).decode("utf-8", "replace")
        match = re.search(
            r"-----BEGIN (?:RSA )?PUBLIC KEY-----(.*?)-----END (?:RSA )?PUBLIC KEY-----",
            text, re.DOTALL,
        )
        if not match:
            return None
        der = _b64url_decode("".join(match.group(1).split()))
        if not der or len(der) > 2048:
            return None
        return _rsa_key_from_der(der)
    return None

def _pae(payload_type: str, payload: bytes) -> bytes:
    header = f"DSSEv1 {len(payload_type.encode('utf-8'))} {payload_type} {len(payload)} ".encode("utf-8")
    return header + payload

def _rsa_pkcs1v15_sha256(modulus: int, exponent: int, message: bytes, signature: bytes) -> bool:
    size = (modulus.bit_length() + 7) // 8
    if size < 64 or size > 1024 or len(signature) != size or not 1 < exponent < 1 << 32:
        return False
    value = int.from_bytes(signature, "big")
    if value >= modulus:
        return False
    encoded = pow(value, exponent, modulus).to_bytes(size, "big")
    padding_length = size - len(_DIGESTINFO_SHA256) - hashlib.sha256().digest_size - 3
    if padding_length < 8:
        return False
    expected = (
        b"\x00\x01" + b"\xff" * padding_length + b"\x00" + _DIGESTINFO_SHA256
        + hashlib.sha256(message).digest()
    )
    return hmac.compare_digest(encoded, expected)

def verify_attestation_signature(envelope: Any, public_key: Any) -> SignatureVerification:
    """G-0671: verifica DSSE com chave pública RSA fornecida pelo operador."""
    record = _mapping(envelope, "attestation envelope")
    inner = record.get("envelope") if isinstance(record.get("envelope"), Mapping) else record
    raw_signatures = inner.get("signatures")
    if raw_signatures is None and inner.get("signature") is not None:
        raw_signatures = [inner.get("signature")]
    signatures = _sequence(raw_signatures, "signatures")
    if not signatures:
        return SignatureVerification("unverifiable", "RSA-PKCS1v15-SHA256", "no-signature", 0)
    key = _rsa_public_key(public_key)
    if key is None:
        return SignatureVerification("unverifiable", "RSA-PKCS1v15-SHA256", "unsupported-key", len(signatures))
    payload = _b64url_decode(inner.get("payload"))
    if payload is None:
        return SignatureVerification("unverifiable", "RSA-PKCS1v15-SHA256", "invalid-payload", len(signatures))
    payload_type = _text(inner.get("payloadType"))
    message = _pae(payload_type, payload) if payload_type else payload
    verified = False
    for item in signatures:
        signature = _b64url_decode(item.get("sig")) if isinstance(item, Mapping) else _b64url_decode(item)
        if signature and _rsa_pkcs1v15_sha256(key[0], key[1], message, signature):
            verified = True
            break
    status = "verified" if verified else "invalid"
    return SignatureVerification(status, "RSA-PKCS1v15-SHA256", "signature-match" if verified else "signature-mismatch", len(signatures))

def classify_provenance(data: Any, public_key: Any = None) -> ProvenanceClassification:
    """G-0670: signed, unsigned, invalid ou unverifiable — sem inferir confiança."""
    record = _mapping(data, "provenance")
    inner = record.get("envelope") if isinstance(record.get("envelope"), Mapping) else record
    has_signature = bool(inner.get("signatures") or inner.get("signature") or record.get("signatures") or record.get("signature"))
    if not has_signature:
        return ProvenanceClassification("unsigned", False, "no-signature", None)
    if public_key is None:
        return ProvenanceClassification("unverifiable", True, "no-public-key", None)
    result = verify_attestation_signature(record, public_key)
    status = {"verified": "signed", "invalid": "invalid", "unverifiable": "unverifiable"}[result.status]
    return ProvenanceClassification(status, True, result.reason, result)



# ---------------------------------------------------------------------------
# G-0672 / G-0673 — in-toto e materiais versus SBOM
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ArtifactRecord(_Record):
    order: int
    name: str
    hashes: tuple[tuple[str, str], ...]

@dataclass(frozen=True)
class IntotoAttestation(_Record):
    kind: str
    predicate_type: str
    subjects: tuple[ArtifactRecord, ...]
    materials: tuple[ArtifactRecord, ...]
    products: tuple[ArtifactRecord, ...]
    predicate: Mapping[str, Any]
    extra: Mapping[str, Any]

def _artifact_records(raw: Any, label: str) -> tuple[ArtifactRecord, ...]:
    records: list[ArtifactRecord] = []
    if isinstance(raw, Mapping):
        iterator: Any = raw.items()
    else:
        iterator = enumerate(_sequence(raw, label))
    for order, item in enumerate(iterator):
        if isinstance(raw, Mapping):
            name, value = item
        else:
            _, value = item
            name = value.get("name") if isinstance(value, Mapping) else ""
        if isinstance(value, Mapping):
            digests = value.get("digest") if isinstance(value.get("digest"), Mapping) else {
                key: val for key, val in value.items() if key not in {"name"}
            }
            hashes = tuple(sorted((str(key), str(val)) for key, val in digests.items()))
            name = _text(name or value.get("name"))
        else:
            hashes = ()
            name = _text(name)
        records.append(ArtifactRecord(order, name, hashes))
    return tuple(records)

def import_intoto_attestation(data: Any) -> IntotoAttestation:
    """G-0672: lê statement/link in-toto preservando ordem de materiais e produtos."""
    record = _mapping(data, "in-toto attestation")
    inner = record.get("signed") if isinstance(record.get("signed"), Mapping) else record
    kind = _text(inner.get("_type") or inner.get("type"))
    source = inner.get("predicate") if isinstance(inner.get("predicate"), Mapping) else inner
    materials = source.get("materials") if source.get("materials") is not None else inner.get("materials")
    products = source.get("products") if source.get("products") is not None else inner.get("products")
    return IntotoAttestation(
        kind=kind, predicate_type=_text(source.get("predicateType") or inner.get("predicateType")),
        subjects=_artifact_records(inner.get("subject"), "subject"),
        materials=_artifact_records(materials, "materials"),
        products=_artifact_records(products, "products"),
        predicate=_deep(dict(source)), extra=_deep(record),
    )

@dataclass(frozen=True)
class MaterialMatch(_Record):
    material: str
    component: str
    basis: str

@dataclass(frozen=True)
class MaterialsComparison(_Record):
    matched: tuple[MaterialMatch, ...]
    materials_without_dependency: tuple[str, ...]
    dependencies_without_material: tuple[str, ...]

def compare_attestation_materials(attestation: Any, sbom: Any) -> MaterialsComparison:
    """G-0673: compara materiais declarados com as dependências do SBOM."""
    if not isinstance(attestation, IntotoAttestation):
        attestation = import_intoto_attestation(attestation)
    doc = as_sbom_document(sbom)
    material_keys: dict[str, ArtifactRecord] = {}
    for material in attestation.materials:
        key = material.name.lower()
        if key:
            material_keys.setdefault(key, material)
        for algorithm, digest in material.hashes:
            material_keys.setdefault(_digest_key(algorithm, digest), material)
    matched: list[MaterialMatch] = []
    used: set[int] = set()
    for component in doc.components:
        candidates: list[tuple[str, ArtifactRecord]] = []
        name = _text(getattr(component, "name", "")).lower()
        if name in material_keys:
            candidates.append(("name", material_keys[name]))
        for identifier in component_identifiers(component):
            if identifier.value.lower() in material_keys:
                candidates.append(("identifier", material_keys[identifier.value.lower()]))
        for algorithm, digest in getattr(component, "hashes", ()):
            key = _digest_key(algorithm, digest)
            if key in material_keys:
                candidates.append(("digest", material_keys[key]))
        for basis, material in candidates:
            if id(material) in used:
                continue
            used.add(id(material))
            matched.append(MaterialMatch(material.name, component_label(component), basis))
            break
    missing_materials = tuple(
        material.name for material in attestation.materials if id(material) not in used and material.name
    )
    matched_components = {item.component for item in matched}
    missing_dependencies = tuple(
        component_label(component) for component in doc.components
        if component_label(component) not in matched_components
    )
    return MaterialsComparison(tuple(matched), missing_materials, missing_dependencies)



# ---------------------------------------------------------------------------
# G-0674 — etapas de build sem evidência no pacote
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StepEvidence(_Record):
    step: str
    status: str
    evidence: tuple[str, ...]

@dataclass(frozen=True)
class BuildStepEvidence(_Record):
    steps: tuple[StepEvidence, ...]
    unsubstantiated: tuple[str, ...]
    supported: tuple[str, ...]

def _steps_from(source: Any) -> list[str]:
    if isinstance(source, ProvenanceDocument):
        values: list[Any] = [source.parameters.get("externalParameters"), source.parameters.get("internalParameters"), source.extra]
    elif isinstance(source, SbomDocument):
        values = [source.extra]
    elif isinstance(source, Mapping):
        values = [source]
    elif isinstance(source, (list, tuple)):
        values = list(source)
    else:
        raise ValidationError("unsupported build step source")
    steps: list[str] = []
    for value in values:
        if isinstance(value, Mapping):
            for key in ("steps", "buildSteps"):
                steps.extend(item for item in _texts(value.get(key)))
        elif isinstance(value, (list, tuple)):
            steps.extend(_texts(value))
    return list(dict.fromkeys(steps))

def _evidence_tokens(package: Any) -> tuple[str, ...]:
    record = _mapping(package, "package")
    tokens: set[str] = set()
    pending: list[Any] = [record]
    while pending and len(tokens) < _MAX_ITEMS:
        node = pending.pop()
        if isinstance(node, Mapping):
            for key, value in node.items():
                if _text(key):
                    tokens.add(_text(key).lower())
                pending.append(value)
        elif isinstance(node, (list, tuple)):
            pending.extend(node)
        elif isinstance(node, str) and node.strip():
            tokens.add(node.strip().lower())
    return tuple(sorted(tokens))

def find_unsubstantiated_build_steps(source: Any, package: Any, steps: Any = None) -> BuildStepEvidence:
    """G-0674: etapas declaradas sem evidência no pacote fornecido.

    A ausência é relatada como tal: não é prova de que a etapa não aconteceu.
    """
    declared = list(dict.fromkeys(_texts(steps))) if steps is not None else _steps_from(source)
    tokens = _evidence_tokens(package)
    results: list[StepEvidence] = []
    for step in declared:
        needle = step.lower()
        pattern = re.compile(r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])") if needle else None
        matches = tuple(token for token in tokens if pattern and pattern.search(token))[:10]
        results.append(StepEvidence(step, "supported" if matches else "unsubstantiated", matches))
    return BuildStepEvidence(
        steps=tuple(results),
        unsubstantiated=tuple(item.step for item in results if item.status == "unsubstantiated"),
        supported=tuple(item.step for item in results if item.status == "supported"),
    )



# ---------------------------------------------------------------------------
# G-0675 — build declarado versus release publicado
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SubjectChange(_Record):
    name: str
    status: str
    build_digests: Mapping[str, str]
    release_digests: Mapping[str, str]

@dataclass(frozen=True)
class MetadataChange(_Record):
    field: str
    build: str
    release: str
    status: str

@dataclass(frozen=True)
class BuildReleaseComparison(_Record):
    status: str
    components: SbomDiff | None
    subjects: tuple[SubjectChange, ...]
    metadata: tuple[MetadataChange, ...]

def _side(value: Any, label: str) -> tuple[SbomDocument | None, ProvenanceDocument | None, Mapping[str, Any]]:
    record = _mapping(value, label)
    sbom: SbomDocument | None = None
    provenance: ProvenanceDocument | None = None
    if isinstance(record.get("sbom"), SbomDocument):
        sbom = record["sbom"]
    elif record.get("sbom") is not None:
        sbom = as_sbom_document(record["sbom"])
    elif record.get("bomFormat") == "CycloneDX" or record.get("spdxVersion"):
        sbom = as_sbom_document(record)
    if isinstance(record.get("provenance"), ProvenanceDocument):
        provenance = record["provenance"]
    elif record.get("provenance") is not None:
        provenance = import_slsa_provenance(record["provenance"])
    elif record.get("predicate") is not None or record.get("buildDefinition") is not None:
        provenance = import_slsa_provenance(record)
    return sbom, provenance, record.get("artifacts") if isinstance(record.get("artifacts"), Mapping) else {}

def _side_subjects(provenance: ProvenanceDocument | None, artifacts: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for subject in provenance.subjects if provenance else ():
        result[subject.name] = dict(subject.digests)
    for name, value in artifacts.items():
        digests: dict[str, str] = {}
        if isinstance(value, str):
            digests["sha256"] = value.lower()
        elif isinstance(value, Mapping):
            for algorithm, digest in value.items():
                if algorithm != "data":
                    digests[str(algorithm).lower()] = str(digest).lower()
        elif isinstance(value, (bytes, bytearray, memoryview)):
            digests["sha256"] = hashlib.sha256(bytes(value)).hexdigest()
        result.setdefault(str(name), {}).update(digests)
    return result

def compare_build_release(build: Any, release: Any) -> BuildReleaseComparison:
    """G-0675: diferenças entre build declarado e release publicado (ambos fornecidos)."""
    build_sbom, build_prov, build_artifacts = _side(build, "build")
    release_sbom, release_prov, release_artifacts = _side(release, "release")
    if not any((build_sbom, build_prov, build_artifacts)) or not any((release_sbom, release_prov, release_artifacts)):
        raise ValidationError("build and release must both provide sbom, provenance or artifacts")

    diff: SbomDiff | None = None
    if build_sbom is not None and release_sbom is not None:
        diff = compare_sboms(build_sbom, release_sbom)
    metadata: list[MetadataChange] = []
    if build_sbom is not None and release_sbom is None:
        metadata.append(MetadataChange("sbom", build_sbom.name, "", "sbom-only-in-build"))
    if build_sbom is None and release_sbom is not None:
        metadata.append(MetadataChange("sbom", "", release_sbom.name, "sbom-only-in-release"))
    if build_prov is not None or release_prov is not None:
        for field in ("builder_id", "source_uri", "build_type"):
            before = getattr(build_prov, field, "") if build_prov else ""
            after = getattr(release_prov, field, "") if release_prov else ""
            if before != after:
                metadata.append(MetadataChange(field, str(before), str(after), "changed"))
        before_params = _jsonable(build_prov.parameters) if build_prov else {}
        after_params = _jsonable(release_prov.parameters) if release_prov else {}
        if before_params != after_params:
            metadata.append(MetadataChange("parameters", str(before_params), str(after_params), "changed"))

    build_subjects = _side_subjects(build_prov, build_artifacts)
    release_subjects = _side_subjects(release_prov, release_artifacts)
    subjects: list[SubjectChange] = []
    for name in sorted(set(build_subjects) | set(release_subjects)):
        first = build_subjects.get(name, {})
        second = release_subjects.get(name, {})
        if name not in build_subjects:
            status = "only-in-release"
        elif name not in release_subjects:
            status = "only-in-build"
        elif first == second:
            status = "unchanged"
        else:
            status = "digests-changed"
        subjects.append(SubjectChange(name, status, dict(first), dict(second)))

    divergent = bool(
        (diff and diff.divergent) or any(item.status not in {"unchanged"} for item in subjects)
        or bool(metadata)
    )
    return BuildReleaseComparison("divergent" if divergent else "consistent", diff, tuple(subjects), tuple(metadata))

_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_JOBS_RE = re.compile(r"^jobs:\s*(?:#.*)?$")

_PERMISSIONS_RE = re.compile(r"^(\s*)permissions:\s*(.*?)\s*(?:#.*)?$")

_KEY_RE = re.compile(r"^(\s+)([A-Za-z_][\w-]*)\s*:\s*(?:#.*)?$")

_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")

_GIT_SPEC_RE = re.compile(r"git\+|git://|github:|git@|\.git(?:$|[?#])|^git\s", re.I)

_GIT_COMMIT_RE = re.compile(r"(?:@|[?&#](?:rev|commit|ref)=)([0-9a-fA-F]{7,40})(?:$|[#?&/\s])")

_LICENSE_FILENAME_RE = re.compile(
    r"^(LICENSE|LICENCE|COPYING|NOTICE|PATENTS|LEGAL|AUTHORS|THIRD[-_ ]?PARTY)", re.I
)

# G-0683/G-0684: hosts públicos conhecidos; todo o resto é tratado como privado.
KNOWN_PUBLIC_REGISTRIES = frozenset({
    "registry.npmjs.org", "registry.yarnpkg.com", "npmjs.org", "pypi.org",
    "files.pythonhosted.org", "crates.io", "static.crates.io", "proxy.golang.org",
    "sum.golang.org", "github.com", "gitlab.com", "repo.maven.apache.org",
    "nuget.org", "registry.nuget.org",
})

KNOWN_LICENSE_IDS = (
    "MIT", "Apache-2.0", "GPL-3.0", "GPL-2.0", "AGPL-3.0", "LGPL-3.0",
    "LGPL-2.1", "BSD-3-Clause", "BSD-2-Clause", "ISC", "MPL-2.0", "EPL-2.0",
    "CC0-1.0", "Unlicense",
)

_LICENSE_HINTS = {
    "APACHE LICENSE": "Apache-2.0",
    "GNU AFFERO GENERAL PUBLIC LICENSE": "AGPL-3.0",
    "GNU GENERAL PUBLIC LICENSE": "GPL-2.0",
    "GNU LESSER GENERAL PUBLIC LICENSE": "LGPL-2.1",
    "MOZILLA PUBLIC LICENSE": "MPL-2.0",
    "PERMISSION IS HEREBY GRANTED, FREE OF CHARGE": "MIT",
    "REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS": "BSD-3-Clause",
}

_PURL_PREFIX = {
    "npm": "pkg:npm/", "pypi": "pkg:pypi/", "cargo": "pkg:cargo/",
    "go": "pkg:golang/", "generic": "pkg:generic/",
}

_PY_DIST_MAP = {
    "bs4": "beautifulsoup4", "yaml": "PyYAML", "PIL": "Pillow",
    "cv2": "opencv-python", "dateutil": "python-dateutil", "pkg_resources": "setuptools",
    "dotenv": "python-dotenv", "jwt": "PyJWT", "cryptography": "cryptography",
    "requests": "requests", "flask": "Flask", "django": "Django",
}

_JS_BUILTINS = frozenset({
    "fs", "path", "os", "util", "http", "https", "crypto", "events", "stream",
    "url", "buffer", "child_process", "assert", "net", "tls", "zlib", "process",
    "module", "querystring", "string_decoder", "timers", "worker_threads",
})



# ---------------------------------------------------------------------------
# Infraestrutura comum
# ---------------------------------------------------------------------------

def _text__w3_14b(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()

def _as_text(data: Any, label: str) -> str:
    if isinstance(data, str):
        return data
    if isinstance(data, (bytes, bytearray)):
        try:
            return bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{label} is not valid UTF-8") from exc
    raise ValidationError(f"{label} must be str or bytes")

def _as_object(data: Any, label: str) -> dict[str, Any]:
    if isinstance(data, Mapping):
        return dict(data)
    text = _as_text(data, label)
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{label} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be a JSON object")
    return value

def _hex(value: Any) -> str:
    return _text__w3_14b(value).lower().replace("0x", "").replace(":", "").replace(" ", "")

def _is_hex_digest(value: str) -> bool:
    return bool(_SHA1_RE.fullmatch(value) or _HEX64_RE.fullmatch(value))

def _norm(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "-", _text__w3_14b(value).lower()).strip("-")

def _field_names(instance: Any) -> set[str]:
    return {item.name for item in fields(instance)}

def _serialize(value: Any) -> Any:
    if hasattr(value, "as_dict"):
        return value.as_dict()
    if isinstance(value, Mapping):
        return {str(key): _serialize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_serialize(item) for item in value]
    if isinstance(value, (dict, set)):
        return copy.deepcopy(value)
    return value

class _Record__w3_14b:
    """Mixin de serialização e leitura por chave para os resultados."""

    def as_dict(self) -> dict[str, Any]:
        return {item.name: _serialize(getattr(self, item.name)) for item in fields(self)}

    def __getitem__(self, key: str) -> Any:
        if key not in _field_names(self):
            raise KeyError(key)
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default) if key in _field_names(self) else default

def _files_input(files: Any) -> list[tuple[str, str]]:
    """Aceita ``{path: texto}``, lista de pares ou lista de ``{"path", "content"}``."""
    if isinstance(files, (str, bytes, bytearray)):
        raise ValidationError("files must be a mapping or an iterable of files")
    result: list[tuple[str, str]] = []
    if isinstance(files, Mapping):
        for path, content in files.items():
            result.append((_text__w3_14b(path), _as_text(content, f"file {path}")))
        return result
    try:
        iterator = iter(files)
    except TypeError as exc:
        raise ValidationError("files must be a mapping or an iterable of files") from exc
    for item in iterator:
        if isinstance(item, Mapping):
            path = _text__w3_14b(item.get("path") or item.get("name"))
            content = _as_text(item.get("content") if item.get("content") is not None
                               else item.get("text", ""), f"file {path}")
            result.append((path, content))
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            result.append((_text__w3_14b(item[0]), _as_text(item[1], "file")))
        else:
            raise ValidationError("each file must be a pair or a mapping with path/content")
    return result

def _iter_records(data: Any, container_keys: Sequence[str], label: str) -> list[Mapping[str, Any]]:
    """Normaliza inventários em lista de registros, preservando mapas indexados."""
    if isinstance(data, (str, bytes, bytearray)):
        text = _as_text(data, label)
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{label} is not valid JSON") from exc
    if isinstance(data, Mapping):
        for key in container_keys:
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, Mapping)]
            if isinstance(value, Mapping):
                return [
                    dict(item, inventory_key=str(index)) if isinstance(item, Mapping) else item
                    for index, item in value.items() if isinstance(item, Mapping)
                ]
        return [data]
    if isinstance(data, (list, tuple)):
        return [item for item in data if isinstance(item, Mapping)]
    raise ValidationError(f"{label} must be a mapping or a list of records")

def _safe_root(path: Any) -> Path:
    root = Path(path)
    if not root.exists() or not root.is_dir():
        raise ValidationError(f"directory not found: {root}")
    return root

def _walk_files(root: Path, *, names: set[str] | None = None,
                suffixes: set[str] | None = None, max_files: int = 1000) -> list[Path]:
    found: list[Path] = []
    seen = 0
    for candidate in root.rglob("*"):
        seen += 1
        if seen > max(1, max_files) * 4:
            break
        if candidate.is_symlink() or not candidate.is_file():
            continue
        if names is not None and candidate.name.lower() not in names:
            continue
        if suffixes is not None and candidate.suffix.lower() not in suffixes:
            continue
        found.append(candidate)
        if len(found) >= max(1, max_files):
            break
    return sorted(found)

def _read_text(path: Path, label: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(f"cannot read {label}: {path}") from exc



# ---------------------------------------------------------------------------
# G-0676 a G-0679 — workflows de CI
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WorkflowFile(_Record__w3_14b):
    """G-0676: arquivo de workflow catalogado, com digest e contagens."""
    path: str
    sha256: str
    lines: int
    jobs: tuple[str, ...]
    uses: tuple[str, ...]
    permissions: int

@dataclass(frozen=True)
class WorkflowRevision(_Record__w3_14b):
    """G-0676: revisão de repositório com seus arquivos de workflow."""
    name: str
    workflows: tuple[WorkflowFile, ...]

@dataclass(frozen=True)
class WorkflowRepo(_Record__w3_14b):
    """G-0676: repositório agrupado por revisões de workflow."""
    name: str
    revisions: tuple[WorkflowRevision, ...]

@dataclass(frozen=True)
class WorkflowCatalog(_Record__w3_14b):
    """G-0676: catálogo determinístico de workflows exportados."""
    repositories: tuple[WorkflowRepo, ...]

def _job_names(text: str) -> tuple[str, ...]:
    names: list[str] = []
    in_jobs = False
    indent: int | None = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _JOBS_RE.match(line):
            in_jobs = True
            indent = None
            continue
        if not in_jobs:
            continue
        match = _KEY_RE.match(line)
        if not match:
            continue
        width = len(match.group(1))
        if indent is None:
            indent = width
        if width == indent:
            names.append(match.group(2))
    return tuple(dict.fromkeys(names))

def _iter_uses(text: str) -> Iterator[tuple[int, str]]:
    for number, line in enumerate(text.splitlines(), 1):
        match = _USES_RE.match(line)
        if match:
            yield number, match.group(1)

@dataclass(frozen=True)
class ActionRef(_Record__w3_14b):
    """G-0678: referência ``uses:`` classificada como pinned/mutável/local."""
    action: str
    ref: str
    kind: str
    line: int
    path: str
    mutable: bool

def list_action_refs(text: Any, path: str = "") -> tuple[ActionRef, ...]:
    """G-0678: lista referências ``uses:`` com classificação local/pinned/mutável. Lista referências ``uses:`` com classificação local/pinned/mutável."""
    body = _as_text(text, "workflow")
    refs: list[ActionRef] = []
    for number, value in _iter_uses(body):
        if value.startswith("./"):
            kind, action, ref = "local", value, ""
        elif value.startswith("docker://"):
            rest = value[len("docker://"):]
            action, separator, ref = rest.rpartition("@") if "@" in rest else (rest, "", "")
            if not separator:
                action, ref = rest, "(tag)"
            kind = "pinned" if ref.lower().startswith("sha256:") else "mutable"
        else:
            action, separator, ref = value.rpartition("@")
            if not separator:
                action, ref, kind = value, "", "missing-ref"
            else:
                kind = "pinned" if _SHA1_RE.fullmatch(ref) else "mutable"
        refs.append(ActionRef(action, ref, kind, number, _text__w3_14b(path),
                              kind in {"mutable", "missing-ref"}))
    return tuple(refs)

def find_mutable_action_refs(text: Any, path: str = "") -> tuple[ActionRef, ...]:
    """G-0678: apenas referências que podem mudar sem alterar o arquivo."""
    return tuple(item for item in list_action_refs(text, path) if item.mutable)

@dataclass(frozen=True)
class PermissionEntry(_Record__w3_14b):
    """G-0677: um escopo de ``permissions:`` e seu nível declarado."""
    scope: str
    level: str
    owner: str
    line: int
    risky: bool

@dataclass(frozen=True)
class PermissionReport(_Record__w3_14b):
    """G-0677: entradas de permissão, escopos com escrita e resumo."""
    entries: tuple[PermissionEntry, ...]
    write_scopes: tuple[str, ...]
    summary: dict[str, int]

def analyze_workflow_permissions(text: Any) -> PermissionReport:
    """G-0677: lê blocos ``permissions:`` sem executar o workflow."""
    lines = _as_text(text, "workflow").splitlines()
    entries: list[PermissionEntry] = []
    write_scopes: list[str] = []
    in_jobs = False
    job_indent: int | None = None
    current_job = ""
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        if _JOBS_RE.match(line):
            in_jobs, job_indent, current_job = True, None, ""
            index += 1
            continue
        if in_jobs:
            match = _KEY_RE.match(line)
            if match:
                width = len(match.group(1))
                if job_indent is None:
                    job_indent = width
                if width == job_indent:
                    current_job = match.group(2)
            elif not line[:1].isspace():
                in_jobs, job_indent, current_job = False, None, ""
        match = _PERMISSIONS_RE.match(line)
        if not match:
            index += 1
            continue
        indent = len(match.group(1))
        rest = match.group(2).strip()
        owner = current_job if (in_jobs and current_job and indent > 0) else "workflow"
        if rest in {"read-all", "write-all", "none"}:
            risky = rest == "write-all"
            entries.append(PermissionEntry("*", rest, owner, index + 1, risky))
            if risky:
                write_scopes.append(f"{owner}:*")
        elif rest:
            entries.append(PermissionEntry(rest, "unspecified", owner, index + 1, False))
        else:
            cursor = index + 1
            while cursor < len(lines):
                sub = lines[cursor]
                if not sub.strip() or sub.strip().startswith("#"):
                    cursor += 1
                    continue
                width = len(sub) - len(sub.lstrip())
                if width <= indent:
                    break
                item = re.match(r"^\s*([A-Za-z_][\w-]*)\s*:\s*([^\s#]+)", sub)
                if item:
                    scope, level = item.group(1), item.group(2)
                    risky = level in {"write", "write-all"}
                    entries.append(PermissionEntry(scope, level, owner, cursor + 1, risky))
                    if risky:
                        write_scopes.append(f"{owner}:{scope}")
                cursor += 1
            index = cursor
            continue
        index += 1
    summary = {
        "total": len(entries),
        "write": sum(1 for item in entries if item.risky),
        "owners": len({item.owner for item in entries}),
    }
    return PermissionReport(tuple(entries), tuple(dict.fromkeys(write_scopes)), summary)

@dataclass(frozen=True)
class ShaComparison(_Record__w3_14b):
    """G-0679: resultado da comparação de dois SHAs fornecidos."""
    action: str
    pinned: str
    declared: str
    match: bool
    reason: str

def compare_pinned_action_sha(action: Any, pinned_sha: Any, vendor_sha: Any) -> ShaComparison:
    """G-0679: compara dois SHAs *fornecidos*; não consulta o fornecedor."""
    name = _text__w3_14b(action)
    pinned, declared = _hex(pinned_sha), _hex(vendor_sha)
    match = False
    if not pinned or not declared:
        reason = "missing"
    elif not _is_hex_digest(pinned) or not _is_hex_digest(declared):
        reason = "invalid"
    elif len(pinned) != len(declared):
        reason = "length-mismatch"
    else:
        match = pinned == declared
        reason = "match" if match else "mismatch"
    return ShaComparison(name, pinned, declared, match, reason)

def _workflow_file(path: str, content: str) -> WorkflowFile:
    refs = list_action_refs(content, path)
    return WorkflowFile(
        path=path,
        sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        lines=len(content.splitlines()),
        jobs=_job_names(content),
        uses=tuple(item.action for item in refs),
        permissions=len(analyze_workflow_permissions(content).entries),
    )

def catalog_ci_workflows(exported: Any) -> WorkflowCatalog:
    """G-0676: cataloga arquivos exportados por repositório e revisão."""
    if isinstance(exported, (str, bytes, bytearray)):
        exported = _as_object(exported, "exported workflows")
    entries: list[tuple[str, str, str, str]] = []
    if isinstance(exported, Mapping):
        for repo, revisions in exported.items():
            repository = _text__w3_14b(repo)
            if isinstance(revisions, Mapping):
                for revision, files in revisions.items():
                    label = _text__w3_14b(revision)
                    if isinstance(files, Mapping):
                        entries.extend(
                            (repository, label, _text__w3_14b(path), _as_text(content, f"workflow {path}"))
                            for path, content in files.items()
                        )
                    elif isinstance(files, (list, tuple)):
                        for item in files:
                            if not isinstance(item, Mapping):
                                raise ValidationError("workflow entries must be mappings")
                            entries.append((repository, label,
                                            _text__w3_14b(item.get("path")),
                                            _as_text(item.get("content", ""), "workflow")))
            elif isinstance(revisions, (list, tuple)):
                for item in revisions:
                    if not isinstance(item, Mapping):
                        raise ValidationError("workflow entries must be mappings")
                    entries.append((repository,
                                    _text__w3_14b(item.get("revision") or item.get("ref")),
                                    _text__w3_14b(item.get("path")),
                                    _as_text(item.get("content", ""), "workflow")))
    elif isinstance(exported, (list, tuple)):
        for item in exported:
            if not isinstance(item, Mapping):
                raise ValidationError("workflow entries must be mappings")
            entries.append((
                _text__w3_14b(item.get("repository") or item.get("repo")),
                _text__w3_14b(item.get("revision") or item.get("ref")),
                _text__w3_14b(item.get("path")),
                _as_text(item.get("content", ""), "workflow"),
            ))
    else:
        raise ValidationError("exported workflows must be a mapping or a list")

    repos: dict[str, dict[str, dict[str, str]]] = {}
    for repository, revision, path, content in entries:
        if not repository or not revision or not path:
            raise ValidationError("repository, revision and path are required")
        repos.setdefault(repository, {}).setdefault(revision, {})[path] = content

    result: list[WorkflowRepo] = []
    for repository in sorted(repos):
        revisions: list[WorkflowRevision] = []
        for revision in sorted(repos[repository]):
            files = tuple(_workflow_file(path, repos[repository][revision][path])
                          for path in sorted(repos[repository][revision]))
            revisions.append(WorkflowRevision(revision, files))
        result.append(WorkflowRepo(repository, tuple(revisions)))
    return WorkflowCatalog(tuple(result))



# ---------------------------------------------------------------------------
# G-0680 a G-0684 — manifests, lockfiles e registries
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SbomDependency(_Record__w3_14b):
    """G-0680: dependência normalizada de um manifest fornecido."""
    name: str
    version: str
    ecosystem: str
    scope: str
    source: str
    raw_spec: str
    extra: dict[str, Any] = field(default_factory=dict)

def _dep(name: Any, version: Any, ecosystem: str, scope: str, source: str,
         spec: Any, **extra: Any) -> SbomDependency:
    return SbomDependency(
        name=_text__w3_14b(name), version=_text__w3_14b(version), ecosystem=ecosystem,
        scope=scope, source=_text__w3_14b(source), raw_spec=_text__w3_14b(spec), extra=dict(extra),
    )

def _strip_spec(value: str) -> str:
    text = _text__w3_14b(value)
    text = re.sub(r"^[v^~<>=!\s]+", "", text)
    text = text.split()[0] if text else ""
    return text.split(",")[0]

def _pep508_dependency(spec: Any, scope: str, source: str) -> SbomDependency | None:
    text = _text__w3_14b(spec)
    if not text or text.startswith("#") or text.startswith("-"):
        return None
    if text.startswith(("git+", "git://", "http://", "https://")):
        match = re.search(r"[#&]egg=([A-Za-z0-9_.-]+)", text)
        name = match.group(1) if match else ""
        return _dep(name, "", "pypi", scope, source, text, url=text) if name else None
    match = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]+\])?\s*(.*)$", text)
    if not match:
        return None
    name = match.group(1)
    rest = match.group(3) or ""
    version = _strip_spec(rest) if rest and not rest.startswith(("git+", "http")) else ""
    return _dep(name, version, "pypi", scope, source, text,
                extras=match.group(2) or "")

def _parse_package_json(text: str, source: str) -> list[SbomDependency]:
    data = _as_object(text, source)
    sections = {
        "dependencies": "production", "devDependencies": "development",
        "optionalDependencies": "production", "peerDependencies": "production",
    }
    deps: list[SbomDependency] = []
    for section, scope in sections.items():
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            raw = _text__w3_14b(spec)
            deps.append(_dep(name, _strip_spec(raw), "npm", scope, source, raw,
                             section=section))
    return deps

def _parse_pnpm(text: str, source: str) -> list[SbomDependency]:
    deps: list[SbomDependency] = []
    section = ""
    pattern = re.compile(r"^\s{2}/?((?:@[^/:\s]+/)?[^/@:\s]+)@([^:\s]+):\s*$")
    for line in _as_text(text, source).splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        header = re.match(r"^([A-Za-z][\w-]*):\s*$", line)
        if header and not line.startswith(" "):
            section = header.group(1)
            continue
        match = pattern.match(line)
        if match:
            scope = "development" if section in {"devDependencies", "dev"} else "production"
            deps.append(_dep(match.group(1), match.group(2), "npm", scope, source,
                             f"{match.group(1)}@{match.group(2)}", lock_section=section))
    return deps

def _parse_yarn(text: str, source: str) -> list[SbomDependency]:
    lines = _as_text(text, source).splitlines()
    deps: list[SbomDependency] = []
    for index, line in enumerate(lines):
        if not line or line[0].isspace() or not line.rstrip().endswith(":"):
            continue
        header = line.rstrip()[:-1]
        for key in [item.strip().strip('"') for item in header.split(",")]:
            if "@" not in key:
                continue
            name, _, spec = key.rpartition("@")
            if not name:
                continue
            version = ""
            for following in lines[index + 1:index + 9]:
                found = re.match(r'^\s+version\s+"([^"]+)"', following)
                if found:
                    version = found.group(1)
                    break
                if following and not following[0].isspace():
                    break
            deps.append(_dep(name, version, "npm", "production", source, spec))
    return deps

def _parse_cargo_manifest(text: str, source: str) -> list[SbomDependency]:
    deps: list[SbomDependency] = []
    section = ""
    scope = "production"
    for raw in _as_text(text, source).splitlines():
        line = raw.strip()
        header = re.match(r"^\[([^\]]+)\]", line)
        if header:
            section = header.group(1)
            scope = "development" if "dev" in section else "production"
            continue
        if not section.endswith("dependencies"):
            continue
        match = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.*)$", line)
        if not match:
            continue
        name, rest = match.group(1), match.group(2)
        found = re.search(r'version\s*=\s*"([^"]+)"', rest)
        version = found.group(1) if found else ""
        if not version:
            found = re.match(r'^"([^"]+)"', rest)
            version = found.group(1) if found else ""
        git = re.search(r'git\s*=\s*"([^"]+)"', rest)
        spec = git.group(1) if git else (version or rest)
        deps.append(_dep(name, version, "cargo", scope, source, spec,
                         git=git.group(1) if git else ""))
    return deps

def _parse_go_mod(text: str, source: str) -> list[SbomDependency]:
    deps: list[SbomDependency] = []
    in_block = False
    for raw in _as_text(text, source).splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line.startswith(")"):
            in_block = False
            continue
        if not (in_block or line.startswith("require ")):
            continue
        body = line[len("require "):] if line.startswith("require ") else line
        parts = body.split()
        if len(parts) < 2:
            continue
        deps.append(_dep(parts[0], parts[1], "go", "production", source, parts[1],
                         indirect="// indirect" in line))
    return deps

def _parse_go_sum(text: str, source: str) -> list[SbomDependency]:
    deps: list[SbomDependency] = []
    for line in _as_text(text, source).splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1].endswith("/go.mod"):
            continue
        deps.append(_dep(parts[0], parts[1], "go", "production", source, parts[1]))
    return deps

def _parse_requirements(text: str, source: str) -> list[SbomDependency]:
    scope = "development" if re.search(r"dev|test", source, re.I) else "production"
    deps: list[SbomDependency] = []
    for line in _as_text(text, source).splitlines():
        item = _pep508_dependency(line.split(";")[0], scope, source)
        if item:
            deps.append(item)
    return deps

def _quoted_items(line: str) -> list[str]:
    return re.findall(r'"([^"]+)"|\'([^\']+)\'', line)

def _parse_pyproject(text: str, source: str) -> list[SbomDependency]:
    section = ""
    group = "production"
    collecting = False
    deps: list[SbomDependency] = []
    for raw in _as_text(text, source).splitlines():
        line = raw.strip()
        header = re.match(r"^\[([^\]]+)\]", line)
        if header:
            section = header.group(1).strip()
            collecting = False
            continue
        if section == "project" and re.match(r"^dependencies\s*=", line):
            collecting = True
            group = "production"
        elif section == "project.optional-dependencies":
            named = re.match(r"^([A-Za-z0-9_-]+)\s*=", line)
            if named:
                group = "development"
                collecting = True
        if not collecting:
            continue
        for first, second in _quoted_items(line):
            item = _pep508_dependency(first or second, group, source)
            if item:
                deps.append(item)
        if line.endswith("]"):
            collecting = False
    return deps

def _parse_pipfile(text: str, source: str) -> list[SbomDependency]:
    deps: list[SbomDependency] = []
    scope = "production"
    for raw in _as_text(text, source).splitlines():
        line = raw.strip()
        header = re.match(r"^\[([^\]]+)\]", line)
        if header:
            section = header.group(1)
            scope = "development" if "dev" in section else "production"
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*=\s*(.*)$", line)
        if not match:
            continue
        name, rest = match.group(1), match.group(2)
        found = re.search(r'version\s*=\s*"([^"]+)"', rest)
        version = found.group(1) if found else ""
        if not version:
            found = re.match(r'^"([^"]+)"', rest)
            version = found.group(1) if found else ""
        deps.append(_dep(name, version, "pypi", scope, source, version or rest))
    return deps

def _parse_npm_lock(text: str, source: str) -> list[SbomDependency]:
    data = _as_object(text, source)
    deps: list[SbomDependency] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, info in packages.items():
            if not path:
                continue
            name = _text__w3_14b(path).split("node_modules/")[-1]
            if not name:
                continue
            version = _text__w3_14b(info.get("version")) if isinstance(info, Mapping) else ""
            scope = "development" if isinstance(info, Mapping) and info.get("dev") else "production"
            deps.append(_dep(name, version, "npm", scope, source, version))
    legacy = data.get("dependencies")
    if isinstance(legacy, dict) and not packages:
        for name, info in legacy.items():
            version = _text__w3_14b(info.get("version")) if isinstance(info, Mapping) else _text__w3_14b(info)
            deps.append(_dep(name, version, "npm", "production", source, version))
    return deps

def _parse_cargo_lock(text: str, source: str) -> list[SbomDependency]:
    deps: list[SbomDependency] = []
    for block in re.split(r"(?m)^\[\[package\]\]\s*$", _as_text(text, source))[1:]:
        name = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
        version = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
        source_field = re.search(r'(?m)^source\s*=\s*"([^"]+)"', block)
        if not name:
            continue
        spec = source_field.group(1) if source_field else ""
        deps.append(_dep(name.group(1), version.group(1) if version else "",
                         "cargo", "production", source, spec,
                         git=spec if spec.startswith("git+") else ""))
    return deps

_MANIFEST_PARSERS = {
    "npm": _parse_package_json, "npm-lock": _parse_npm_lock, "pnpm": _parse_pnpm,
    "yarn": _parse_yarn, "cargo": _parse_cargo_manifest,
    "cargo-lock": _parse_cargo_lock, "go-mod": _parse_go_mod,
    "go-sum": _parse_go_sum, "pip": _parse_requirements,
    "pipfile": _parse_pipfile, "pyproject": _parse_pyproject,
}

def _detect_manifest(path: str) -> str:
    name = Path(path).name.lower()
    exact = {
        "package.json": "npm", "package-lock.json": "npm-lock",
        "pnpm-lock.yaml": "pnpm", "pnpm-workspace.yaml": "pnpm", "yarn.lock": "yarn",
        "cargo.toml": "cargo", "cargo.lock": "cargo-lock", "go.mod": "go-mod",
        "go.sum": "go-sum", "pipfile": "pipfile", "pyproject.toml": "pyproject",
        "requirements.txt": "pip",
    }
    if name in exact:
        return exact[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return "pip"
    return ""

@dataclass(frozen=True)
class ManifestFile(_Record__w3_14b):
    """G-0680: manifest lido, com formato detectado pelo nome do arquivo."""
    path: str
    format: str
    dependency_count: int
    error: str

@dataclass(frozen=True)
class ManifestImport(_Record__w3_14b):
    """G-0680: dependências e arquivos de manifest importados."""
    files: tuple[ManifestFile, ...]
    dependencies: tuple[SbomDependency, ...]

def import_dependency_manifests(files: Any) -> ManifestImport:
    """G-0680: lê manifests npm, pnpm, Yarn, Cargo, Go e Python."""
    records: list[ManifestFile] = []
    deps: list[SbomDependency] = []
    for path, content in _files_input(files):
        name = _detect_manifest(path)
        if not name:
            continue
        try:
            found = _MANIFEST_PARSERS[name](content, path)
        except ValidationError as exc:
            records.append(ManifestFile(path, name, 0, str(exc)))
            continue
        records.append(ManifestFile(path, name, len(found), ""))
        deps.extend(found)
    deps.sort(key=lambda item: (item.source, item.ecosystem, item.name, item.version))
    return ManifestImport(tuple(records), tuple(deps))

def _lock_versions(text: str, hint: str | None = None) -> dict[tuple[str, str], str]:
    stripped = text.strip()
    name = (hint or "").lower()
    if not name and stripped.startswith("{"):
        name = "npm-lock"
    if not name and "[[package]]" in stripped:
        name = "cargo-lock"
    if not name and re.search(r"(?m)^\S+\s+v?\d[\w.+-]*\s+h1:", stripped):
        name = "go-sum"
    if not name and re.search(r"(?m)^\s+\S+@\d", stripped):
        name = "pnpm"
    if not name and re.search(r"(?m)^\S+@\^?\d.*:$", stripped):
        name = "yarn"
    if name not in _MANIFEST_PARSERS:
        name = "pip"
    result: dict[tuple[str, str], str] = {}
    for item in _MANIFEST_PARSERS[name](text, "lockfile"):
        result[(item.name.lower(), item.ecosystem)] = item.version
    return result

@dataclass(frozen=True)
class DependencyChange(_Record__w3_14b):
    """G-0681: mudança de versão de dependência entre lockfiles."""
    name: str
    ecosystem: str
    before: str
    after: str

@dataclass(frozen=True)
class LockfileDiff(_Record__w3_14b):
    """G-0681: adições, remoções, atualizações e inalteradas."""
    added: tuple[SbomDependency, ...]
    removed: tuple[SbomDependency, ...]
    updated: tuple[DependencyChange, ...]
    unchanged_count: int

def diff_lockfiles(before: Any, after: Any, *, format: str | None = None) -> LockfileDiff:
    """G-0681: compara lockfiles fornecidos, sem consultar commits remotos."""
    old = _lock_versions(_as_text(before, "before lockfile"), format)
    new = _lock_versions(_as_text(after, "after lockfile"), format)
    added = tuple(_dep(name, version, ecosystem, "", "after", version)
                  for (name, ecosystem), version in sorted(new.items())
                  if (name, ecosystem) not in old)
    removed = tuple(_dep(name, version, ecosystem, "", "before", version)
                    for (name, ecosystem), version in sorted(old.items())
                    if (name, ecosystem) not in new)
    updated: list[DependencyChange] = []
    unchanged = 0
    for key in sorted(set(old) & set(new)):
        if old[key] != new[key]:
            updated.append(DependencyChange(key[0], key[1], old[key], new[key]))
        else:
            unchanged += 1
    return LockfileDiff(added, removed, tuple(updated), unchanged)

def _coerce_dep(value: Any) -> SbomDependency:
    if isinstance(value, SbomDependency):
        return value
    if isinstance(value, Mapping):
        extras = {key: item for key, item in value.items()
                  if key not in {"name", "version", "ecosystem", "scope", "source",
                                 "raw_spec", "spec", "extra", "purl", "url"}}
        extra = dict(value.get("extra") or {})
        if value.get("purl"):
            extra["purl"] = value["purl"]
        if value.get("url"):
            extra["url"] = value["url"]
        return _dep(value.get("name"), value.get("version"),
                    _text__w3_14b(value.get("ecosystem")) or "generic",
                    _text__w3_14b(value.get("scope")), _text__w3_14b(value.get("source")),
                    value.get("raw_spec") or value.get("spec") or "", **extra, **extras)
    raise ValidationError("dependencies must be SbomDependency objects or mappings")

def _dependency_urls(dep: SbomDependency) -> list[str]:
    values = [dep.raw_spec]
    for key in ("git", "url", "purl", "registry", "source_url", "downloadLocation"):
        value = dep.extra.get(key)
        if value:
            values.append(_text__w3_14b(value))
    return [value for value in values if value]

@dataclass(frozen=True)
class GitDependencyFinding(_Record__w3_14b):
    """G-0682: dependência Git sem revisão imutável declarada."""
    name: str
    ecosystem: str
    source: str
    spec: str
    reason: str

def find_git_dependencies_without_immutable_ref(dependencies: Iterable[Any]) -> tuple[GitDependencyFinding, ...]:
    """G-0682: dependências Git sem commit/revisão imutável declarado."""
    findings: list[GitDependencyFinding] = []
    for value in dependencies:
        dep = _coerce_dep(value)
        urls = _dependency_urls(dep)
        if not any(_GIT_SPEC_RE.search(item) for item in urls):
            continue
        if any(_GIT_COMMIT_RE.search(item) for item in urls):
            continue
        findings.append(GitDependencyFinding(
            dep.name, dep.ecosystem, dep.source, dep.raw_spec,
            "dependência Git sem commit imutável declarado",
        ))
    return tuple(findings)

def _registry_host(value: str) -> str:
    text = _text__w3_14b(value)
    if not text:
        return ""
    if text.startswith("pkg:"):
        prefixes = {
            "pkg:npm/": "registry.npmjs.org", "pkg:pypi/": "pypi.org",
            "pkg:cargo/": "crates.io", "pkg:golang/": "proxy.golang.org",
            "pkg:maven/": "repo.maven.apache.org", "pkg:nuget/": "nuget.org",
        }
        for prefix, host in prefixes.items():
            if text.lower().startswith(prefix):
                return host
        return ""
    git_host = re.match(r"git@([^:\s/]+):", text)
    if git_host:
        return git_host.group(1).lower()
    parsed = urlparse(text if "://" in text else f"//{text}")
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host

@dataclass(frozen=True)
class RegistryEntry(_Record__w3_14b):
    """G-0683: host de registro com pacotes e ecossistemas observados."""
    host: str
    known: bool
    ecosystems: tuple[str, ...]
    components: tuple[str, ...]
    count: int

@dataclass(frozen=True)
class RegistryInventory(_Record__w3_14b):
    """G-0683: inventário de hosts de registro declarados."""
    entries: tuple[RegistryEntry, ...]

def inventory_package_registries(dependencies: Iterable[Any]) -> RegistryInventory:
    """G-0683: inventaria hosts de registro a partir dos dados declarados."""
    hosts: dict[str, dict[str, Any]] = {}
    for value in dependencies:
        dep = _coerce_dep(value)
        for item in _dependency_urls(dep):
            host = _registry_host(item)
            if not host:
                continue
            entry = hosts.setdefault(host, {"eco": set(), "names": set()})
            if dep.ecosystem:
                entry["eco"].add(dep.ecosystem)
            if dep.name:
                entry["names"].add(dep.name)
    entries = tuple(
        RegistryEntry(host, host in KNOWN_PUBLIC_REGISTRIES,
                      tuple(sorted(data["eco"])), tuple(sorted(data["names"])),
                      len(data["names"]))
        for host, data in sorted(hosts.items())
    )
    return RegistryInventory(entries)

@dataclass(frozen=True)
class RegistryFinding(_Record__w3_14b):
    """G-0684: registro privado/desconhecido sem origem documentada."""
    host: str
    reason: str
    components: tuple[str, ...]

def _host_documented(host: str, documented: Iterable[Any]) -> bool:
    for entry in documented:
        pattern = _text__w3_14b(entry).lower()
        if pattern == host:
            return True
        if pattern.startswith("*.") and host.endswith(pattern[1:]):
            return True
    return False

def find_undocumented_private_registries(
    dependencies: Iterable[Any], documented_hosts: Iterable[Any] = ()
) -> tuple[RegistryFinding, ...]:
    """G-0684: registros não públicos e não documentados pelo proprietário."""
    findings: list[RegistryFinding] = []
    for entry in inventory_package_registries(dependencies).entries:
        if entry.known or _host_documented(entry.host, documented_hosts):
            continue
        private = (
            re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", entry.host) is not None
            or entry.host in {"localhost"}
            or entry.host.endswith((".local", ".internal", ".corp", ".lan", ".home"))
        )
        reason = ("registro privado sem origem documentada" if private
                  else "registro desconhecido sem origem documentada")
        findings.append(RegistryFinding(entry.host, reason, entry.components))
    return tuple(findings)



# ---------------------------------------------------------------------------
# G-0685 a G-0689 — metadados, licenças, scan de fonte e origem
# ---------------------------------------------------------------------------

_METADATA_FIELDS = (
    "name", "version", "description", "license", "homepage", "repository",
    "author", "maintainers", "keywords",
)

_RISKY_METADATA = {"name", "version", "repository", "license"}

def _metadata_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        for key in ("url", "name", "value"):
            if key in value:
                return _metadata_value(value[key])
        return {str(key): _metadata_value(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return sorted(_metadata_value(item) for item in value)
    return _text__w3_14b(value)

@dataclass(frozen=True)
class MetadataDifference(_Record__w3_14b):
    """G-0685: divergência de campo entre metadados fornecidos."""
    field: str
    published: Any
    repository: Any
    status: str
    risky: bool

@dataclass(frozen=True)
class MetadataComparison(_Record__w3_14b):
    """G-0685: campo a campo, consistência e campos não comparados."""
    differences: tuple[MetadataDifference, ...]
    consistent: bool
    uncompared: tuple[str, ...]

def compare_package_metadata(published: Any, repository: Any) -> MetadataComparison:
    """G-0685: compara metadados *fornecidos*; não publica nem consulta nada."""
    first = _as_object(published, "published metadata")
    second = _as_object(repository, "repository metadata")
    differences: list[MetadataDifference] = []
    for key in _METADATA_FIELDS:
        has_first, has_second = key in first, key in second
        if not has_first and not has_second:
            continue
        if not has_first:
            differences.append(MetadataDifference(key, None, _metadata_value(second[key]),
                                                   "missing-in-published", False))
            continue
        if not has_second:
            differences.append(MetadataDifference(key, _metadata_value(first[key]), None,
                                                   "missing-in-repository", False))
            continue
        left, right = _metadata_value(first[key]), _metadata_value(second[key])
        status = "match" if left == right else "mismatch"
        differences.append(MetadataDifference(key, left, right, status,
                                               key in _RISKY_METADATA and status == "mismatch"))
    uncompared = tuple(sorted((set(first) | set(second)) - set(_METADATA_FIELDS)))
    return MetadataComparison(tuple(differences),
                              all(item.status in {"match", "missing-in-published",
                                                  "missing-in-repository"}
                                  for item in differences),
                              uncompared)

@dataclass(frozen=True)
class LicenseNotice(_Record__w3_14b):
    """G-0686: aviso de licença reconhecido por nome e conteúdo."""
    path: str
    kind: str
    spdx_ids: tuple[str, ...]
    sha256: str
    size: int

def _notice_kind(name: str) -> str:
    upper = name.upper()
    if "THIRD" in upper:
        return "third-party"
    for token in ("COPYING", "NOTICE", "PATENTS", "LEGAL", "AUTHORS", "LICENCE", "LICENSE"):
        if token in upper:
            return token.lower()
    return "license"

def recognize_license_notices(path: Any, *, max_files: int = 500) -> tuple[LicenseNotice, ...]:
    """G-0686: reconhece arquivos/LICENSE/NOTICE em um diretório fornecido."""
    root = _safe_root(path)
    notices: list[LicenseNotice] = []
    found = 0
    for candidate in root.rglob("*"):
        if found >= max(1, max_files):
            break
        if candidate.is_symlink() or not candidate.is_file():
            continue
        if not _LICENSE_FILENAME_RE.match(candidate.name):
            continue
        relative = candidate.relative_to(root).as_posix()
        try:
            data = candidate.read_bytes()[:131072]
        except OSError as exc:
            raise ValidationError(f"cannot read license notice: {candidate}") from exc
        text = data.decode("utf-8", errors="replace")
        upper = text.upper()
        ids = {license_id for license_id in KNOWN_LICENSE_IDS
               if re.search(r"\b" + re.escape(license_id) + r"\b", text, re.I)}
        for hint, license_id in _LICENSE_HINTS.items():
            if hint in upper:
                ids.add(license_id)
        notices.append(LicenseNotice(relative, _notice_kind(candidate.name),
                                     tuple(sorted(ids)), hashlib.sha256(data).hexdigest(),
                                     len(data)))
        found += 1
    return tuple(sorted(notices, key=lambda item: item.path))

def _purl_for(name: str, version: str, ecosystem: str) -> str:
    prefix = _PURL_PREFIX.get(ecosystem, _PURL_PREFIX["generic"])
    encoded = quote(name.lower().replace(" ", "-"), safe="@._-/")
    return prefix + encoded + (f"@{version}" if version else "")

def _component_from(value: Any) -> Component:
    if isinstance(value, Component):
        return value
    if isinstance(value, Mapping):
        extra = dict(value.get("extra") or {})
        hashes = tuple(tuple(item) for item in (value.get("hashes") or ()))
        licenses = tuple(value.get("licenses") or ())
        return Component(
            name=_text__w3_14b(value.get("name")), version=_text__w3_14b(value.get("version")),
            purl=_text__w3_14b(value.get("purl")), hashes=hashes, licenses=licenses,
            supplier=_text__w3_14b(value.get("supplier")), extra=extra,
        )
    raise ValidationError("components must be Component objects or mappings")

def scan_source_sbom(path: Any, *, project_name: str = "",
                     max_files: int = 1000) -> SbomDocument:
    """G-0687/G-0688: SBOM inferido por leitura estática, sem executar código."""
    root = _safe_root(path)
    manifest_names = {
        "package.json", "package-lock.json", "pnpm-lock.yaml", "pnpm-workspace.yaml",
        "yarn.lock", "cargo.toml", "cargo.lock", "go.mod", "go.sum", "pipfile",
        "pyproject.toml", "requirements.txt",
    }
    manifest_paths = [
        item for item in _walk_files(root, names=manifest_names, max_files=max_files)
        if _detect_manifest(item.name) or item.name.lower().startswith("requirements")
    ]
    declared: list[SbomDependency] = []
    for manifest in manifest_paths:
        try:
            declared.extend(import_dependency_manifests({str(manifest): _read_text(manifest, "manifest")}).dependencies)
        except ValidationError:
            continue

    python_files = _walk_files(root, suffixes={".py"}, max_files=max_files)
    local_modules = {item.stem for item in python_files}
    stdlib = set(getattr(sys, "stdlib_module_names", ()))
    inferred: list[SbomDependency] = []
    for source in python_files:
        try:
            tree = ast.parse(_read_text(source, "source"), filename=str(source))
        except (SyntaxError, ValidationError):
            continue
        for node in ast.walk(tree):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                modules = [node.module]
            for module in modules:
                top = module.split(".")[0]
                if top in stdlib or top in local_modules or top.startswith("_"):
                    continue
                name = _PY_DIST_MAP.get(top, top)
                inferred.append(_dep(name, "", "pypi", "production", str(source), module,
                                     inferred_from=top))

    js_suffixes = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    for source in _walk_files(root, suffixes=js_suffixes, max_files=max_files):
        text = _read_text(source, "source")
        packages = re.findall(r"(?:require\(\s*|from\s+|import\s+)['\"]([^'\"]+)['\"]", text)
        for value in packages:
            if value.startswith(".") or "/" in value.lstrip("@") and not value.startswith("@"):
                continue
            parts = value.split("/")
            name = "/".join(parts[:2]) if value.startswith("@") else parts[0]
            if not name or name in _JS_BUILTINS:
                continue
            inferred.append(_dep(name, "", "npm", "production", str(source), value,
                                 inferred_from=value))

    merged: dict[tuple[str, str], SbomDependency] = {
        (item.name.lower(), item.version): item for item in inferred
    }
    for item in declared:
        merged[(item.name.lower(), item.version)] = item
    components: list[Component] = []
    for item in sorted(merged.values(), key=lambda dep: (dep.name.lower(), dep.version)):
        components.append(Component(
            name=item.name, version=item.version,
            purl=_purl_for(item.name, item.version, item.ecosystem),
            hashes=(), licenses=(), supplier="",
            extra={"origin": "declared" if item in declared else "inferred",
                   "scope": item.scope, "source": item.source,
                   "ecosystem": item.ecosystem, "raw_spec": item.raw_spec},
        ))
    return SbomDocument(
        format="source-scan", version="1", name=_text__w3_14b(project_name) or root.name,
        components=tuple(components),
        extra={"root": str(root), "declared_count": len(declared),
               "inferred_count": sum(1 for item in components
                                     if item.extra.get("origin") == "inferred")},
    )

def component_origin(component: Any) -> str:
    """G-0688: ``declared``, ``inferred`` ou ``unknown`` para um componente."""
    item = _component_from(component)
    origin = _text__w3_14b(item.extra.get("origin")).lower()
    return origin if origin in {"declared", "inferred"} else "unknown"

def annotate_component_origins(
    components: Iterable[Any], *, inferred: Iterable[Any] = (),
    declared: Iterable[Any] = (),
) -> tuple[Component, ...]:
    """G-0688: marca explicitamente a origem de cada componente."""
    inferred_names = {_norm(item) for item in inferred}
    declared_names = {_norm(item) for item in declared}
    result: list[Component] = []
    for value in components:
        item = _component_from(value)
        if _norm(item.name) in declared_names and _norm(item.name) not in inferred_names:
            origin = "declared"
        elif _norm(item.name) in inferred_names and _norm(item.name) not in declared_names:
            origin = "inferred"
        else:
            origin = component_origin(item)
        extra = copy.deepcopy(item.extra)
        extra["origin"] = origin
        result.append(Component(item.name, item.version, item.purl, item.hashes,
                                item.licenses, item.supplier, extra))
    return tuple(result)

@dataclass(frozen=True)
class OriginFinding(_Record__w3_14b):
    """G-0689: componente sem origem verificável e os motivos."""
    name: str
    version: str
    origin: str
    reasons: tuple[str, ...]

@dataclass(frozen=True)
class OriginReport(_Record__w3_14b):
    """G-0689: resumo de componentes com origem verificável."""
    total: int
    verifiable_count: int
    findings: tuple[OriginFinding, ...]

def report_components_without_verifiable_origin(components: Iterable[Any]) -> OriginReport:
    """G-0689: componentes sem origem declarada e evidência mínima."""
    findings: list[OriginFinding] = []
    verifiable = 0
    total = 0
    for value in components:
        item = _component_from(value)
        total += 1
        origin = component_origin(item)
        reasons: list[str] = []
        if origin == "inferred":
            reasons.append("inferido por scanner")
        elif origin == "unknown":
            reasons.append("origem não declarada")
        if not item.purl:
            reasons.append("sem purl")
        if not item.hashes:
            reasons.append("sem hash")
        if not item.supplier:
            reasons.append("sem fornecedor")
        if origin == "declared" and (item.purl or item.hashes):
            verifiable += 1
        else:
            findings.append(OriginFinding(item.name, item.version, origin, tuple(reasons)))
    return OriginReport(total, verifiable, tuple(findings))



# ---------------------------------------------------------------------------
# G-0690 a G-0694 — HBOM, SaaSBOM, CBOM, ML-BOM e comparação
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BomComponent(_Record__w3_14b):
    """G-0690/G-0691: componente comum de HBOM e SaaSBOM."""
    kind: str
    name: str
    version: str
    identifiers: dict[str, Any]
    extra: dict[str, Any] = field(default_factory=dict)

@dataclass(frozen=True)
class BomDocument(_Record__w3_14b):
    """G-0690/G-0691: HBOM ou SaaSBOM simplificado e local."""
    kind: str
    name: str
    components: tuple[BomComponent, ...]
    source: str
    extra: dict[str, Any] = field(default_factory=dict)

def _bom_component(record: Mapping[str, Any], kind: str, name_keys: Sequence[str],
                   version_keys: Sequence[str], id_keys: Sequence[str]) -> BomComponent:
    name = next((_text__w3_14b(record.get(key)) for key in name_keys if _text__w3_14b(record.get(key))), "")
    version = next((_text__w3_14b(record.get(key)) for key in version_keys if _text__w3_14b(record.get(key))), "")
    identifiers = {key: _metadata_value(record[key]) for key in id_keys if record.get(key) not in (None, "")}
    used = set(name_keys) | set(version_keys) | set(id_keys) | {"type", "kind"}
    extra = {key: copy.deepcopy(value) for key, value in record.items() if key not in used}
    return BomComponent(kind or _text__w3_14b(record.get("type")), name, version, identifiers, extra)

def import_hardware_inventory(data: Any) -> BomDocument:
    """G-0690: normaliza inventário de hardware em HBOM simplificado."""
    records = _iter_records(data, ("assets", "hardware", "devices", "components", "items"),
                            "hardware inventory")
    components = tuple(sorted((
        _bom_component(record, "hardware",
                       ("name", "asset", "device", "model", "hostname"),
                       ("firmware", "version", "revision"),
                       ("manufacturer", "vendor", "serial", "serialNumber", "partNumber", "model", "tag"))
        for record in records
    ), key=lambda item: (item.kind, item.name)))
    source = data.get("source") if isinstance(data, Mapping) else ""
    return BomDocument("HBOM", _text__w3_14b(source) or "hardware", components, "local-inventory",
                       {"record_count": len(records)})

def import_service_inventory(data: Any) -> BomDocument:
    """G-0691: normaliza inventário de serviços em SaaSBOM simplificado."""
    records = _iter_records(data, ("services", "saas", "apps", "components", "items"),
                            "service inventory")
    components = tuple(sorted((
        _bom_component(record, "service",
                       ("name", "service", "app", "application"),
                       ("version", "plan", "tier"),
                       ("vendor", "provider", "region", "endpoint", "dataClassification",
                        "account", "environment"))
        for record in records
    ), key=lambda item: (item.kind, item.name)))
    source = data.get("source") if isinstance(data, Mapping) else ""
    return BomDocument("SaaSBOM", _text__w3_14b(source) or "services", components, "local-inventory",
                       {"record_count": len(records)})

@dataclass(frozen=True)
class CryptoAsset(_Record__w3_14b):
    """G-0692: ativo cripto categorizado a partir de CBOM declarado."""
    name: str
    category: str
    algorithm: str
    primitive: str
    strength: str
    mode: str
    extra: dict[str, Any] = field(default_factory=dict)

def catalog_crypto_bom(data: Any) -> "CryptoCatalog":
    """G-0692: cataloga algoritmos, bibliotecas e protocolos declarados em CBOM."""
    records = _iter_records(data, ("components", "cryptographicAssets", "assets", "items"), "CBOM")
    catalog: dict[str, list[CryptoAsset]] = {
        "algorithms": [], "libraries": [], "protocols": [], "other": [],
    }
    algorithms = {
        "AES", "RSA", "ECDSA", "ECDH", "Ed25519", "SHA-1", "SHA-256", "SHA-512",
        "SHA3-256", "HMAC", "MD5", "Blowfish", "ChaCha20", "Scrypt", "Argon2", "PBKDF2",
    }
    libraries = {"openssl", "libsodium", "bouncycastle", "golang.org/x/crypto", "cryptography", "mbedtls"}
    protocols = {"TLS", "SSL", "IPsec", "SSH", "HTTPS", "WPA2", "WPA3", "PGP", "Signal"}
    for record in records:
        props = record.get("cryptoProperties")
        props = props if isinstance(props, Mapping) else {}
        name = _text__w3_14b(record.get("name"))
        asset_type = _text__w3_14b(props.get("assetType") or record.get("type")).lower()
        algorithm = _text__w3_14b(props.get("algorithm") or record.get("algorithm"))
        primitive = _text__w3_14b(props.get("primitive"))
        strength = _text__w3_14b(props.get("strength") or props.get("keyLength"))
        mode = _text__w3_14b(props.get("mode"))
        if "algorithm" in asset_type or algorithm in algorithms or name in algorithms:
            category = "algorithms"
        elif "protocol" in asset_type or name in protocols or algorithm in protocols:
            category = "protocols"
        elif "library" in asset_type or "implementation" in asset_type or name.lower() in libraries:
            category = "libraries"
        else:
            category = "other"
        extra = {key: copy.deepcopy(value) for key, value in record.items()
                 if key not in {"name", "type", "cryptoProperties", "algorithm"}}
        catalog[category].append(CryptoAsset(name, category, algorithm, primitive,
                                             strength, mode, extra))
    for key in catalog:
        catalog[key].sort(key=lambda item: item.name)
    return CryptoCatalog(*(tuple(catalog[key]) for key in
                           ("algorithms", "libraries", "protocols", "other")),
                         {key: len(value) for key, value in catalog.items()})

@dataclass(frozen=True)
class CryptoCatalog(_Record__w3_14b):
    """G-0692: algoritmos, bibliotecas, protocolos e resumo do CBOM."""
    algorithms: tuple[CryptoAsset, ...]
    libraries: tuple[CryptoAsset, ...]
    protocols: tuple[CryptoAsset, ...]
    other: tuple[CryptoAsset, ...]
    summary: dict[str, int]

@dataclass(frozen=True)
class MlModel(_Record__w3_14b):
    """G-0693: modelo de ML com metadados de treinamento declarados."""
    name: str
    version: str
    framework: str
    dataset: str
    training: dict[str, Any]
    hashes: tuple[tuple[str, str], ...]
    licenses: tuple[str, ...]
    extra: dict[str, Any] = field(default_factory=dict)

@dataclass(frozen=True)
class MlDataset(_Record__w3_14b):
    """G-0693: dataset de ML declarado no ML-BOM."""
    name: str
    version: str
    source: str
    extra: dict[str, Any] = field(default_factory=dict)

@dataclass(frozen=True)
class MlBom(_Record__w3_14b):
    """G-0693: modelos e datasets do ML-BOM fornecido."""
    models: tuple[MlModel, ...]
    datasets: tuple[MlDataset, ...]
    extra: dict[str, Any] = field(default_factory=dict)

def import_ml_bom(data: Any) -> MlBom:
    """G-0693: inventaria modelos e metadados de treinamento de ML-BOM."""
    records = _iter_records(data, ("components", "models", "artifacts", "items"), "ML-BOM")
    models: list[MlModel] = []
    datasets: list[MlDataset] = []
    for record in records:
        kind = _text__w3_14b(record.get("type") or record.get("kind")).lower()
        training = record.get("training")
        if isinstance(training, Mapping):
            training = copy.deepcopy(dict(training))
        else:
            training = {}
        name = _text__w3_14b(record.get("name"))
        if kind in {"dataset", "ml-dataset"} or ("dataset" in kind and not training):
            datasets.append(MlDataset(
                name, _text__w3_14b(record.get("version")),
                _text__w3_14b(record.get("source") or training.get("source")),
                {key: copy.deepcopy(value) for key, value in record.items()
                 if key not in {"name", "version", "source", "type", "kind"}},
            ))
            continue
        hashes = tuple(
            (key.lower(), _text__w3_14b(value))
            for key, value in (record.get("hashes") or {}).items()
        ) if isinstance(record.get("hashes"), Mapping) else ()
        licenses = tuple(_text__w3_14b(item) for item in (record.get("licenses") or ()) if _text__w3_14b(item))
        models.append(MlModel(
            name, _text__w3_14b(record.get("version")),
            _text__w3_14b(record.get("framework") or training.get("framework")),
            _text__w3_14b(training.get("dataset") or record.get("dataset")),
            training, hashes, licenses,
            {key: copy.deepcopy(value) for key, value in record.items()
             if key not in {"name", "version", "framework", "dataset", "hashes",
                            "licenses", "training", "type", "kind"}},
        ))
    models.sort(key=lambda item: (item.name, item.version))
    datasets.sort(key=lambda item: (item.name, item.version))
    return MlBom(tuple(models), tuple(datasets), {"record_count": len(records)})

def _document_components(value: Any) -> list[Component]:
    if isinstance(value, Mapping):
        return [_component_from(item) for item in (value.get("components") or ())]
    if isinstance(value, SbomDocument) or isinstance(value, BomDocument):
        return [_component_from(item) for item in value.components]
    try:
        return [_component_from(item) for item in value]
    except TypeError as exc:
        raise ValidationError("BOM input must be a document, mapping or iterable") from exc

def _component_key(component: Component) -> str:
    if component.purl:
        return _text__w3_14b(component.purl).lower()
    return f"{component.name.lower()}@{component.version.lower()}"

def _component_identity(component: Component) -> str:
    """Identidade estável do componente, sem a versão, para comparação de BOMs."""
    if component.purl:
        return _text__w3_14b(component.purl).lower().split("@", 1)[0]
    return component.name.lower()

@dataclass(frozen=True)
class ComponentChange__w3_14b(_Record__w3_14b):
    """G-0694: mudança de versão entre BOM de build e de release."""
    name: str
    before_version: str
    after_version: str
    key: str

@dataclass(frozen=True)
class BomComparison(_Record__w3_14b):
    """G-0694: adicionados, removidos, alterados e comuns entre BOMs."""
    added: tuple[Component, ...]
    removed: tuple[Component, ...]
    changed: tuple[ComponentChange__w3_14b, ...]
    common_count: int
    summary: dict[str, int]

def compare_boms(release: Any, build: Any) -> BomComparison:
    """G-0694: divergências entre BOM de release e BOM de build."""
    after = {_component_identity(item): item for item in _document_components(release)}
    before = {_component_identity(item): item for item in _document_components(build)}
    added = tuple(after[key] for key in sorted(set(after) - set(before)))
    removed = tuple(before[key] for key in sorted(set(before) - set(after)))
    changed = tuple(
        ComponentChange__w3_14b(after[key].name, before[key].version, after[key].version, key)
        for key in sorted(set(after) & set(before))
        if before[key].version != after[key].version
    )
    common = len(set(after) & set(before)) - len(changed)
    return BomComparison(added, removed, changed, common, {
        "added": len(added), "removed": len(removed),
        "changed": len(changed), "common": common,
    })



# ---------------------------------------------------------------------------
# G-0695 a G-0700 — política, transparência, filtro, índice, diff e fixtures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignatureCheck(_Record__w3_14b):
    """G-0695: conformidade declarada de assinatura com a política."""
    name: str
    compliant: bool
    reasons: tuple[str, ...]
    extra: dict[str, Any] = field(default_factory=dict)

@dataclass(frozen=True)
class SignaturePolicyReport(_Record__w3_14b):
    """G-0695: resultado da política de assinatura por artefato."""
    results: tuple[SignatureCheck, ...]
    compliant: bool
    checked_count: int

def check_signature_policy(artifacts: Any, policy: Any) -> SignaturePolicyReport:
    """G-0695: conformidade declarada com política de assinatura obrigatória.

    A função não verifica criptograficamente a assinatura: ela avalia os
    metadados fornecidos (``status``, ``key_id``, ``algorithm``, ``signer``).
    """
    rules = _as_object(policy, "signature policy")
    if isinstance(artifacts, Mapping):
        items = [dict(value, name=key) if isinstance(value, Mapping) else {"name": key, "signature": value}
                 for key, value in artifacts.items()]
    elif isinstance(artifacts, (list, tuple)):
        items = [dict(item) for item in artifacts if isinstance(item, Mapping)]
    else:
        raise ValidationError("artifacts must be a mapping or a list of records")
    required = bool(rules.get("required", True))
    allowed_keys = {_text__w3_14b(item) for item in (rules.get("allowed_key_ids") or ())}
    algorithms = {_text__w3_14b(item).lower() for item in (rules.get("required_algorithms") or ())}
    signers = {_text__w3_14b(item) for item in (rules.get("required_signers") or ())}
    results: list[SignatureCheck] = []
    for item in items:
        name = _text__w3_14b(item.get("name"))
        signature = item.get("signature")
        reasons: list[str] = []
        if not isinstance(signature, Mapping) or not signature:
            if required:
                reasons.append("assinatura obrigatória não declarada")
        else:
            status = _text__w3_14b(signature.get("status")).lower()
            if status not in {"valid", "verified", "verified-declared"}:
                reasons.append("status de assinatura não verificado")
            key_id = _text__w3_14b(signature.get("key_id"))
            if allowed_keys and key_id not in allowed_keys:
                reasons.append("chave fora da lista permitida")
            algorithm = _text__w3_14b(signature.get("algorithm")).lower()
            if algorithms and algorithm not in algorithms:
                reasons.append("algoritmo não permitido pela política")
            signer = _text__w3_14b(signature.get("signer"))
            if signers and signer not in signers:
                reasons.append("signer não autorizado")
        results.append(SignatureCheck(name, not reasons, tuple(reasons),
                                      {key: copy.deepcopy(value) for key, value in item.items()
                                       if key != "name"}))
    return SignaturePolicyReport(tuple(results),
                                 all(item.compliant for item in results), len(results))

# G-0696: campos de transparência avaliados, sem alegação de segurança.
TRANSPARENCY_FIELDS = ("builder", "source_uri", "subject_digest", "materials", "parameters")

TRANSPARENCY_CLAIM = (
    "transparência declarada com base nos dados fornecidos; não afirma segurança do build"
)

@dataclass(frozen=True)
class TransparencyAssessment(_Record__w3_14b):
    """G-0696: transparência declarada, sem afirmar segurança do build."""
    present: tuple[str, ...]
    missing: tuple[str, ...]
    transparent: bool
    level: str
    claim: str
    details: dict[str, Any]

def assess_provenance_transparency(provenance: Any) -> TransparencyAssessment:
    """G-0696: avalia transparência declarada, sem afirmar segurança total."""
    data = _as_object(provenance, "provenance")
    present: list[str] = []
    missing: list[str] = []
    details: dict[str, Any] = {}
    for key in TRANSPARENCY_FIELDS:
        value = data.get(key)
        if isinstance(value, (list, tuple, dict)):
            filled = bool(value)
        else:
            filled = bool(_text__w3_14b(value))
        if filled:
            present.append(key)
            details[key] = copy.deepcopy(dict(value) if isinstance(value, Mapping) else value)
        else:
            missing.append(key)
    transparent = not missing
    level = "completa" if transparent else ("parcial" if present else "insuficiente")
    return TransparencyAssessment(tuple(present), tuple(missing), transparent, level,
                                  TRANSPARENCY_CLAIM, details)

def _scope_of(component: Component) -> str:
    explicit = _text__w3_14b(component.extra.get("scope")).lower()
    if explicit in {"production", "prod", "runtime"}:
        return "production"
    if explicit in {"development", "dev", "test"}:
        return "development"
    if component.extra.get("dev") is True or component.extra.get("development") is True:
        return "development"
    if "dev" in _text__w3_14b(component.extra.get("bom_location")).lower():
        return "development"
    return "production"

def filter_sbom_by_scope(document: Any, scope: str) -> SbomDocument:
    """G-0697: exporta SBOM filtrado por componente de produção/desenvolvimento."""
    normalized = _norm(scope)
    if normalized in {"production", "prod", "runtime"}:
        wanted = "production"
    elif normalized in {"development", "dev", "test"}:
        wanted = "development"
    else:
        raise ValidationError("scope must be production or development")
    if isinstance(document, SbomDocument):
        original = document
    elif isinstance(document, Mapping):
        original = SbomDocument(
            format=_text__w3_14b(document.get("format") or document.get("bomFormat")),
            version=_text__w3_14b(document.get("version") or document.get("specVersion")),
            name=_text__w3_14b(document.get("name") or document.get("documentName")),
            components=tuple(_component_from(item) for item in document.get("components") or ()),
            extra=copy.deepcopy(dict(document.get("extra") or {})),
        )
    else:
        raise ValidationError("document must be an SbomDocument or a mapping")
    selected = tuple(item for item in original.components if _scope_of(item) == wanted)
    extra = copy.deepcopy(original.extra)
    extra.update({"scope_filter": wanted, "original_count": len(original.components),
                  "filtered_count": len(selected)})
    return SbomDocument(original.format, original.version, original.name, selected, extra)

@dataclass(frozen=True)
class ComponentIndexEntry(_Record__w3_14b):
    """G-0698: componente indexado e projetos que o reutilizam."""
    key: str
    name: str
    version: str
    purl: str
    projects: tuple[str, ...]
    reuse_count: int
IndexEntry = ComponentIndexEntry  # W8-FIX-01: compat alias for the pre-disambiguation name

@dataclass(frozen=True)
class ComponentIndex(_Record__w3_14b):
    """G-0698: índice local de componentes reutilizados."""
    entries: tuple[ComponentIndexEntry, ...]

def build_component_index(projects: Mapping[Any, Any], *,
                          reused_only: bool = True) -> ComponentIndex:
    """G-0698: índice local de componentes reutilizados entre projetos."""
    if not isinstance(projects, Mapping):
        raise ValidationError("projects must be a mapping of name to BOM")
    accumulated: dict[str, dict[str, Any]] = {}
    for project, document in projects.items():
        label = _text__w3_14b(project)
        for component in _document_components(document):
            key = _component_key(component)
            entry = accumulated.setdefault(key, {
                "name": component.name, "version": component.version,
                "purl": component.purl, "projects": set(),
            })
            entry["projects"].add(label)
    entries = tuple(
        ComponentIndexEntry(key, data["name"], data["version"], data["purl"],
                   tuple(sorted(data["projects"])), len(data["projects"]))
        for key, data in accumulated.items()
        if not reused_only or len(data["projects"]) > 1
    )
    return ComponentIndex(tuple(sorted(entries, key=lambda item: (-item.reuse_count, item.key))))

@dataclass(frozen=True)
class SbomTextDiff(_Record__w3_14b):
    """G-0699: diff textual legível entre dois SBOMs."""
    text: str
    summary: dict[str, int]
    comparison: BomComparison

def sbom_diff_text(before: Any, after: Any) -> SbomTextDiff:
    """G-0699: diff textual legível de dois SBOMs para revisão de PR."""
    comparison = compare_boms(after, before)
    lines = ["SBOM diff"]
    lines.append(f"adicionados: {len(comparison.added)}")
    lines.append(f"removidos: {len(comparison.removed)}")
    lines.append(f"alterados: {len(comparison.changed)}")
    lines.append(f"comuns: {comparison.common_count}")
    for item in comparison.added:
        lines.append(f"+ {item.name}@{item.version}")
    for item in comparison.removed:
        lines.append(f"- {item.name}@{item.version}")
    for item in comparison.changed:
        lines.append(f"~ {item.name}: {item.before_version} -> {item.after_version}")
    return SbomTextDiff("\n".join(lines) + "\n", dict(comparison.summary), comparison)

def _fixture_data() -> dict[str, Any]:
    """Fixtures locais mínimas, compatíveis com os esquemas declarados no módulo SBOM."""
    digest = "ab" * 32
    return {
        "cyclonedx_json": {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "demo", "version": "1.0"}},
            "components": [{
                "type": "library", "bom-ref": "lib", "name": "lib", "version": "1.2.3",
                "purl": "pkg:generic/lib@1.2.3",
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "licenses": [{"license": {"id": "MIT"}}],
            }],
        },
        "cyclonedx_xml": (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">'
            '<components><component type="library"><name>lib</name>'
            '<version>1.2.3</version><purl>pkg:generic/lib@1.2.3</purl>'
            '</component></components></bom>\n'
        ),
        "spdx_json": {
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT", "name": "demo",
            "documentNamespace": "urn:example:spdx:demo",
            "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: fixture"]},
            "packages": [{"name": "lib", "SPDXID": "SPDXRef-lib", "versionInfo": "1.2.3",
                          "downloadLocation": "NOASSERTION"}],
        },
        "spdx_tag_value": (
            "SPDXVersion: SPDX-2.2\nDataLicense: CC0-1.0\n"
            "SPDXID: SPDXRef-DOCUMENT\nDocumentName: demo\n\n"
            "PackageName: lib\nSPDXID: SPDXRef-lib\nPackageVersion: 1.2.3\n"
        ),
        "spdx_rdf": (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
            'xmlns:spdx="http://spdx.org/rdf/terms#">'
            '<spdx:SpdxDocument rdf:about="urn:example:spdx:demo">'
            '<spdx:specVersion>SPDX-2.3</spdx:specVersion><spdx:name>demo</spdx:name>'
            '<spdx:describesPackage><spdx:Package rdf:about="SPDXRef-lib">'
            '<spdx:name>lib</spdx:name><spdx:versionInfo>1.2.3</spdx:versionInfo>'
            '</spdx:Package></spdx:describesPackage></spdx:SpdxDocument></rdf:RDF>\n'
        ),
        "hardware_inventory": {
            "assets": [{"name": "srv-01", "model": "R640", "manufacturer": "Acme",
                        "serial": "SN-1", "firmware": "2.1"}],
        },
        "service_inventory": {
            "services": [{"name": "mail", "vendor": "Example", "region": "br-sul",
                          "plan": "pro", "dataClassification": "interno"}],
        },
        "crypto_bom": {
            "components": [
                {"name": "OpenSSL", "type": "library",
                 "cryptoProperties": {"assetType": "library", "algorithm": "AES-256"}},
                {"name": "AES", "type": "algorithm",
                 "cryptoProperties": {"assetType": "algorithm", "algorithm": "AES",
                                      "primitive": "block-cipher", "strength": "256"}},
            ],
        },
        "ml_bom": {
            "components": [
                {"name": "classifier", "type": "model", "version": "3", "framework": "sklearn",
                 "training": {"dataset": "corpus-2026", "metrics": {"accuracy": 0.91}}},
                {"name": "corpus-2026", "type": "dataset", "version": "1",
                 "source": "local-corpus"},
            ],
        },
    }

def schema_fixtures(*, validate: bool = True) -> dict[str, Any]:
    """G-0700: fixtures locais de schema para testes de compatibilidade.

    São documentos sintéticos mínimos, declarados no código, compatíveis com
    os esquemas locais de :mod:`garbage_intel.sbom`. Não são arquivos oficiais
    baixados da rede — isso estaria fora do escopo offline.
    """
    fixtures = copy.deepcopy(_fixture_data())
    if validate:
        import_cyclonedx_json(fixtures["cyclonedx_json"])
        import_cyclonedx_xml(fixtures["cyclonedx_xml"])
        import_spdx_json(fixtures["spdx_json"])
        import_spdx_tag_value(fixtures["spdx_tag_value"])
        import_spdx_rdf(fixtures["spdx_rdf"])
    return fixtures

# ---------------------------------------------------------------------------
# Correlação manifest/lockfile (dependências declaradas versus resolvidas)
# ---------------------------------------------------------------------------

MAX_DEPENDENCY_ENTRIES = 10_000

MAX_CONSTRAINT_LENGTH = 512

_DEPENDENCY_UNPINNED = frozenset({"", "*", "any", "latest", "x", "x.x", "x.x.x"})

_DEPENDENCY_CLAUSE = re.compile(
    r"^(===|==|!=|>=|<=|~=|>|<|=|\^|~)\s*([A-Za-z0-9][A-Za-z0-9._+-]*)$"
)

_DEPENDENCY_SPEC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]*\])?\s*(.*)$")

def _dependency_text(value: Any, label: str, *, limit: int = MAX_CONSTRAINT_LENGTH) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    text = value.strip()
    if len(text) > limit:
        raise ValidationError(f"{label} exceeds {limit} characters")
    return text

def _dependency_name(value: Any, label: str) -> str:
    name = _dependency_text(value, label)
    if not name:
        raise ValidationError(f"{label} must not be empty")
    return name

def _manifest_entries(manifest: Any) -> tuple[dict[str, str], list[str], list[str]]:
    """Normaliza o manifesto; a primeira declaração de cada nome vence."""
    declared: dict[str, str] = {}
    problems: list[str] = []
    duplicates: set[str] = set()
    if isinstance(manifest, Mapping):
        if len(manifest) > MAX_DEPENDENCY_ENTRIES:
            raise ValidationError(f"manifest exceeds {MAX_DEPENDENCY_ENTRIES} entries")
        items: list[tuple[Any, Any]] = list(manifest.items())
    elif isinstance(manifest, (list, tuple)):
        if len(manifest) > MAX_DEPENDENCY_ENTRIES:
            raise ValidationError(f"manifest exceeds {MAX_DEPENDENCY_ENTRIES} entries")
        items = []
        for index, spec in enumerate(manifest):
            text = _dependency_text(spec, f"manifest[{index}]")
            if not text:
                raise ValidationError(f"manifest[{index}] must not be empty")
            match = _DEPENDENCY_SPEC.match(text)
            if not match:
                raise ValidationError(
                    f"manifest[{index}] must be a requirement string like 'name==version'"
                )
            items.append((match.group(1), match.group(2)))
    else:
        raise ValidationError(
            "manifest must be a mapping of names to versions or a list of requirement strings"
        )
    for name, constraint in items:
        clean_name = _dependency_name(name, "manifest name")
        clean_constraint = _dependency_text(constraint, f"constraint for {clean_name}")
        if clean_name in declared:
            duplicates.add(clean_name)
            continue
        declared[clean_name] = clean_constraint
    problems.extend(
        f"duplicate manifest entry: {name} (first constraint kept)"
        for name in sorted(duplicates)
    )
    return declared, problems, sorted(duplicates)

def _lockfile_entries(lockfile: Any) -> dict[str, str]:
    """Valida o lockfile como ``{nome: versão resolvida}``."""
    if not isinstance(lockfile, Mapping):
        raise ValidationError("lockfile must be a mapping of names to resolved versions")
    if len(lockfile) > MAX_DEPENDENCY_ENTRIES:
        raise ValidationError(f"lockfile exceeds {MAX_DEPENDENCY_ENTRIES} entries")
    resolved: dict[str, str] = {}
    for name, version in lockfile.items():
        clean_name = _dependency_name(name, "lockfile name")
        clean_version = _dependency_text(version, f"lockfile version for {clean_name}")
        if not clean_version:
            raise ValidationError(f"lockfile version for {clean_name} must not be empty")
        resolved[clean_name] = clean_version
    return resolved

def _version_key(version: str) -> tuple[int, ...] | None:
    """Componentes numéricos iniciais; sufixos (``-beta``) são ignorados."""
    text = version.strip().lower()
    if text.startswith("v"):
        text = text[1:]
    match = re.match(r"^[0-9]+(?:\.[0-9]+)*", text)
    if not match:
        return None
    return tuple(int(part) for part in match.group(0).split("."))

def _version_prefix(key: tuple[int, ...], width: int) -> tuple[int, ...]:
    head = key[:width]
    return head + (0,) * (width - len(head))

def _compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    first, second = _version_prefix(left, width), _version_prefix(right, width)
    return (first > second) - (first < second)

def _caret_prefix(actual: tuple[int, ...], declared: tuple[int, ...]) -> bool:
    for index, part in enumerate(declared):
        if part:
            width = index + 1
            return _version_prefix(actual, width) == _version_prefix(declared, width)
    width = len(declared)
    return _version_prefix(actual, width) == _version_prefix(declared, width)

def _constraint_state(constraint: str, version: str) -> str:
    """``satisfied``, ``violated`` ou ``unknown`` (comparação conservadora)."""
    text = constraint.strip()
    if text.lower() in _DEPENDENCY_UNPINNED:
        return "satisfied"
    actual = _version_key(version)
    if actual is None:
        return "unknown"
    for clause in text.split(","):
        clause = clause.strip()
        if not clause:
            continue
        match = _DEPENDENCY_CLAUSE.match(clause)
        if not match:
            return "unknown"
        operator, declared_text = match.group(1), match.group(2)
        declared = _version_key(declared_text)
        if declared is None:
            return "unknown"
        comparison = _compare_versions(actual, declared)
        if operator in ("==", "===", "="):
            satisfied = comparison == 0
        elif operator == "!=":
            satisfied = comparison != 0
        elif operator == ">=":
            satisfied = comparison >= 0
        elif operator == "<=":
            satisfied = comparison <= 0
        elif operator == ">":
            satisfied = comparison > 0
        elif operator == "<":
            satisfied = comparison < 0
        elif operator == "~=":
            width = max(1, len(declared) - 1)
            satisfied = comparison >= 0 and _version_prefix(actual, width) == _version_prefix(declared, width)
        elif operator == "^":
            satisfied = comparison >= 0 and _caret_prefix(actual, declared)
        else:  # "~": mesma major.minor declarada
            width = min(len(declared), 2)
            satisfied = comparison >= 0 and _version_prefix(actual, width) == _version_prefix(declared, width)
        if not satisfied:
            return "violated"
    return "satisfied"

def correlate_dependencies(manifest: Any, lockfile: Any) -> dict[str, Any]:
    """Correlaciona dependências declaradas com as versões do lockfile.

    Capacidade: Dependências. ``manifest`` é ``{nome: restrição}`` ou uma lista
    de requisitos (``"nome==1.2"``, ``"nome>=1,<2"``, ``"nome"``); ``lockfile`` é
    ``{nome: versão resolvida}``. Nada é instalado, baixado ou resolvido na
    rede: a comparação é textual/numérica local e conservadora.

    Devolve ``declared``, ``resolved``, ``matched``, ``missing_from_lock``,
    ``extra_in_lock``, ``version_mismatches``, ``unverifiable``,
    ``duplicate_declarations``, ``counts`` e ``problems``. Restrições sem
    operador (``*``, vazia) são consideradas não fixadas: casam, mas geram
    problema. Entradas duplicadas no manifesto mantêm a primeira.
    """
    declared, problems, duplicates = _manifest_entries(manifest)
    resolved = _lockfile_entries(lockfile)
    matched: list[dict[str, str]] = []
    missing: list[str] = []
    mismatches: list[dict[str, str]] = []
    unverifiable: list[dict[str, str]] = []
    unpinned: list[str] = []
    for name in sorted(declared):
        constraint = declared[name]
        if constraint.lower() in _DEPENDENCY_UNPINNED:
            unpinned.append(name)
            problems.append(f"unpinned constraint: {name} ({constraint or '*'})")
        if name not in resolved:
            missing.append(name)
            continue
        version = resolved[name]
        entry = {"name": name, "constraint": constraint, "version": version}
        state = _constraint_state(constraint, version)
        if state == "satisfied":
            matched.append(entry)
        elif state == "violated":
            mismatches.append(entry)
        else:
            unverifiable.append(entry)
            problems.append(f"constraint cannot be compared: {name} ({constraint}) against {version}")
    extra = sorted(name for name in resolved if name not in declared)
    if missing:
        problems.append(f"{len(missing)} declared dependency(ies) missing from lockfile")
    if extra:
        problems.append(f"{len(extra)} lockfile entries not declared in manifest")
    if mismatches:
        problems.append(f"{len(mismatches)} version mismatch(es) between manifest and lockfile")
    return {
        "declared": {name: declared[name] for name in sorted(declared)},
        "resolved": {name: resolved[name] for name in sorted(resolved)},
        "matched": matched,
        "missing_from_lock": missing,
        "extra_in_lock": extra,
        "version_mismatches": mismatches,
        "unverifiable": unverifiable,
        "duplicate_declarations": duplicates,
        "counts": {
            "declared": len(declared),
            "resolved": len(resolved),
            "matched": len(matched),
            "missing_from_lock": len(missing),
            "extra_in_lock": len(extra),
            "version_mismatches": len(mismatches),
            "unverifiable": len(unverifiable),
        },
        "problems": problems,
    }

def explain_dependencies(manifest: Any, lockfile: Any) -> dict[str, Any]:
    """Explica a correlação manifest/lockfile em linhas determinísticas.

    Capacidade: Dependências. Constrói sobre :func:`correlate_dependencies` e
    devolve ``summary``, ``lines``, ``facts`` e ``reason_codes`` (ordenados):
    nomes duplicados, restrições não fixadas, divergências de versão, ausentes
    e sobrando no lockfile. Nenhuma consulta é feita à rede ou ao registro.
    """
    correlation = correlate_dependencies(manifest, lockfile)
    counts = correlation["counts"]
    declared = correlation["declared"]
    unpinned = sorted(name for name in declared if declared[name].lower() in _DEPENDENCY_UNPINNED)
    duplicates = list(correlation["duplicate_declarations"])
    reason_codes: set[str] = set()
    if not counts["declared"]:
        reason_codes.add("manifest_empty")
    if not counts["resolved"]:
        reason_codes.add("lockfile_empty")
    if counts["missing_from_lock"]:
        reason_codes.add("missing_from_lock")
    if counts["extra_in_lock"]:
        reason_codes.add("extra_in_lock")
    if counts["version_mismatches"]:
        reason_codes.add("version_mismatch")
    if counts["unverifiable"]:
        reason_codes.add("unverifiable_constraint")
    if unpinned:
        reason_codes.add("unpinned_constraints")
    if duplicates:
        reason_codes.add("duplicate_manifest_entries")
    if counts["declared"] and not (
        counts["missing_from_lock"] or counts["version_mismatches"] or counts["unverifiable"]
    ):
        reason_codes.add("all_declared_resolved")

    lines = [
        f"declared: {counts['declared']}",
        f"resolved: {counts['resolved']}",
        f"matched: {counts['matched']}",
    ]
    lines.extend(
        f"missing from lock: {name} ({declared[name]})"
        for name in correlation["missing_from_lock"]
    )
    lines.extend(
        f"extra in lock: {name}=={correlation['resolved'][name]}"
        for name in correlation["extra_in_lock"]
    )
    lines.extend(
        f"version mismatch: {item['name']} declared {item['constraint']} resolved {item['version']}"
        for item in correlation["version_mismatches"]
    )
    lines.extend(
        f"unverifiable: {item['name']} declared {item['constraint']} resolved {item['version']}"
        for item in correlation["unverifiable"]
    )
    lines.extend(f"unpinned: {name} ({declared[name] or '*'})" for name in unpinned)
    lines.extend(f"duplicate manifest entry: {name}" for name in duplicates)
    summary = (
        f"{counts['declared']} declared, {counts['resolved']} resolved: "
        f"{counts['matched']} matched, {counts['missing_from_lock']} missing from lock, "
        f"{counts['extra_in_lock']} extra in lock, "
        f"{counts['version_mismatches']} version mismatch."
    )
    if counts["unverifiable"]:
        summary += f" {counts['unverifiable']} unverifiable."
    return {
        "summary": summary,
        "lines": lines,
        "facts": {
            "declared": counts["declared"],
            "resolved": counts["resolved"],
            "matched": counts["matched"],
            "missing_from_lock": counts["missing_from_lock"],
            "extra_in_lock": counts["extra_in_lock"],
            "version_mismatches": counts["version_mismatches"],
            "unverifiable": counts["unverifiable"],
            "unpinned": len(unpinned),
            "duplicates": len(duplicates),
            "all_declared_resolved": "all_declared_resolved" in reason_codes,
        },
        "reason_codes": sorted(reason_codes),
    }

__all__ = ["SbomDependencyNode", "DependencyNode",
    'as_sbom_document',
    'component_identity',
    'component_label',
    'compare_sboms',
    'build_dependency_graph',
    'find_unidentified_components',
    'completeness',
    'find_components_missing_metadata',
    'normalize_identifier',
    'component_identifiers',
    'verify_component_hashes',
    'find_multi_identifier_components',
    'parse_license_expression',
    'license_ids',
    'check_license_policy',
    'unknown_license_components',
    'license_obligations',
    'KNOWN_SPDX_IDS',
    'LICENSE_OBLIGATIONS',
    'import_cyclonedx_vex',
    'associate_vex',
    'import_cyclonedx_vdr',
    'import_cyclonedx_attestations',
    'SUPPORTED_CDX_DECLARATIONS',
    'import_slsa_provenance',
    'verify_provenance_subject',
    'classify_provenance',
    'verify_attestation_signature',
    'import_intoto_attestation',
    'compare_attestation_materials',
    'find_unsubstantiated_build_steps',
    'compare_build_release',
    'WorkflowFile',
    'WorkflowRevision',
    'WorkflowRepo',
    'WorkflowCatalog',
    'catalog_ci_workflows',
    'PermissionEntry',
    'PermissionReport',
    'analyze_workflow_permissions',
    'ActionRef',
    'list_action_refs',
    'find_mutable_action_refs',
    'ShaComparison',
    'compare_pinned_action_sha',
    'SbomDependency',
    'ManifestFile',
    'ManifestImport',
    'import_dependency_manifests',
    'DependencyChange',
    'LockfileDiff',
    'diff_lockfiles',
    'GitDependencyFinding',
    'find_git_dependencies_without_immutable_ref',
    'KNOWN_PUBLIC_REGISTRIES',
    'RegistryEntry',
    'RegistryInventory',
    'inventory_package_registries',
    'RegistryFinding',
    'find_undocumented_private_registries',
    'MetadataDifference',
    'MetadataComparison',
    'compare_package_metadata',
    'LicenseNotice',
    'recognize_license_notices',
    'scan_source_sbom',
    'component_origin',
    'annotate_component_origins',
    'OriginFinding',
    'OriginReport',
    'report_components_without_verifiable_origin',
    'BomComponent',
    'BomDocument',
    'import_hardware_inventory',
    'import_service_inventory',
    'CryptoAsset',
    'CryptoCatalog',
    'catalog_crypto_bom',
    'MlModel',
    'MlDataset',
    'MlBom',
    'import_ml_bom',
    'ComponentChange__w3_14b',
    'BomComparison',
    'compare_boms',
    'SignatureCheck',
    'SignaturePolicyReport',
    'check_signature_policy',
    'TransparencyAssessment',
    'assess_provenance_transparency',
    'filter_sbom_by_scope',
    'ComponentIndexEntry', 'IndexEntry',
    'ComponentIndex',
    'build_component_index',
    'SbomTextDiff',
    'sbom_diff_text',
    'schema_fixtures',
    'correlate_dependencies',
    'explain_dependencies',
    'MAX_DEPENDENCY_ENTRIES',
    'MAX_CONSTRAINT_LENGTH',
    'correlate_license_declarations',
    'MAX_LICENSE_DECLARATIONS',
    'MAX_LICENSE_TEXT_BYTES',
]


# ---------------------------------------------------------------------------
# Correlação entre declarações de licença e textos fornecidos
# ---------------------------------------------------------------------------

MAX_LICENSE_DECLARATIONS = 10_000
MAX_LICENSE_TEXT_BYTES = 131_072


def _license_declarations(value: Any) -> dict[str, str]:
    if isinstance(value, Mapping):
        items = list(value.items())
    elif isinstance(value, (list, tuple)):
        items = []
        for index, item in enumerate(value):
            if isinstance(item, Mapping):
                items.append((item.get("component"), item.get("license")))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                items.append((item[0], item[1]))
            else:
                raise ValidationError(
                    f"declarations[{index}] must be {{component, license}} or a pair"
                )
    else:
        raise ValidationError("declarations must be a mapping or a list")
    if len(items) > MAX_LICENSE_DECLARATIONS:
        raise ValidationError(f"declarations exceed {MAX_LICENSE_DECLARATIONS} entries")
    result: dict[str, str] = {}
    for component, license_id in items:
        if not isinstance(component, str) or not component.strip():
            raise ValidationError("each declaration component must be non-empty text")
        if not isinstance(license_id, str) or not license_id.strip():
            raise ValidationError("each declared license must be non-empty text")
        result[component.strip()] = license_id.strip()
    return result


def _license_texts(value: Any) -> dict[str, str]:
    if isinstance(value, Mapping):
        items = list(value.items())
    elif isinstance(value, (list, tuple)):
        items = []
        for index, item in enumerate(value):
            if isinstance(item, Mapping):
                items.append((item.get("license"), item.get("text")))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                items.append((item[0], item[1]))
            else:
                raise ValidationError(f"texts[{index}] must be {{license, text}} or a pair")
    else:
        raise ValidationError("texts must be a mapping or a list")
    if len(items) > MAX_LICENSE_DECLARATIONS:
        raise ValidationError(f"texts exceed {MAX_LICENSE_DECLARATIONS} entries")
    result: dict[str, str] = {}
    for license_id, text in items:
        if not isinstance(license_id, str) or not license_id.strip():
            raise ValidationError("each text license id must be non-empty text")
        if not isinstance(text, str):
            raise ValidationError(f"text for {license_id.strip()} must be text")
        if len(text.encode("utf-8")) > MAX_LICENSE_TEXT_BYTES:
            raise ValidationError(
                f"text for {license_id.strip()} exceeds {MAX_LICENSE_TEXT_BYTES} bytes"
            )
        result[license_id.strip()] = text
    return result


def correlate_license_declarations(declarations: Any, texts: Any) -> dict[str, Any]:
    """Correlaciona licenças declaradas por componente com textos fornecidos.

    ``declarations`` é ``{componente: licença}`` (ou lista de
    ``{component, license}``); ``texts`` é ``{licença: texto}`` (ou lista de
    ``{license, text}``). Para cada componente, o texto da licença declarada é
    varrido atrás dos IDs conhecidos em :data:`KNOWN_LICENSE_IDS`:

    - ``match``: o ID declarado aparece no texto;
    - ``mismatch``: o texto existe mas só mostra outras licenças;
    - ``missing_text``: nenhum texto foi fornecido para o ID declarado.

    Nada é baixado ou executado; os textos são dados do analista. Devolve
    ``items``, ``counts``, ``problems`` e ``summary``, tudo determinístico.
    """
    declared = _license_declarations(declarations)
    provided = _license_texts(texts)
    items: list[dict[str, Any]] = []
    problems: list[str] = []
    counts = {"match": 0, "mismatch": 0, "missing_text": 0}
    for component in sorted(declared):
        license_id = declared[component]
        text = provided.get(license_id)
        if text is None:
            status = "missing_text"
            recognized: list[str] = []
            problems.append(f"{component}: no text for {license_id}")
        else:
            recognized = sorted(
                {
                    known
                    for known in KNOWN_LICENSE_IDS
                    if re.search(r"\b" + re.escape(known) + r"\b", text, re.I)
                }
            )
            status = "match" if license_id in recognized else "mismatch"
            if status == "mismatch":
                problems.append(
                    f"{component}: declared {license_id} but text shows "
                    f"{', '.join(recognized) or 'no known license'}"
                )
        counts[status] += 1
        items.append(
            {
                "component": component,
                "declared": license_id,
                "status": status,
                "recognized": recognized,
            }
        )
    summary = (
        f"{len(items)} declaration(s): {counts['match']} match, "
        f"{counts['mismatch']} mismatch, {counts['missing_text']} missing text."
    )
    return {"items": items, "counts": counts, "problems": problems, "summary": summary}
