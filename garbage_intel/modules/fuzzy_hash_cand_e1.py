"""Similaridade por função, seção de código e strings — lote E03, grupo E.

Calcula similaridade por função entre amostras, TLSH apenas da seção de
código, similaridade por conjunto de strings (Jaccard) e agrupamento de
variantes da mesma família por similaridade (clustering).

Reutiliza os digests de referência de ``garbage_intel.modules.fuzzy_hash``
(TLSH e ssdeep, só biblioteca padrão). Tudo é offline e trabalha sobre
dados já fornecidos pelo operador; similaridade alta indica estrutura
compartilhada, nunca autoria ou veredito. Nenhum dado pessoal é tratado.
"""

from __future__ import annotations

from typing import Any

from ..errors import ValidationError
from .fuzzy_hash import python_ssdeep, python_tlsh, ssdeep_compare, tlsh_distance

__all__ = [
    "function_level_similarity",
    "code_section_tlsh",
    "string_set_similarity",
    "sample_variant_clustering",
]

MAX_SAMPLES = 512
MAX_FUNCTIONS = 100000
MAX_STRINGS = 100000


def _checked_list(value: Any, field: str) -> list[Any]:
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{field} deve ser lista", field=field)
    return list(value)


def _function_hashes(sample: Any) -> set[str]:
    """Extrai o conjunto de hashes de função de uma amostra.

    Aceita ``{"functions": [{"name": ..., "hash": ...}]}``,
    ``{"hashes": [...]}`` ou uma lista direta de hashes/strings.
    """
    if isinstance(sample, (list, tuple)):
        items = list(sample)
    elif isinstance(sample, dict):
        if "functions" in sample:
            items = sample["functions"]
            if not isinstance(items, (list, tuple)):
                raise ValidationError("functions deve ser lista", field="functions")
        elif "hashes" in sample:
            items = sample["hashes"]
        else:
            raise ValidationError("amostra precisa de 'functions' ou 'hashes'", field="sample")
    else:
        raise ValidationError("amostra deve ser dict ou lista", field="sample")
    hashes: set[str] = set()
    for item in items:
        if isinstance(item, dict):
            value = item.get("hash") or item.get("digest") or item.get("name")
        else:
            value = item
        if not isinstance(value, str) or not value:
            raise ValidationError("hash de função deve ser string não vazia", field="hash")
        hashes.add(value)
    return hashes


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def function_level_similarity(samples: Any) -> dict[str, Any]:
    """Calcula similaridade por função entre amostras (hashes de função).

    ``samples`` é uma lista de ``{"name": ..., "functions": [{"hash": ...}]}``
    (ou ``{"hashes": [...]}``). Retorna a similaridade de Jaccard por par
    de amostras sobre os conjuntos de hashes de função.
    """
    items = _checked_list(samples, "samples")
    if len(items) < 2:
        raise ValidationError("samples precisa de ao menos 2 amostras", field="samples")
    if len(items) > MAX_SAMPLES:
        raise ValidationError(f"samples excede {MAX_SAMPLES}", field="samples")
    parsed: list[tuple[str, set[str]]] = []
    for i, sample in enumerate(items):
        name = sample.get("name") if isinstance(sample, dict) else None
        name = name if isinstance(name, str) and name else f"sample_{i}"
        hashes = _function_hashes(sample)
        if len(hashes) > MAX_FUNCTIONS:
            raise ValidationError(f"amostra {name} excede {MAX_FUNCTIONS} funções", field="functions")
        parsed.append((name, hashes))
    pairs: list[dict[str, Any]] = []
    for i in range(len(parsed)):
        for j in range(i + 1, len(parsed)):
            left_name, left = parsed[i]
            right_name, right = parsed[j]
            similarity = _jaccard(left, right)
            pairs.append({"left": left_name, "right": right_name,
                          "similarity": round(similarity, 4),
                          "shared": len(left & right),
                          "left_count": len(left), "right_count": len(right)})
    pairs.sort(key=lambda p: -p["similarity"])
    return {"pairs": pairs, "sample_count": len(parsed),
            "most_similar": pairs[0] if pairs else None}


def code_section_tlsh(data: Any) -> dict[str, Any]:
    """Calcula TLSH apenas da seção de código (ignora dados e recursos).

    Aceita bytes diretos da seção de código ou um dict
    ``{"sections": [{"name": ".text", "data": b...}]}`` — nesse caso
    concatena as seções de código (``.text``, ``.code``, ``CODE``).
    Retorna também o ssdeep da mesma fatia, para comparação.
    """
    if isinstance(data, dict):
        sections = data.get("sections")
        if not isinstance(sections, (list, tuple)):
            raise ValidationError("sections deve ser lista", field="sections")
        code_names = {".text", ".code", "code", ".init", ".plt"}
        chunks: list[bytes] = []
        for section in sections:
            if not isinstance(section, dict):
                raise ValidationError("seção deve ser dict", field="sections")
            name = str(section.get("name", ""))
            payload = section.get("data")
            if not isinstance(payload, (bytes, bytearray, memoryview)):
                raise ValidationError("data da seção deve ser bytes", field="data")
            if name in code_names or name.lower().endswith("text"):
                chunks.append(bytes(payload))
        payload_bytes = b"".join(chunks)
        section_names = [str(s.get("name", "")) for s in sections]
    elif isinstance(data, (bytes, bytearray, memoryview)):
        payload_bytes = bytes(data)
        section_names = []
    else:
        raise ValidationError("data deve ser bytes ou dict com sections", field="data")
    if len(payload_bytes) < 50:
        return {"tlsh": None, "ssdeep": None, "bytes": len(payload_bytes),
                "sections": section_names, "reason": "seção de código muito curta (< 50 bytes)"}
    return {"tlsh": python_tlsh(payload_bytes), "ssdeep": python_ssdeep(payload_bytes),
            "bytes": len(payload_bytes), "sections": section_names}


def string_set_similarity(left: Any, right: Any) -> dict[str, Any]:
    """Calcula similaridade por conjunto de strings (Jaccard).

    Aceita listas de strings ou bytes/str únicos; a comparação é
    case-sensitive e ignora strings vazias.
    """
    left_items = _checked_list(left, "left")
    right_items = _checked_list(right, "right")
    if len(left_items) > MAX_STRINGS or len(right_items) > MAX_STRINGS:
        raise ValidationError(f"conjuntos excedem {MAX_STRINGS} strings", field="strings")
    for item in list(left_items) + list(right_items):
        if not isinstance(item, str):
            raise ValidationError("strings devem ser str", field="strings")
    left_set = {s for s in left_items if s}
    right_set = {s for s in right_items if s}
    similarity = _jaccard(left_set, right_set)
    return {"similarity": round(similarity, 4),
            "shared": sorted(left_set & right_set)[:100],
            "shared_count": len(left_set & right_set),
            "left_only": len(left_set - right_set),
            "right_only": len(right_set - left_set),
            "left_count": len(left_set), "right_count": len(right_set)}


def _sample_similarity(left: dict[str, Any], right: dict[str, Any]) -> float | None:
    """Similaridade entre duas amostras, pelo melhor sinal disponível."""
    best: float | None = None
    if left.get("tlsh") and right.get("tlsh"):
        try:
            distance = tlsh_distance(str(left["tlsh"]), str(right["tlsh"]))
        except ValueError:
            distance = None
        if distance is not None:
            best = max(best or 0.0, max(0.0, 1.0 - distance / 300.0))
    if left.get("ssdeep") and right.get("ssdeep"):
        try:
            score = ssdeep_compare(str(left["ssdeep"]), str(right["ssdeep"])) / 100.0
        except ValueError:
            score = None
        if score is not None:
            best = max(best or 0.0, score)
    if "functions" in left or "hashes" in left:
        try:
            sim = _jaccard(_function_hashes(left), _function_hashes(right))
        except ValidationError:
            sim = None
        if sim is not None:
            best = max(best or 0.0, sim)
    if "strings" in left and "strings" in right:
        sim = _jaccard({s for s in left["strings"] if isinstance(s, str)},
                       {s for s in right["strings"] if isinstance(s, str)})
        best = max(best or 0.0, sim)
    return best


def sample_variant_clustering(samples: Any, *, threshold: float = 0.5) -> dict[str, Any]:
    """Agrupa variantes da mesma família por similaridade (clustering).

    ``samples`` é uma lista de ``{"name": ..., "tlsh": ..., "ssdeep": ...,
    "functions"/"hashes": ..., "strings": [...]}``; usa o melhor sinal
    disponível por par (TLSH, ssdeep, hashes de função ou strings).
    ``threshold`` (0-1) é a similaridade mínima para unir duas amostras
    (union-find sobre pares acima do limiar).
    """
    if not isinstance(threshold, (int, float)) or not 0.0 <= threshold <= 1.0:
        raise ValidationError("threshold deve estar entre 0 e 1", field="threshold")
    items = _checked_list(samples, "samples")
    if len(items) > MAX_SAMPLES:
        raise ValidationError(f"samples excede {MAX_SAMPLES}", field="samples")
    names: list[str] = []
    for i, sample in enumerate(items):
        if not isinstance(sample, dict):
            raise ValidationError("amostra deve ser dict", field="samples")
        name = sample.get("name")
        names.append(name if isinstance(name, str) and name else f"sample_{i}")
    parent = list(range(len(items)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    pairs: list[dict[str, Any]] = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            sim = _sample_similarity(items[i], items[j])
            if sim is None:
                continue
            pairs.append({"left": names[i], "right": names[j], "similarity": round(sim, 4)})
            if sim >= threshold:
                ri, rj = find(i), find(j)
                if ri != rj:
                    parent[ri] = rj
    groups: dict[int, list[str]] = {}
    for i, name in enumerate(names):
        groups.setdefault(find(i), []).append(name)
    clusters = sorted((sorted(members) for members in groups.values()), key=lambda m: (-len(m), m))
    return {"clusters": clusters, "cluster_count": len(clusters),
            "pairs": sorted(pairs, key=lambda p: -p["similarity"]),
            "threshold": threshold}
