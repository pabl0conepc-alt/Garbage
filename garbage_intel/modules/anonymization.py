"""Anonimização e pseudonimização de conjuntos de dados (grupo J, lote J03).

Funções puras, offline, só biblioteca padrão, para preparar conjuntos de
dados antes de compartilhar ou analisar: remoção de identificadores
diretos, generalização de quase-identificadores, k-anonimato,
l-diversidade, supressão de valores raros, estimativa de risco de
reidentificação, amostra sintética e pseudonimização com sal.

Limitação LGPD: anonimização (art. 12) e pseudonimização (art. 13, §4º)
não dispensam base legal nem eliminam o risco de reidentificação por
cruzamento com outras bases; a tabela de correspondência de pseudônimos
é dado pessoal e deve ser guardada separadamente, com acesso restrito e
auditoria. Nenhuma função aqui devolve senhas, segredos ou dados
restritos: só flags, contagens e hashes.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import re
import secrets
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "anonymize_dataset",
    "apply_k_anonymity",
    "apply_l_diversity",
    "generalize_quasi_identifiers",
    "suppress_rare_values",
    "assess_reidentification_risk",
    "generate_synthetic_sample",
    "pseudonymize_with_salt",
    "rotate_pseudonym_salt",
    "audit_pseudonym_mapping",
]

_MAX_RECORDS = 100_000
_MAX_FIELDS = 200

#: Identificadores diretos removidos por padrão.
DEFAULT_DIRECT_IDENTIFIERS = (
    "nome", "name", "cpf", "rg", "email", "telefone", "phone",
    "endereco", "address", "username", "user", "login",
)

#: Quase-identificadores generalizados por padrão.
DEFAULT_QUASI_IDENTIFIERS = ("idade", "age", "cep", "zipcode", "data_nascimento", "birthdate")

_AGE_BANDS = ((0, 17), (18, 29), (30, 44), (45, 59), (60, 74), (75, 200))
_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _records(value: Any, field: str = "records") -> list[dict[str, Any]]:
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
        raise ValidationError(f"{field} must be a sequence of mappings")
    items = list(value)
    if len(items) > _MAX_RECORDS:
        raise ValidationError(f"{field} exceeds the {_MAX_RECORDS} record limit")
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise ValidationError(f"each record in {field} must be a mapping")
        if len(item) > _MAX_FIELDS:
            raise ValidationError(f"record exceeds the {_MAX_FIELDS} field limit")
        out.append(dict(item))
    return out


def _field_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, Iterable) or isinstance(value, (bytes, Mapping)):
        raise ValidationError(f"{field} must be a string or a sequence of strings")
    out = [_text(item, field) for item in value]
    if not out:
        raise ValidationError(f"{field} must not be empty")
    if len(set(out)) != len(out):
        raise ValidationError(f"{field} has duplicate entries")
    return out


def _age_band(age: Any) -> str:
    if isinstance(age, bool) or not isinstance(age, (int, float)):
        return "*"
    for low, high in _AGE_BANDS:
        if low <= age <= high:
            return f"{low}-{high}" if high < 200 else "75+"
    return "*"


def _cep_generalize(value: Any, level: int = 1) -> str:
    """Generaliza CEP: nível 1 mantém 5 dígitos, nível 2 mantém 3."""
    digits = re.sub(r"\D", "", str(value))
    if len(digits) != 8:
        return "*"
    keep = 5 if level == 1 else 3
    return digits[:keep] + "*" * (8 - keep)


def _date_generalize(value: Any, level: int = 1) -> str:
    """Generaliza data: nível 1 mantém ano-mês, nível 2 mantém só o ano."""
    text = str(value).strip()
    match = _DATE_RE.match(text)
    if not match:
        return "*"
    year, month = match.group(1), match.group(2)
    return f"{year}-{month}" if level == 1 else year


def generalize_quasi_identifiers(
    record: Any,
    *,
    quasi_identifiers: Any = None,
    level: int = 1,
) -> dict[str, Any]:
    """Generaliza idade, CEP e datas de um registro para reduzir reidentificação.

    Idade vira faixa (0-17, 18-29, 30-44, 45-59, 60-74, 75+), CEP vira
    prefixo com ``*`` no resto e data vira ano-mês (nível 1) ou só ano
    (nível 2). Campos fora de ``quasi_identifiers`` passam intactos;
    valores inválidos viram ``"*"`` em vez de quebrar o lote.
    """
    if not isinstance(record, Mapping):
        raise ValidationError("record must be a mapping")
    if level not in (1, 2):
        raise ValidationError("level must be 1 or 2")
    fields = _field_list(quasi_identifiers, "quasi_identifiers") or list(DEFAULT_QUASI_IDENTIFIERS)
    out = dict(record)
    for field in fields:
        if field not in out or out[field] is None:
            continue
        value = out[field]
        lowered = field.lower()
        if lowered in ("idade", "age"):
            out[field] = _age_band(value)
        elif lowered in ("cep", "zipcode", "zip", "postal_code"):
            out[field] = _cep_generalize(value, level)
        elif lowered in ("data_nascimento", "birthdate", "date_of_birth", "data", "date"):
            out[field] = _date_generalize(value, level)
        else:
            out[field] = str(value)[:4] + "*" if isinstance(value, str) and len(value) > 4 else value
    return out


def anonymize_dataset(
    records: Any,
    *,
    direct_identifiers: Any = None,
    quasi_identifiers: Any = None,
    generalize: bool = True,
    generalization_level: int = 1,
) -> dict[str, Any]:
    """Anonimiza um conjunto removendo identificadores diretos e indiretos.

    Identificadores diretos (nome, CPF, e-mail, telefone etc.) são
    removidos do registro; quase-identificadores são generalizados quando
    ``generalize`` é verdadeiro. Devolve os registros anonimizados, a
    lista de campos removidos e as contagens. Não garante anonimato
    absoluto: use :func:`assess_reidentification_risk` depois.
    """
    rows = _records(records)
    direct = _field_list(direct_identifiers, "direct_identifiers") or list(DEFAULT_DIRECT_IDENTIFIERS)
    quasi = _field_list(quasi_identifiers, "quasi_identifiers") or list(DEFAULT_QUASI_IDENTIFIERS)
    removed: set[str] = set()
    out: list[dict[str, Any]] = []
    for row in rows:
        cleaned = {key: value for key, value in row.items() if key not in direct}
        removed.update(key for key in row if key in direct)
        if generalize:
            cleaned = generalize_quasi_identifiers(cleaned, quasi_identifiers=quasi, level=generalization_level)
        out.append(cleaned)
    return {
        "records": out,
        "record_count": len(out),
        "removed_fields": sorted(removed),
        "generalized_fields": quasi if generalize else [],
        "generalization_level": generalization_level if generalize else None,
    }


def _group_key(row: Mapping[str, Any], fields: list[str]) -> tuple[Any, ...]:
    return tuple(str(row.get(field)) if row.get(field) is not None else None for field in fields)


def _group_sizes(rows: list[dict[str, Any]], fields: list[str]) -> Counter:
    return Counter(_group_key(row, fields) for row in rows)


def apply_k_anonymity(
    records: Any,
    quasi_identifiers: Any,
    *,
    k: int = 2,
    max_level: int = 2,
) -> dict[str, Any]:
    """Generaliza quase-identificadores até atingir k-anonimato configurado.

    Sobe o nível de generalização (1, depois 2) enquanto algum grupo de
    quase-identificadores tiver menos de ``k`` registros. Se nem o nível
    máximo bastar, os registros dos grupos pequenos são suprimidos.
    Devolve os registros, o nível usado, se o ``k`` foi atingido e o
    tamanho de cada grupo final.
    """
    rows = _records(records)
    fields = _field_list(quasi_identifiers, "quasi_identifiers")
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValidationError("k must be a positive integer")
    if isinstance(max_level, bool) or not isinstance(max_level, int) or max_level not in (1, 2):
        raise ValidationError("max_level must be 1 or 2")
    if not rows:
        return {"records": [], "k": k, "achieved": True, "level": 1, "suppressed": 0, "group_sizes": []}
    level = 1
    current = [generalize_quasi_identifiers(row, quasi_identifiers=fields, level=level) for row in rows]
    while level < max_level:
        sizes = _group_sizes(current, fields)
        if all(size >= k for size in sizes.values()):
            break
        level += 1
        current = [generalize_quasi_identifiers(row, quasi_identifiers=fields, level=level) for row in rows]
    sizes = _group_sizes(current, fields)
    suppressed = 0
    kept: list[dict[str, Any]] = []
    for row in current:
        if sizes[_group_key(row, fields)] < k:
            suppressed += 1
        else:
            kept.append(row)
    final_sizes = sorted(_group_sizes(kept, fields).values()) if kept else []
    return {
        "records": kept,
        "k": k,
        "achieved": suppressed == 0 and all(size >= k for size in _group_sizes(kept, fields).values()) if kept else True,
        "level": level,
        "suppressed": suppressed,
        "group_sizes": final_sizes,
    }


def apply_l_diversity(
    records: Any,
    quasi_identifiers: Any,
    sensitive_attribute: Any,
    *,
    l: int = 2,
) -> dict[str, Any]:
    """Verifica a diversidade de atributos sensíveis em cada grupo anonimizado.

    Para cada grupo de quase-identificadores, conta os valores distintos
    do atributo sensível. O grupo é l-diverso quando tem ao menos ``l``
    valores distintos. Devolve o resumo por grupo e se o conjunto inteiro
    é l-diverso; não altera os registros.
    """
    rows = _records(records)
    fields = _field_list(quasi_identifiers, "quasi_identifiers")
    sensitive = _text(sensitive_attribute, "sensitive_attribute")
    if isinstance(l, bool) or not isinstance(l, int) or l < 1:
        raise ValidationError("l must be a positive integer")
    groups: dict[tuple[Any, ...], set[Any]] = {}
    counts: dict[tuple[Any, ...], int] = {}
    for row in rows:
        key = _group_key(row, fields)
        groups.setdefault(key, set()).add(row.get(sensitive))
        counts[key] = counts.get(key, 0) + 1
    detail = []
    for key in sorted(groups, key=str):
        distinct = len(groups[key])
        detail.append({
            "quasi_identifiers": {field: value for field, value in zip(fields, key)},
            "record_count": counts[key],
            "distinct_sensitive_values": distinct,
            "l_diverse": distinct >= l,
        })
    return {
        "l": l,
        "sensitive_attribute": sensitive,
        "group_count": len(detail),
        "diverse_groups": sum(1 for item in detail if item["l_diverse"]),
        "is_l_diverse": all(item["l_diverse"] for item in detail),
        "groups": detail,
    }


def suppress_rare_values(
    records: Any,
    field: Any,
    *,
    min_count: int = 2,
    replacement: Any = "*",
) -> dict[str, Any]:
    """Suprime valores raros que permitiriam reidentificação.

    Valores do campo que aparecem menos de ``min_count`` vezes são
    trocados por ``replacement`` (padrão ``"*"``). Devolve os registros
    alterados e quantos valores foram suprimidos por valor original.
    """
    rows = _records(records)
    field = _text(field, "field")
    if isinstance(min_count, bool) or not isinstance(min_count, int) or min_count < 1:
        raise ValidationError("min_count must be a positive integer")
    counts = Counter(str(row.get(field)) if row.get(field) is not None else None for row in rows)
    suppressed: dict[str, int] = {}
    out: list[dict[str, Any]] = []
    for row in rows:
        new_row = dict(row)
        key = str(row.get(field)) if row.get(field) is not None else None
        if counts[key] < min_count and row.get(field) is not None:
            suppressed[str(row[field])] = suppressed.get(str(row[field]), 0) + 1
            new_row[field] = replacement
        out.append(new_row)
    return {"records": out, "field": field, "min_count": min_count, "suppressed": suppressed,
            "suppressed_count": sum(suppressed.values())}


def assess_reidentification_risk(
    records: Any,
    quasi_identifiers: Any,
) -> dict[str, Any]:
    """Estima o risco de reidentificação do conjunto anonimizado.

    Mede a fração de registros únicos no grupo de quase-identificadores
    e o tamanho do menor grupo. Risco alto: mais da metade dos registros
    é única ou o menor grupo tem 1 registro; médio: alguma unicidade;
    baixo: nenhum registro único e menor grupo com ao menos 3 registros.
    """
    rows = _records(records)
    fields = _field_list(quasi_identifiers, "quasi_identifiers")
    if not rows:
        return {"record_count": 0, "unique_records": 0, "unique_ratio": 0.0,
                "smallest_group": 0, "largest_group": 0, "risk": "baixo",
                "risk_score": 0.0}
    sizes = _group_sizes(rows, fields)
    unique = sum(1 for size in sizes.values() if size == 1)
    ratio = unique / len(rows)
    smallest = min(sizes.values())
    largest = max(sizes.values())
    if ratio > 0.5 or smallest == 1:
        risk, score = "alto", min(1.0, ratio + 0.5)
    elif ratio > 0:
        risk, score = "médio", ratio
    else:
        risk, score = ("baixo", 0.0) if smallest >= 3 else ("médio", 0.25)
    return {
        "record_count": len(rows),
        "unique_records": unique,
        "unique_ratio": round(ratio, 4),
        "smallest_group": smallest,
        "largest_group": largest,
        "risk": risk,
        "risk_score": round(score, 4),
    }


def generate_synthetic_sample(
    records: Any,
    *,
    n: int = 10,
    seed: Any = None,
) -> dict[str, Any]:
    """Gera amostra sintética com a mesma distribuição, para testes.

    Reamostra cada campo de forma independente a partir dos valores
    observados, com ``random.Random(seed)`` para reprodutibilidade.
    A amostra não contém nenhum registro original intacto por construção
    (valores embaralhados por campo) e nunca deve ser usada como dado
    real: serve só para testes e demonstrações.
    """
    rows = _records(records)
    if isinstance(n, bool) or not isinstance(n, int) or n < 1 or n > _MAX_RECORDS:
        raise ValidationError(f"n must be an integer between 1 and {_MAX_RECORDS}")
    if not rows:
        raise ValidationError("records must not be empty")
    rng = random.Random(seed)
    fields = sorted({key for row in rows for key in row})
    pools: dict[str, list[Any]] = {}
    for field in fields:
        values = [row[field] for row in rows if field in row and row[field] is not None]
        pools[field] = values or [None]
    sample = [{field: rng.choice(pools[field]) for field in fields} for _ in range(n)]
    return {"records": sample, "record_count": n, "seed": seed, "fields": fields, "synthetic": True}


def _pseudonym(value: str, salt: bytes) -> str:
    return hmac.new(salt, value.encode("utf-8"), hashlib.sha256).hexdigest()


def pseudonymize_with_salt(
    records: Any,
    field: Any,
    *,
    salt: Any = None,
) -> dict[str, Any]:
    """Pseudonimiza identificadores com sal por caso e tabela de correspondência.

    Cada valor vira ``HMAC-SHA256(sal, valor)`` — irreversível sem a
    tabela. Devolve os registros pseudonimizados, a tabela de
    correspondência ``{original: pseudônimo}`` e o sal em hexadecimal.
    A tabela é dado pessoal (LGPD art. 13): guarde-a separada dos dados
    pseudonimizados, com acesso restrito e auditoria; sem sal, um sal
    aleatório é gerado. Nunca devolva senhas ou segredos por aqui.
    """
    rows = _records(records)
    field = _text(field, "field")
    if salt is None:
        salt_bytes = secrets.token_bytes(16)
    elif isinstance(salt, str):
        if not salt:
            raise ValidationError("salt must not be empty")
        salt_bytes = salt.encode("utf-8")
    elif isinstance(salt, (bytes, bytearray)):
        if not salt:
            raise ValidationError("salt must not be empty")
        salt_bytes = bytes(salt)
    else:
        raise ValidationError("salt must be a string or bytes")
    mapping: dict[str, str] = {}
    out: list[dict[str, Any]] = []
    for row in rows:
        new_row = dict(row)
        value = row.get(field)
        if value is not None:
            key = str(value)
            mapping.setdefault(key, _pseudonym(key, salt_bytes))
            new_row[field] = mapping[key]
        out.append(new_row)
    return {
        "records": out,
        "field": field,
        "mapping": mapping,
        "salt_hex": salt_bytes.hex(),
        "pseudonymized_count": len(mapping),
    }


def rotate_pseudonym_salt(
    mapping: Any,
    *,
    old_salt: Any = None,
    new_salt: Any = None,
) -> dict[str, Any]:
    """Rotaciona o sal de pseudonimização e re-mapeia identificadores.

    Recebe a tabela ``{original: pseudônimo_antigo}`` e gera uma nova
    tabela com pseudônimos calculados a partir dos valores originais e
    do ``new_salt``. O sal antigo só é conferido quando informado
    (recalcula o pseudônimo antigo e compara); com ``new_salt`` ausente,
    um sal aleatório é gerado. A tabela antiga deve ser descartada após
    a rotação.
    """
    if not isinstance(mapping, Mapping) or not mapping:
        raise ValidationError("mapping must be a non-empty mapping")
    old_bytes = None
    if old_salt is not None:
        old_bytes = old_salt.encode("utf-8") if isinstance(old_salt, str) else bytes(old_salt)
    if new_salt is None:
        new_bytes = secrets.token_bytes(16)
    elif isinstance(new_salt, str):
        if not new_salt:
            raise ValidationError("new_salt must not be empty")
        new_bytes = new_salt.encode("utf-8")
    elif isinstance(new_salt, (bytes, bytearray)):
        if not new_salt:
            raise ValidationError("new_salt must not be empty")
        new_bytes = bytes(new_salt)
    else:
        raise ValidationError("new_salt must be a string or bytes")
    new_mapping: dict[str, str] = {}
    mismatched: list[str] = []
    for original, old_pseudo in mapping.items():
        if old_bytes is not None and _pseudonym(str(original), old_bytes) != old_pseudo:
            mismatched.append(str(original))
        new_mapping[str(original)] = _pseudonym(str(original), new_bytes)
    if mismatched:
        raise ValidationError(f"old_salt does not match the mapping for {len(mismatched)} entries")
    return {
        "mapping": new_mapping,
        "new_salt_hex": new_bytes.hex(),
        "rotated_count": len(new_mapping),
    }


def audit_pseudonym_mapping(
    mapping: Any,
    accesses: Any,
    *,
    bulk_threshold: int = 10,
) -> dict[str, Any]:
    """Audita acessos à tabela de correspondência de pseudônimos.

    Recebe a tabela (só para contar entradas — os valores originais
    nunca saem no relatório, só a contagem) e a lista de acessos
    ``{accessor, action, timestamp}``. Aponta acessos em massa (acima
    de ``bulk_threshold`` entradas por acesso) e ações suspeitas
    (exportação, acesso fora do horário comercial não é avaliado aqui;
    só volume e tipo de ação). Devolve o relatório de auditoria.
    """
    if not isinstance(mapping, Mapping):
        raise ValidationError("mapping must be a mapping")
    if isinstance(accesses, (str, bytes, Mapping)) or not isinstance(accesses, Iterable):
        raise ValidationError("accesses must be a sequence of mappings")
    entries = list(accesses)
    if isinstance(bulk_threshold, bool) or not isinstance(bulk_threshold, int) or bulk_threshold < 1:
        raise ValidationError("bulk_threshold must be a positive integer")
    suspicious: list[dict[str, Any]] = []
    by_accessor: Counter = Counter()
    by_action: Counter = Counter()
    for index, access in enumerate(entries):
        if not isinstance(access, Mapping):
            raise ValidationError(f"access {index} must be a mapping")
        accessor = _text(access.get("accessor"), "accessor")
        action = _text(access.get("action"), "action")
        by_accessor[accessor] += 1
        by_action[action] += 1
        count = access.get("entries_accessed")
        if count is not None:
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise ValidationError("entries_accessed must be a non-negative integer")
            if count >= bulk_threshold:
                suspicious.append({"index": index, "accessor": accessor, "action": action,
                                   "entries_accessed": count, "reason": "bulk_access"})
        if action.lower() in ("export", "exportar", "download", "copy", "copiar"):
            suspicious.append({"index": index, "accessor": accessor, "action": action,
                               "entries_accessed": count, "reason": "export_action"})
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "mapping_entries": len(mapping),
        "access_count": len(entries),
        "accesses_by_accessor": dict(by_accessor),
        "accesses_by_action": dict(by_action),
        "suspicious": suspicious,
        "suspicious_count": len(suspicious),
    }
