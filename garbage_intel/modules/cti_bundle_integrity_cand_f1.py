"""Integridade de bundles STIX 2.1: impressão digital determinística.

Calcula uma impressão digital (SHA-256 sobre a serialização canônica)
de um bundle STIX para detectar qualquer alteração posterior. A
canonização ordena chaves e objetos por ID, ignora campos voláteis
(``modified``, ``created`` quando pedido) e é estável entre execuções.
Só biblioteca padrão; nenhuma função acessa a rede.

Limitação LGPD: a impressão digital trata apenas objetos CTI de fontes
públicas já fornecidos pelo operador; nada aqui identifica pessoas nem
usa dados pessoais restritos.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ..errors import ValidationError

__all__ = ["stix_bundle_fingerprint"]

MAX_LIST = 20_000

_VOLATILE_FIELDS = ("modified",)


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Exige um dict e devolve-o."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} deve ser um dict", field=field)
    return value


def _canonical(value: Any, *, ignore_created: bool, depth: int = 0) -> Any:
    """Devolve a forma canônica de um valor JSON para hashing.

    Dicts têm as chaves ordenadas e os campos voláteis removidos; listas
    de objetos STIX são ordenadas por ``id`` (quando presente) para que a
    ordem de entrada não altere a impressão digital.
    """
    if depth > 50:
        raise ValidationError("bundle excede a profundidade máxima de 50", field="bundle")
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValidationError("chaves do bundle devem ser textos", field="bundle")
            if key in _VOLATILE_FIELDS or (ignore_created and key == "created"):
                continue
            cleaned[key] = _canonical(item, ignore_created=ignore_created, depth=depth + 1)
        return cleaned
    if isinstance(value, list):
        items = [_canonical(item, ignore_created=ignore_created, depth=depth + 1) for item in value]
        if items and all(isinstance(item, dict) and "id" in item for item in items):
            items.sort(key=lambda item: str(item["id"]))
        return items
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    raise ValidationError("bundle contém valor não serializável em JSON", field="bundle")


def stix_bundle_fingerprint(bundle: dict[str, Any], *, ignore_created: bool = False, algorithm: str = "sha256") -> dict[str, Any]:
    """Calcula uma impressão digital determinística de um bundle para detectar alteração.

    Serializa o bundle em JSON canônico (chaves ordenadas, objetos
    ordenados por ID, sem campos voláteis) e aplica o hash pedido
    (``sha256`` ou ``sha512``). A mesma entrada produz sempre a mesma
    impressão, independentemente da ordem dos objetos no bundle.
    """
    bundle = _require_dict(bundle, "bundle")
    if algorithm not in ("sha256", "sha512"):
        raise ValidationError("algorithm deve ser sha256 ou sha512", field="algorithm")
    objects = bundle.get("objects")
    if objects is not None:
        if not isinstance(objects, list):
            raise ValidationError("bundle.objects deve ser uma lista", field="bundle")
        if len(objects) > MAX_LIST:
            raise ValidationError(f"bundle excede {MAX_LIST} objetos", field="bundle")
    canonical = _canonical(bundle, ignore_created=ignore_created)
    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    digest = hashlib.new(algorithm, serialized).hexdigest()
    return {
        "algorithm": algorithm,
        "fingerprint": digest,
        "object_count": len(objects) if isinstance(objects, list) else 0,
        "ignore_created": ignore_created,
        "canonical_bytes": len(serialized),
    }
