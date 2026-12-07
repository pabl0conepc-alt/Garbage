"""Provedores de modelo de linguagem (lote J05, grupo J).

Comparação de provedores locais e remotos por custo e latência,
teste de conexão com o endpoint do modelo sem enviar dados e rotação
de chave de API com registro de uso.

A conexão usa ``garbage_intel.net.fetch`` com ``allowed_hosts``
explícito e ``FETCH`` injetável no módulo; os testes mockam o FETCH.
Nenhuma chave de API é devolvida nas saídas: só a impressão digital
SHA-256 da chave e flags de presença.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlparse

from .. import net
from ..errors import ValidationError
from ..net import FetchResult

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "compare_model_providers",
    "test_model_connection",
    "rotate_model_api_key",
]


def _iso_now() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


def _fingerprint(secret: str) -> str:
    """Impressão digital SHA-256 de um segredo (nunca o valor)."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def compare_model_providers(providers: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara provedores locais e remotos por custo e latência.

    Cada provedor informa ``name``, ``kind`` (``local``/``remoto``),
    ``cost_per_1k_tokens`` e ``latency_ms``. A pontuação favorece
    custo baixo, latência baixa e execução local.
    """
    if not isinstance(providers, list) or not providers:
        raise ValidationError("providers precisa ser uma lista não vazia")
    ranked: list[dict[str, Any]] = []
    for index, provider in enumerate(providers):
        if not isinstance(provider, dict):
            raise ValidationError(f"provedor {index} inválido")
        for field in ("name", "kind", "cost_per_1k_tokens", "latency_ms"):
            if field not in provider:
                raise ValidationError(f"provedor {index} sem {field}")
        if provider["kind"] not in {"local", "remoto"}:
            raise ValidationError(f"kind inválido: {provider['kind']}")
        cost = provider["cost_per_1k_tokens"]
        latency = provider["latency_ms"]
        if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost < 0:
            raise ValidationError("cost_per_1k_tokens precisa ser >= 0")
        if isinstance(latency, bool) or not isinstance(latency, (int, float)) or latency < 0:
            raise ValidationError("latency_ms precisa ser >= 0")
        score = round(max(0.0, 100 - cost * 10 - latency / 50 + (20 if provider["kind"] == "local" else 0)), 2)
        ranked.append({**provider, "score": score})
    ranked.sort(key=lambda p: -p["score"])
    return {"providers": ranked, "best": ranked[0]["name"]}


def test_model_connection(
    endpoint_url: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Testa a conexão com o endpoint do modelo sem enviar dados.

    Faz um HEAD sem corpo; qualquer status 2xx/3xx indica que o
    endpoint responde. O host precisa ser HTTPS e é o único host
    permitido.
    """
    if not isinstance(endpoint_url, str) or not endpoint_url.strip():
        raise ValidationError("endpoint_url não pode ser vazio")
    parsed = urlparse(endpoint_url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValidationError("endpoint_url precisa ser HTTPS com host")
    fetcher = fetcher if fetcher is not None else FETCH
    started = datetime.now(timezone.utc)
    try:
        result = fetcher(endpoint_url, method="HEAD", allowed_hosts=(parsed.hostname,), max_bytes=1024)
    except Exception as exc:  # noqa: BLE001 - erro de conexão vira resultado
        return {"endpoint": endpoint_url, "reachable": False, "status": None, "error": str(exc)}
    elapsed = (datetime.now(timezone.utc) - started).total_seconds() * 1000
    return {
        "endpoint": endpoint_url,
        "reachable": 200 <= result.status < 400,
        "status": result.status,
        "elapsed_ms": round(elapsed, 2),
        "error": None,
    }


def rotate_model_api_key(
    record: dict,
    new_key: str,
    operator: str,
) -> dict[str, Any]:
    """Rotaciona a chave de API do provedor com registro de uso.

    A chave nova nunca é armazenada nem devolvida: só a impressão
    digital SHA-256 e o instante da rotação. A impressão anterior é
    preservada para auditoria.
    """
    if not isinstance(record, dict) or "provider" not in record:
        raise ValidationError("record precisa ter provider")
    if not isinstance(new_key, str) or len(new_key) < 8:
        raise ValidationError("new_key precisa ter ao menos 8 caracteres")
    if not isinstance(operator, str) or not operator.strip():
        raise ValidationError("operator não pode ser vazio")
    out = dict(record)
    out["previous_key_fingerprint"] = record.get("key_fingerprint")
    out["key_fingerprint"] = _fingerprint(new_key)
    out["key_present"] = True
    out["rotated_at"] = _iso_now()
    out["rotated_by"] = operator.strip()
    out["rotations"] = int(record.get("rotations", 0)) + 1
    return out
