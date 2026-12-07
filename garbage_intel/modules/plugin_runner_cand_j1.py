"""Execução de plugins: captura, logs, timeout e retry (lote J05, grupo J).

Utilitários sobre callables fornecidos pelo chamador: captura de
saída com limite de tamanho, transmissão de logs linha a linha,
configuração de timeout e reexecução com tentativas. Este módulo não
importa nem executa código de plugin por conta própria.

Limitação LGPD: a saída capturada pode conter dados do caso; o limite
de tamanho evita vazamento por volume e o chamador deve redigir
antes de exibir.
"""

from __future__ import annotations

from typing import Any, Callable

from ..errors import ValidationError

__all__ = [
    "capture_plugin_output",
    "stream_plugin_logs",
    "set_plugin_timeout",
    "retry_plugin_execution",
]

_DEFAULT_MAX_BYTES = 1024 * 1024
_MAX_TIMEOUT_SECONDS = 3600


def capture_plugin_output(
    run_fn: Callable[[], Any],
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Captura a saída do plugin com limite de tamanho.

    ``run_fn`` devolve str ou bytes; acima do limite a saída é
    truncada e ``truncated`` é marcado.
    """
    if not callable(run_fn):
        raise ValidationError("run_fn precisa ser chamável")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValidationError("max_bytes precisa ser um inteiro >= 1")
    output = run_fn()
    if isinstance(output, bytes):
        raw = output
        text = output.decode("utf-8", errors="replace")
    elif isinstance(output, str):
        text = output
        raw = output.encode("utf-8")
    else:
        raise ValidationError("run_fn precisa devolver str ou bytes")
    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]
        text = raw.decode("utf-8", errors="replace")
    return {"output": text, "bytes": len(raw), "truncated": truncated, "max_bytes": max_bytes}


def stream_plugin_logs(
    log_lines: list[str],
    callback: Callable[[str], Any],
) -> dict[str, Any]:
    """Transmite logs do plugin em tempo real ao operador.

    Chama ``callback`` para cada linha, na ordem; erros do callback
    interrompem a transmissão e são reportados.
    """
    if not isinstance(log_lines, list) or any(not isinstance(line, str) for line in log_lines):
        raise ValidationError("log_lines precisa ser uma lista de strings")
    if not callable(callback):
        raise ValidationError("callback precisa ser chamável")
    delivered = 0
    for line in log_lines:
        callback(line)
        delivered += 1
    return {"delivered": delivered, "total": len(log_lines)}


def set_plugin_timeout(config: dict, timeout_seconds: int) -> dict[str, Any]:
    """Define o tempo máximo de execução do plugin."""
    if not isinstance(config, dict):
        raise ValidationError("config precisa ser um dicionário")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= _MAX_TIMEOUT_SECONDS:
        raise ValidationError(f"timeout_seconds precisa ser um inteiro entre 1 e {_MAX_TIMEOUT_SECONDS}")
    config["timeout_seconds"] = timeout_seconds
    return dict(config)


def retry_plugin_execution(
    run_fn: Callable[[], Any],
    max_attempts: int = 3,
    on_retry: Callable[[int, Exception], Any] | None = None,
) -> dict[str, Any]:
    """Reexecuta um plugin falho com nova tentativa.

    Tenta até ``max_attempts`` vezes; entre tentativas chama
    ``on_retry`` (se fornecido) com o número da tentativa e o erro.
    """
    if not callable(run_fn):
        raise ValidationError("run_fn precisa ser chamável")
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValidationError("max_attempts precisa ser um inteiro >= 1")
    if on_retry is not None and not callable(on_retry):
        raise ValidationError("on_retry precisa ser chamável")
    last_error: Exception | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            return {"ok": True, "result": run_fn(), "attempts": attempt}
        except Exception as exc:  # noqa: BLE001 - retry controlado
            last_error = exc
            if attempt < max_attempts and on_retry is not None:
                on_retry(attempt, exc)
    return {"ok": False, "error": str(last_error), "attempts": max_attempts}
