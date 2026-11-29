"""Local redaction helpers for errors and logs (G-1026, G-1027).

A connector error or an application log line must never carry an operator's
credentials, even when a remote service echoes a request header, a query
string or a JSON body back at us. The helpers here are intentionally small and
dependency-free: they mask known secret values (raw and URL-encoded) and the
usual credential-shaped phrases, while leaving the surrounding message
readable for the analyst who has to diagnose the failure.

This is defensive text scrubbing only. It performs no lookup, no network call
and does not try to identify people or de-anonymise any value.
"""

from __future__ import annotations

import base64
import re
from typing import Iterable
from urllib.parse import quote

from .errors import ValidationError

REDACTED = "***"
MAX_LOG_CHARS = 600
_MIN_SECRET_LENGTH = 4

# Credential-shaped header names, assignments and query parameters. The
# surrounding label and separator are preserved so the operator still sees
# *which* credential failed.
_HEADER_SECRET = re.compile(
    r"[\"']?\b(authorization|proxy-authorization|auth-key|x-api-key|x-apikey|api-key|apikey|"
    r"hibp-api-key|chave-api-dados)\b[\"']?(\s*[:=]\s*)(bearer\s+|bot\s+|basic\s+)?([^\s,;&\"'}\]]+)",
    re.IGNORECASE,
)
_FIELD_SECRET = re.compile(
    r"[\"']?\b(api[_-]?key|apikey|auth[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|token|secret|password|passwd|pwd|cookie)\b[\"']?"
    r"(\s*[:=]\s*)([\"']?)([^\s,;&\"'}\]]+)",
    re.IGNORECASE,
)
_QUERY_SECRET = re.compile(
    r"([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|secret|password|"
    r"auth[_-]?key|client[_-]?secret|sig|signature)=)([^&#\s\"']+)",
    re.IGNORECASE,
)
_BEARER_TOKEN = re.compile(r"(\bbearer\s+)([A-Za-z0-9._~+/=-]{6,})", re.IGNORECASE)
_CONTROL_CHARS = re.compile(r"[\r\n\t]+")
_WHITESPACE = re.compile(r"\s{2,}")


def _variants(secret: str) -> Iterable[str]:
    """Every spelling a secret can take when a service echoes a request."""
    if len(secret) < _MIN_SECRET_LENGTH:
        return ()
    values = [secret, quote(secret, safe="")]
    double_encoded = quote(values[1], safe="")
    if double_encoded != values[1]:
        values.append(double_encoded)
    if len(secret) >= 8:
        try:
            values.append(base64.b64encode(secret.encode("utf-8")).decode("ascii"))
        except UnicodeError:  # pragma: no cover - str.encode already handles this
            pass
    # Longest first, so an encoded value is not partially replaced by a short
    # substring that happens to appear inside it.
    return tuple(sorted(set(values), key=len, reverse=True))


def mask_secrets(message: object, *secrets: str) -> str:
    """Return ``message`` as text with credentials replaced by ``***``.

    Known values are scrubbed in every common encoding, then generic
    credential fields are masked even when the secret itself is unknown (for
    example an environment-only key we never read into this process).
    """
    result = "" if message is None else str(message)
    if not result:
        return result
    for secret in secrets:
        if not secret:
            continue
        for value in _variants(secret):
            result = result.replace(value, REDACTED)
    result = _HEADER_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3) or ''}{REDACTED}", result)
    result = _QUERY_SECRET.sub(lambda m: f"{m.group(1)}{REDACTED}", result)
    result = _FIELD_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}", result)
    result = _BEARER_TOKEN.sub(lambda m: f"{m.group(1)}{REDACTED}", result)
    return result


def sanitize_log(message: object, *secrets: str) -> str:
    """Make a log line single-line, bounded and free of credential values.

    Applied to request lines, database errors and CLI errors before they reach
    stderr, so an analyst sharing a log excerpt cannot leak a key or forge a
    second log line with an embedded newline.
    """
    result = mask_secrets(message, *secrets)
    result = _CONTROL_CHARS.sub(" ", result)
    result = _WHITESPACE.sub(" ", result).strip()
    if len(result) > MAX_LOG_CHARS:
        return result[:MAX_LOG_CHARS] + "…"
    return result


def mask_error(error: Exception, *secrets: str, fallback: str) -> str:
    """Sanitize an exception message, with a safe message when it is empty.

    Some third-party exceptions stringify to an empty string; the fallback
    keeps the operator-facing error readable instead of returning a blank
    error row.
    """
    if not isinstance(error, Exception):
        raise ValidationError("mask_error expects an exception")
    return mask_secrets(str(error), *secrets) or fallback
