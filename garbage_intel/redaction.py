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
# Every character that can end a line in a log viewer, including C0/C1
# controls and the Unicode line/paragraph separators. A single \r or \n was
# flattened before; those others let a caller forge a second log line.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_WHITESPACE = re.compile(r"\s{2,}")


def _ignorable(char: str) -> bool:
    """Whitespace and control characters skipped when matching a known key."""
    return char.isspace() or ord(char) < 32 or 127 <= ord(char) <= 159


def _fold_char(char: str) -> str:
    lowered = char.lower()
    return lowered if len(lowered) == 1 else char  # e.g. 'İ'.lower() is two chars


def _fold(text: str) -> str:
    return "".join(_fold_char(char) for char in text if not _ignorable(char))


def _mask_known(result: str, secrets: Iterable[str]) -> str:
    """Mask known keys even when echoed with another casing or in chunks.

    A service may uppercase a key, percent-encode it with lower-case hex, wrap
    a base64 value across lines, or split it around a control character. Match
    against a whitespace/control-free, case-folded copy of the message and
    replace the corresponding span of the original text.
    """
    values: list[str] = []
    for secret in secrets:
        if secret and len(secret) >= _MIN_SECRET_LENGTH:
            values.extend(_variants(secret))
    if not values:
        return result
    chars: list[str] = []
    positions: list[int] = []
    for index, char in enumerate(result):
        if not _ignorable(char):
            chars.append(_fold_char(char))
            positions.append(index)
    if not chars:
        return result
    normalized = "".join(chars)
    spans: list[tuple[int, int]] = []
    for value in sorted(set(values), key=len, reverse=True):
        needle = _fold(value)
        if not needle:
            continue
        start = 0
        while True:
            found = normalized.find(needle, start)
            if found < 0:
                break
            spans.append((positions[found], positions[found + len(needle) - 1] + 1))
            start = found + len(needle)
    if not spans:
        return result
    merged: list[tuple[int, int]] = []
    for begin, end in sorted(spans):
        if merged and begin <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((begin, end))
    for begin, end in reversed(merged):
        result = result[:begin] + REDACTED + result[end:]
    return result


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
            raw = secret.encode("utf-8")
            values.append(base64.b64encode(raw).decode("ascii"))
            # Tokens carried in a URL/path are commonly URL-safe base64.
            values.append(base64.urlsafe_b64encode(raw).decode("ascii"))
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
    result = _mask_known(result, secrets)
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
        return result[: MAX_LOG_CHARS - 1] + "…"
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
