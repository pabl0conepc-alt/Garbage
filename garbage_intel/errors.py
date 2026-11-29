"""Application errors shared by the storage, service and HTTP layers.

Every error carries a stable ``code`` and an HTTP ``status`` so the API and the
CLI can report the same problem the same way.  Messages are safe to display:
they describe what is wrong and how to fix it, and never require the caller to
inspect an exception's internals to understand the failure.

This change is additive.  Existing classes keep their names, messages, status
values and codes, and the constructor still accepts a single positional
message.  The optional ``field``/``detail`` metadata and :meth:`AppError.as_dict`
are new tools for callers that want structured errors.
"""

from __future__ import annotations

from typing import Any


class AppError(ValueError):
    """A safe, user-displayable error with an HTTP status mapping."""

    status = 400
    code = "VALIDATION_ERROR"

    def __init__(
        self,
        message: str,
        *,
        field: str | None = None,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.field = field
        self.detail = detail

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-ready error body for both HTTP and CLI output."""
        payload: dict[str, Any] = {
            "error": str(self),
            "code": self.code,
            "status": self.status,
        }
        if self.field:
            payload["field"] = self.field
        if self.detail:
            payload["detail"] = self.detail
        return payload


class ValidationError(AppError):
    status = 400
    code = "VALIDATION_ERROR"


class InvalidIdentifierError(ValidationError):
    """A malformed identifier or UUID (``field`` names the offending input)."""

    code = "INVALID_IDENTIFIER"


class InvalidPathError(ValidationError):
    """An unsafe filesystem path (traversal, symlink, missing file, etc.)."""

    code = "INVALID_PATH"


class PayloadTooLargeError(ValidationError):
    """A request body or file exceeds a documented size limit."""

    status = 413
    code = "PAYLOAD_TOO_LARGE"


class UnsupportedMediaTypeError(AppError):
    """A request uses an unsupported representation (e.g. not JSON)."""

    status = 415
    code = "UNSUPPORTED_MEDIA_TYPE"


class NotFoundError(AppError):
    status = 404
    code = "NOT_FOUND"


class ConflictError(AppError):
    status = 409
    code = "CONFLICT"


class ModuleDisabledError(AppError):
    status = 409
    code = "MODULE_DISABLED"
