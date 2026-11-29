"""Offline mode, permanent capability labels and an egress report.

Catalogue area 21, G-1035 (no-network mode), G-1036 (permanent indicators for
features that can transmit data) and G-1037 (an egress report produced by the
application itself).

This module is self-contained and uses only the standard library. It never
opens a socket, resolves a name or sends anything: it only enforces a local
policy, records what callers report, and exposes stable labels for the UI.
The log is in memory, bounded and never persisted or transmitted, so it is not
telemetry. It is a policy hook, not an operating-system firewall: code that
bypasses the entry points that call ``assert_network_allowed`` is not stopped.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

DEFAULT_MAX_EGRESS_ENTRIES = 512
MAX_EGRESS_ENTRIES_LIMIT = 10_000
LABEL_LIMIT = 120
HOST_LIMIT = 253
PURPOSE_LIMIT = 160


class OfflineModeError(RuntimeError):
    """A feature tried to reach the network while offline mode was active."""

    code = "OFFLINE_MODE"

    def __init__(self, label: str) -> None:
        self.label = label
        super().__init__(f"rede desativada: {label} não pode transmitir dados para fora")


@dataclass(frozen=True)
class EgressEvent:
    """One reported egress (or one egress refused by offline mode)."""

    seq: int
    at: float
    label: str
    host: str
    purpose: str
    allowed: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "at": self.at,
            "label": self.label,
            "host": self.host,
            "purpose": self.purpose,
            "allowed": self.allowed,
        }


@dataclass(frozen=True)
class CapabilityLabel:
    """A permanent UI label for a feature that can transmit data outside."""

    key: str
    text: str
    description: str
    always_visible: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "text": self.text,
            "description": self.description,
            "always_visible": self.always_visible,
        }


CAPABILITIES: tuple[CapabilityLabel, ...] = (
    CapabilityLabel(
        "connectors",
        "Consultas a fontes externas",
        "O valor pesquisado é enviado ao serviço externo selecionado.",
    ),
    CapabilityLabel(
        "live_url_check",
        "Verificação de URL ao vivo",
        "O site visitado vê o IP desta máquina; cada redirecionamento é validado.",
    ),
    CapabilityLabel(
        "misp_opencti",
        "Envio para MISP/OpenCTI",
        "Registros do caso podem ser transmitidos ao servidor configurado.",
    ),
    CapabilityLabel(
        "ai_assistant",
        "Assistente com IA",
        "Texto e resultados de ferramentas são enviados ao provedor configurado.",
    ),
    CapabilityLabel(
        "taxii_cti",
        "Fontes CTI externas",
        "TAXII, KEV, NVD/EPSS/OSV e Sigma podem consultar serviços na rede.",
    ),
    CapabilityLabel(
        "plugins",
        "Plugins externos",
        "Plugins em processo separado podem usar a rede conforme sua permissão.",
    ),
)


def _clean_text(value: object, limit: int) -> str:
    """Collapse whitespace/control characters and bound the recorded text."""
    text = value if isinstance(value, str) else str(value)
    return " ".join(text.split())[:limit] or "unspecified"


def _clean_host(value: object) -> str:
    """Keep only a host name; never record a URL, credentials or a payload."""
    text = _clean_text(value, HOST_LIMIT).lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    for marker in ("/", "?", "#", ":"):
        text = text.split(marker, 1)[0]
    return text[:HOST_LIMIT] or "unknown"


class OfflineGuard:
    """Thread-safe singleton holding offline state and the in-memory egress log.

    ``OfflineGuard()``, ``get_guard()`` and every module-level helper below
    refer to the same instance. ``reset()`` and ``configure()`` exist for tests
    and for explicit process reconfiguration.
    """

    _instance: "OfflineGuard | None" = None
    _creation_lock = threading.Lock()

    _enabled: bool
    _lock: threading.RLock
    _events: deque[EgressEvent]
    _max_entries: int
    _recorded: int
    _dropped: int

    def __new__(cls) -> "OfflineGuard":
        with cls._creation_lock:
            if cls._instance is None:
                instance = super().__new__(cls)
                instance._lock = threading.RLock()
                instance._enabled = False
                instance._max_entries = DEFAULT_MAX_EGRESS_ENTRIES
                instance._events = deque(maxlen=instance._max_entries)
                instance._recorded = 0
                instance._dropped = 0
                cls._instance = instance
        return cls._instance

    def configure(self, *, enabled: bool | None = None, max_entries: int | None = None) -> None:
        """Change the singleton state; omitted arguments are left untouched."""
        with self._lock:
            if enabled is not None:
                self._enabled = bool(enabled)
            if max_entries is not None:
                if isinstance(max_entries, bool) or not isinstance(max_entries, int):
                    raise ValueError("max_entries must be an integer")
                if not 1 <= max_entries <= MAX_EGRESS_ENTRIES_LIMIT:
                    raise ValueError("max_entries must be between 1 and 10000")
                kept = list(self._events)[-max_entries:]
                self._max_entries = max_entries
                self._events = deque(kept, maxlen=max_entries)

    def reset(self) -> None:
        """Restore defaults: online, empty log, default capacity."""
        with self._lock:
            self._enabled = False
            self._max_entries = DEFAULT_MAX_EGRESS_ENTRIES
            self._events = deque(maxlen=self._max_entries)
            self._recorded = 0
            self._dropped = 0

    def enable(self) -> None:
        with self._lock:
            self._enabled = True

    def disable(self) -> None:
        with self._lock:
            self._enabled = False

    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def assert_network_allowed(self, label: str) -> None:
        """Raise :class:`OfflineModeError` before any network call if offline.

        A refused attempt is recorded with ``allowed=False`` so the egress
        report can show what was blocked. No network operation happens here.
        """
        clean = _clean_text(label, LABEL_LIMIT)
        with self._lock:
            if self._enabled:
                self._record(EgressEvent(0, time.time(), clean, "", "", False))
                raise OfflineModeError(clean)

    def egress_log(self, label: str, host: str, purpose: str) -> None:
        """Record an egress performed by the application. Never sends anything.

        Only a short label, host name and purpose are kept: no URL, payload,
        query string or credential. Callers should call
        ``assert_network_allowed`` before the actual network operation.
        """
        with self._lock:
            self._record(
                EgressEvent(
                    seq=0,
                    at=time.time(),
                    label=_clean_text(label, LABEL_LIMIT),
                    host=_clean_host(host),
                    purpose=_clean_text(purpose, PURPOSE_LIMIT),
                    allowed=not self._enabled,
                )
            )

    def egress_report(self) -> dict[str, Any]:
        """Return a detached, JSON-ready snapshot of the egress log."""
        with self._lock:
            events = list(self._events)
            by_label: dict[str, int] = {}
            by_host: dict[str, int] = {}
            for event in events:
                by_label[event.label] = by_label.get(event.label, 0) + 1
                by_host[event.host] = by_host.get(event.host, 0) + 1
            return {
                "offline_mode": self._enabled,
                "generated_at": time.time(),
                "max_entries": self._max_entries,
                "recorded": self._recorded,
                "dropped": self._dropped,
                "blocked_attempts": sum(1 for event in events if not event.allowed),
                "entries": [event.as_dict() for event in events],
                "by_label": by_label,
                "by_host": by_host,
            }

    def capability_labels(self) -> list[dict[str, Any]]:
        """Return fresh copies of the permanent transmit-capability labels."""
        return [label.as_dict() for label in CAPABILITIES]

    def _record(self, event: EgressEvent) -> None:
        """Append an event; caller must hold ``self._lock``."""
        self._recorded += 1
        if len(self._events) == self._max_entries:
            self._dropped += 1
        self._events.append(
            EgressEvent(
                self._recorded,
                event.at,
                event.label,
                event.host,
                event.purpose,
                event.allowed,
            )
        )


def get_guard() -> OfflineGuard:
    """Return the process-wide singleton."""
    return OfflineGuard()


def enable() -> None:
    get_guard().enable()


def disable() -> None:
    get_guard().disable()


def is_enabled() -> bool:
    return get_guard().is_enabled()


def assert_network_allowed(label: str) -> None:
    get_guard().assert_network_allowed(label)


def egress_log(label: str, host: str, purpose: str) -> None:
    get_guard().egress_log(label, host, purpose)


def egress_report() -> dict[str, Any]:
    return get_guard().egress_report()


def capability_labels() -> list[dict[str, Any]]:
    return get_guard().capability_labels()
