"""Multi-source intelligence runtime: connector registry, rate limits, cache
and the explicit fan-out of one artifact to every compatible connector.

A connector declares which artifact types it accepts, whether it needs the
network, its rate limit and its cache lifetime. The orchestrator never runs a
network connector unless ``intel.allow_network`` is enabled, records every
result with provenance (connector, source URL, response digest, time) and
keeps a per-connector health record for the source status panel.
"""

from __future__ import annotations

import json
import random
import re
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
from functools import partial
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .db import (
    _connection,
    module_enabled,
    new_id,
    record_activity,
    require_module,
    setting_bool,
    setting_int,
    utc_now,
)
from .errors import NotFoundError, ValidationError
from .intel_keys import configured_providers, get_secret
from .modules.indicator_tools import inspect_value
from .net import NetworkError, NetworkPolicyError
from .redaction import mask_secrets
from .validation import clean_text

INDICATOR_TYPES = (
    "domain",
    "ipv4",
    "ipv6",
    "cidr",
    "url",
    "email",
    "md5",
    "sha1",
    "sha256",
    "asn",
    "cve",
    "cnpj",
    "cpf",
    "phone",
    "location",
)
# Public platform accounts, written with a prefix (discord:<id>, roblox:<id or
# name>, user:<name>, telegram:<name>) or as their profile/invite URL so they
# never collide with indicators.
ACCOUNT_TYPES = ("discord-id", "discord-invite", "roblox-user", "username", "telegram", "minecraft", "steam", "topic")
# Organisations by name (org:<name>) and public blockchain addresses, used by
# the Sniper company and chain sources. Addresses are checksum-validated so a
# hex hash never reads as one.
ORG_CHAIN_TYPES = ("organization", "btc-address", "eth-address")
ARTIFACT_TYPES = INDICATOR_TYPES + ACCOUNT_TYPES + ORG_CHAIN_TYPES
# Types the structural and workspace connectors understand.
CORE_ARTIFACT_TYPES = INDICATOR_TYPES[:11]
# Sources validated for the alphanumeric CNPJ (2026 format). Every other
# connector that accepts "cnpj" answers "unsupported" for one, because it was
# written for 14 digits.
ALPHANUMERIC_CNPJ_CONNECTORS = frozenset({"br-documents"})
# Identify or reach a person: only offline connectors may take them, so no
# source is ever asked who owns a CPF or a phone number.
PERSONAL_ARTIFACT_TYPES = ("cpf", "phone")
RESULT_STATUSES = (
    "pending",
    "ok",
    "empty",
    "error",
    "rate-limited",
    "network-disabled",
    "target-contact-disabled",
    "key-missing",
    "module-disabled",
    "unsupported",
    # Switched off by the operator in the connector panel.
    "disabled",
    # No answer within the connector's time budget.
    "timeout",
    # The run was cancelled before this source answered.
    "cancelled",
    # A local command-line tool the connector wraps is not installed.
    "tool-missing",
)
DEFAULT_CONNECTOR_TIMEOUT_SECONDS = 30
MAX_FINDINGS_PER_CONNECTOR = 200
# Hard ceiling for findings persisted in one run (shared by every source).
MAX_RESULTS_PER_RUN = 1000
MAX_RUNS_LISTED = 100
# A run is considered alive while its heartbeat is younger than this. Recovery
# only closes runs whose heartbeat is missing or older than the threshold.
HEARTBEAT_STALE_SECONDS = 120
_HEARTBEAT_INTERVAL_SECONDS = 2.0
_MAX_BACKGROUND_WORKERS = 16
_CVE = re.compile(r"CVE-(\d{4})-(\d{4,7})", re.IGNORECASE)
_DISCORD_ID = re.compile(r"discord:\s*(\d{15,20})", re.IGNORECASE)
_DISCORD_INVITE = re.compile(
    r"(?:https?://)?(?:www\.)?(?:discord\.gg|discord(?:app)?\.com/invite)/([A-Za-z0-9-]{2,32})/?",
    re.IGNORECASE,
)
_USERNAME = re.compile(r"(?:user|username):\s*@?([A-Za-z0-9_.-]{2,39})", re.IGNORECASE)
_TELEGRAM = re.compile(
    r"(?:telegram:\s*@?|(?:https?://)?(?:www\.)?(?:t|telegram)\.me/)([A-Za-z][A-Za-z0-9_]{3,31})/?",
    re.IGNORECASE,
)
_TOPIC = re.compile(r"(?:topic|news|tema):\s*(.{2,200})", re.IGNORECASE | re.DOTALL)
_MINECRAFT = re.compile(r"minecraft:\s*([A-Za-z0-9_]{3,16})", re.IGNORECASE)
_STEAM = re.compile(
    r"(?:steam:\s*|(?:https?://)?steamcommunity\.com/(?:id|profiles)/)([A-Za-z0-9_-]{2,32})/?",
    re.IGNORECASE,
)
_ORGANIZATION = re.compile(r"(?:org|organization|organizacao|organização|empresa|company):\s*(.{2,160})", re.IGNORECASE | re.DOTALL)
_ETH_ADDRESS = re.compile(r"(?:eth:\s*)?(0x[0-9a-fA-F]{40})", re.IGNORECASE)
_BTC_LEGACY = re.compile(r"(?:btc:\s*)?([13][1-9A-HJ-NP-Za-km-z]{25,34})", re.IGNORECASE)
_BTC_BECH32 = re.compile(r"(?:btc:\s*)?((?:bc1|BC1)[02-9ac-hj-np-zAC-HJ-NP-Z]{11,71})", re.IGNORECASE)
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _base58check_ok(value: str) -> bool:
    import hashlib

    number = 0
    for char in value:
        index = _BASE58.find(char)
        if index < 0:
            return False
        number = number * 58 + index
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(value) - len(value.lstrip("1"))) + raw
    if len(raw) != 25:
        return False
    digest = hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()
    return digest[:4] == raw[-4:]


def _bech32_ok(value: str) -> bool:
    value = value.lower()
    hrp, _, data = value.rpartition("1")
    if hrp != "bc" or len(data) < 6:
        return False
    values = [_BECH32.find(char) for char in data]
    if min(values) < 0:
        return False
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    checksum = 1
    for item in [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp] + values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ item
        for bit in range(5):
            checksum ^= generator[bit] if (top >> bit) & 1 else 0
    # 1 for bech32 (segwit v0), 0x2BC830A3 for bech32m (taproot).
    return checksum in (1, 0x2BC830A3)


_ROBLOX_PREFIX = re.compile(r"roblox:\s*(\d{1,19}|[A-Za-z0-9_]{3,20})", re.IGNORECASE)
_ROBLOX_PROFILE = re.compile(
    r"(?:https?://)?(?:www\.)?roblox\.com/(?:[a-z]{2}/)?users/(\d{1,19})(?:/profile)?/?",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    """One normalised fact returned by a connector."""

    result_type: str
    value: str
    data: dict[str, Any] = field(default_factory=dict)
    source_url: str = ""
    response_sha256: str = ""


@dataclass(frozen=True)
class ConnectorContext:
    database: str
    query_type: str
    query_value: str
    investigation_id: str | None
    # The operator's key for this connector's provider, when it has one.
    api_key: str = ""


ConnectorFunction = Callable[[ConnectorContext], list[Finding]]


@dataclass(frozen=True)
class Connector:
    connector_id: str
    name: str
    description: str
    accepts: tuple[str, ...]
    run: ConnectorFunction
    network: bool = False
    # True when the connector talks to the artifact's own servers (an HTTP
    # request or TLS handshake), not to a third-party registry or archive.
    contacts_target: bool = False
    requires_key: bool = False
    # Provider in garbage_intel.intel_keys; with requires_key False the key is
    # optional and only raises the provider's limits.
    key_id: str = ""
    rate_per_minute: int = 60
    ttl_seconds: int = 0
    source_url: str = ""
    # Seconds before the run stops waiting for this source; 0 uses the
    # intel.connector_timeout_seconds setting.
    timeout_seconds: int = 0
    # Executable a command-line connector runs (looked up on PATH).
    requires_tool: str = ""


def tool_available(connector: Connector) -> bool:
    if not connector.requires_tool:
        return True
    import shutil

    return shutil.which(connector.requires_tool) is not None


class RateLimiter:
    """Token bucket per connector, shared by every request in the process."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def acquire(self, key: str, rate_per_minute: int) -> bool:
        if rate_per_minute <= 0:
            return True
        capacity = float(rate_per_minute)
        refill = capacity / 60.0
        now = self._clock()
        with self._lock:
            tokens, updated = self._buckets.get(key, (capacity, now))
            tokens = min(capacity, tokens + (now - updated) * refill)
            if tokens < 1.0:
                self._buckets[key] = (tokens, now)
                return False
            self._buckets[key] = (tokens - 1.0, now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


# Runs started with wait=False execute here, one thread per run.
_BACKGROUND = ThreadPoolExecutor(max_workers=4, thread_name_prefix="intel-run")
_BACKGROUND_LOCK = threading.Lock()


def _resize_background_pool(workers: int) -> None:
    """Apply ``intel.max_workers`` to the shared background run pool.

    The executor itself is kept (queued jobs and ``cancel_run`` rely on it);
    only its worker count follows the setting. ``ThreadPoolExecutor`` grows
    lazily on the next ``submit`` when ``_max_workers`` is raised, so no
    private thread bookkeeping needs to be touched here.
    """
    limit = max(1, min(int(workers), _MAX_BACKGROUND_WORKERS))
    with _BACKGROUND_LOCK:
        if getattr(_BACKGROUND, "_max_workers", None) != limit:
            try:
                _BACKGROUND._max_workers = limit
            except (AttributeError, RuntimeError):
                pass  # non-CPython executors keep their default size


def _settle_background(timeout: float = 10.0) -> None:
    """Block until every job already queued in the background pool returns.

    A single probe submitted to an idle pool is not a barrier: it runs in a
    second worker while the real job is still going. One probe per worker is,
    because none of them can start before the queue ahead of it is consumed.
    Callers that delete the database a run writes to need this.
    """
    with _BACKGROUND_LOCK:
        executor = _BACKGROUND
        workers = max(1, int(getattr(executor, "_max_workers", 1) or 1))
    probes = [executor.submit(lambda: None) for _ in range(workers)]
    for probe in probes:
        probe.result(timeout=timeout)


_REGISTRY: dict[str, Connector] = {}
_REGISTRY_LOCK = threading.Lock()
RATE_LIMITER = RateLimiter()


def register_connector(connector: Connector) -> Connector:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", connector.connector_id):
        raise ValueError(f"invalid connector id: {connector.connector_id}")
    unknown = set(connector.accepts) - set(ARTIFACT_TYPES)
    if unknown:
        raise ValueError(f"unknown artifact types: {', '.join(sorted(unknown))}")
    if connector.network and set(connector.accepts) & set(PERSONAL_ARTIFACT_TYPES):
        raise ValueError("network connectors cannot accept CPF or phone numbers")
    with _REGISTRY_LOCK:
        _REGISTRY[connector.connector_id] = connector
    return connector


def unregister_connector(connector_id: str) -> None:
    with _REGISTRY_LOCK:
        _REGISTRY.pop(connector_id, None)


def connectors() -> list[Connector]:
    with _REGISTRY_LOCK:
        return sorted(_REGISTRY.values(), key=lambda item: item.connector_id)


_CONNECTOR_MODULES = {"nvd": "nvd-connector", "cisa-kev-local": "cisa-kev"}


def connector_module(connector: Connector) -> str:
    """Registry module that switches this connector on and off ('' for none)."""
    if connector.connector_id in _CONNECTOR_MODULES:
        return _CONNECTOR_MODULES[connector.connector_id]
    return "external-osint-connectors" if connector.network else ""


DISABLED_SETTING = "intel.disabled_connectors"


def operator_disabled(connection: Any) -> set[str]:
    """Connector ids the operator switched off in the connector panel."""
    row = connection.execute(
        "SELECT value FROM application_settings WHERE key = ?", (DISABLED_SETTING,)
    ).fetchone()
    if row is None:
        return set()
    try:
        items = json.loads(row["value"])
    except (TypeError, ValueError):
        return set()
    return {item for item in items if isinstance(item, str)} if isinstance(items, list) else set()


def set_connector_enabled(database: str, connector_id: object, enabled: object) -> dict[str, Any]:
    """Switch one connector on or off for every run (multi-source and Sniper)."""
    if not isinstance(enabled, bool):
        raise ValidationError("enabled must be a boolean")
    known = {item.connector_id for item in connectors()}
    if connector_id not in known:
        raise NotFoundError(f"connector not found: {connector_id}")
    with _connection(database) as connection:
        current = operator_disabled(connection)
        if enabled:
            current.discard(str(connector_id))
        else:
            current.add(str(connector_id))
        connection.execute(
            """INSERT INTO application_settings (key, value, updated_at) VALUES (?, ?, ?)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
            (DISABLED_SETTING, json.dumps(sorted(current)), utc_now()),
        )
        record_activity(
            connection,
            action="update",
            target_type="connector",
            target_id=str(connector_id),
            investigation_id=None,
            summary=f"Connector {'enabled' if enabled else 'disabled'}: {connector_id}",
        )
    return next(item for item in list_connectors(database)["items"] if item["connector_id"] == connector_id)


def _disabled_connectors(connection: Any, selected: list[Connector]) -> set[str]:
    return {
        connector.connector_id
        for connector in selected
        if connector_module(connector)
        and not module_enabled(connection, connector_module(connector))
    }


# ---------------------------------------------------------------------------
# Artifact detection


def detect_artifact(raw: object) -> dict[str, str]:
    """Classify one artifact without contacting any service."""
    from .modules.intel_br_connectors import PREFIX, detect, looks_like_address, looks_like_alphanumeric_cnpj

    value = clean_text(raw, "value", max_length=2000, required=True)
    # "12.ABC.345/01DE-35" would otherwise read as the domain "12.abc".
    if looks_like_alphanumeric_cnpj(value):
        return detect(value.strip())
    cve = _CVE.fullmatch(value.strip())
    if cve:
        return {"type": "cve", "value": f"CVE-{cve.group(1)}-{cve.group(2)}", "label": "CVE"}
    account = _detect_account(value.strip())
    if account:
        return account
    # An explicit "cpf:", "cnpj:", "tel:" or "local:" prefix decides the type.
    if PREFIX.match(value.strip()):
        forced = detect(value)
        if forced is None:
            raise ValidationError("value does not match the type its prefix names")
        return forced
    try:
        inspection = inspect_value(value)
    except ValueError:
        inspection = {}
    kind = inspection.get("kind", "")
    canonical = inspection.get("canonical", "")
    if kind in CORE_ARTIFACT_TYPES and canonical:
        return {"type": kind, "value": canonical, "label": inspection.get("label", kind)}
    found = detect(value)
    if found:
        return found
    if looks_like_address(value):
        return {"type": "location", "value": " ".join(value.split()), "label": "Endereço"}
    raise ValidationError(
        "value is not a supported artifact; use a domain, IP, CIDR, URL, "
        "email, hash, ASN, CVE, CNPJ, CPF, phone number, address (prefix a place name with local:), "
        "discord:<id>, a Discord invite, roblox:<id or name>, user:<name>, telegram:<name>, "
        "minecraft:<name>, steam:<name or id>, topic:<terms>, org:<organisation name>, "
        "a Bitcoin address or a 0x Ethereum address"
    )


_QUERY_PREFIXES = {
    "organization": "org:", "username": "user:", "telegram": "telegram:", "minecraft": "minecraft:",
    "steam": "steam:", "roblox-user": "roblox:", "discord-id": "discord:", "topic": "topic:",
    "cpf": "cpf:", "cnpj": "cnpj:", "phone": "tel:", "location": "local:",
}


def query_form(kind: str, value: str) -> str:
    """The text that detect_artifact reads back as this (type, canonical value)."""
    if kind == "discord-invite":
        return f"https://discord.gg/{value}"
    if kind == "location" and re.fullmatch(r"-?\d+(?:\.\d+)?,-?\d+(?:\.\d+)?", value):
        return value
    prefix = _QUERY_PREFIXES.get(kind, "")
    return f"{prefix}{value}" if prefix else value


def _detect_account(value: str) -> dict[str, str] | None:
    match = _ORGANIZATION.fullmatch(value)
    if match:
        return {"type": "organization", "value": " ".join(match.group(1).split()), "label": "Organization"}
    match = _ETH_ADDRESS.fullmatch(value)
    if match:
        return {"type": "eth-address", "value": match.group(1).lower(), "label": "Ethereum address"}
    match = _BTC_BECH32.fullmatch(value)
    if match and _bech32_ok(match.group(1)):
        return {"type": "btc-address", "value": match.group(1).lower(), "label": "Bitcoin address"}
    match = _BTC_LEGACY.fullmatch(value)
    if match and _base58check_ok(match.group(1)):
        return {"type": "btc-address", "value": match.group(1), "label": "Bitcoin address"}
    match = _DISCORD_ID.fullmatch(value)
    if match:
        return {"type": "discord-id", "value": match.group(1), "label": "Discord ID"}
    match = _DISCORD_INVITE.fullmatch(value)
    if match:
        return {"type": "discord-invite", "value": match.group(1), "label": "Discord invite"}
    match = _USERNAME.fullmatch(value)
    if match:
        return {"type": "username", "value": match.group(1), "label": "Username"}
    match = _TELEGRAM.fullmatch(value)
    if match:
        return {"type": "telegram", "value": match.group(1).lower(), "label": "Telegram"}
    match = _TOPIC.fullmatch(value)
    if match:
        terms = " ".join(match.group(1).split())
        return {"type": "topic", "value": terms, "label": "Topic"}
    match = _MINECRAFT.fullmatch(value)
    if match:
        return {"type": "minecraft", "value": match.group(1).lower(), "label": "Minecraft"}
    match = _STEAM.fullmatch(value)
    if match:
        return {"type": "steam", "value": match.group(1).lower(), "label": "Steam"}
    match = _ROBLOX_PREFIX.fullmatch(value) or _ROBLOX_PROFILE.fullmatch(value)
    if match:
        # Usernames are case-insensitive on Roblox; ids are kept as written.
        return {"type": "roblox-user", "value": match.group(1).lower(), "label": "Roblox user"}
    return None


# ---------------------------------------------------------------------------
# Cache and source status


def _expires(ttl_seconds: int) -> str:
    moment = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
    return moment.isoformat().replace("+00:00", "Z")


def _cache_get(
    connection: Any, connector_id: str, query_type: str, query_value: str
) -> list[Finding] | None:
    row = connection.execute(
        """SELECT payload_json FROM intel_cache
           WHERE connector_id = ? AND query_type = ? AND query_value = ?
             AND expires_at > ?""",
        (connector_id, query_type, query_value, utc_now()),
    ).fetchone()
    if row is None:
        return None
    try:
        items = json.loads(row["payload_json"])
        if not isinstance(items, list):
            return None
        return [Finding(**item) for item in items if isinstance(item, dict)][:MAX_FINDINGS_PER_CONNECTOR]
    except (TypeError, ValueError):
        return None


def _cache_put(
    connection: Any,
    connector: Connector,
    query_type: str,
    query_value: str,
    findings: list[Finding],
) -> None:
    payload = _json_payload([finding.__dict__ for finding in findings])
    connection.execute(
        """INSERT INTO intel_cache
           (connector_id, query_type, query_value, payload_json, fetched_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(connector_id, query_type, query_value) DO UPDATE
           SET payload_json = excluded.payload_json,
               fetched_at = excluded.fetched_at,
               expires_at = excluded.expires_at""",
        (
            connector.connector_id,
            query_type,
            query_value,
            payload,
            utc_now(),
            _expires(connector.ttl_seconds),
        ),
    )


def _record_status(
    connection: Any, connector_id: str, status: str, error: str, latency_ms: int
) -> None:
    success = 1 if status in {"ok", "empty"} else 0
    failure = 1 if status in {"error", "timeout"} else 0
    connection.execute(
        """INSERT INTO intel_source_status
           (connector_id, last_status, last_error, last_latency_ms, last_run_at,
            success_count, error_count, total_latency_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(connector_id) DO UPDATE
           SET last_status = excluded.last_status,
               last_error = excluded.last_error,
               last_latency_ms = excluded.last_latency_ms,
               last_run_at = excluded.last_run_at,
               success_count = intel_source_status.success_count + excluded.success_count,
               error_count = intel_source_status.error_count + excluded.error_count,
               total_latency_ms = intel_source_status.total_latency_ms + excluded.total_latency_ms""",
        (connector_id, status, error[:500], latency_ms, utc_now(), success, failure, latency_ms),
    )


# A side table keeps heartbeats out of the public get_run/list_runs payload.
# It is created on demand so existing databases need no schema migration.
def _ensure_heartbeats(connection: Any) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS intel_run_heartbeats (
               run_id TEXT PRIMARY KEY,
               heartbeat_at TEXT NOT NULL
           )"""
    )


def _beat(connection: Any, run_id: str) -> None:
    """Mark a running query as alive at this instant."""
    _ensure_heartbeats(connection)
    connection.execute(
        """INSERT INTO intel_run_heartbeats (run_id, heartbeat_at) VALUES (?, ?)
           ON CONFLICT(run_id) DO UPDATE SET heartbeat_at = excluded.heartbeat_at""",
        (run_id, utc_now()),
    )


def _clear_beat(connection: Any, run_id: str) -> None:
    _ensure_heartbeats(connection)
    connection.execute("DELETE FROM intel_run_heartbeats WHERE run_id = ?", (run_id,))


def _heartbeat_fresh(connection: Any, run_id: str, now: datetime | None = None) -> bool:
    """True when a live worker refreshed this run recently enough."""
    row = connection.execute(
        "SELECT heartbeat_at FROM intel_run_heartbeats WHERE run_id = ?", (run_id,)
    ).fetchone()
    if row is None:
        return False
    try:
        moment = datetime.fromisoformat(str(row["heartbeat_at"]).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return False
    if moment.tzinfo is None:
        return False
    now = now or datetime.now(timezone.utc)
    return 0 <= (now - moment).total_seconds() <= HEARTBEAT_STALE_SECONDS


def list_connectors(database: str) -> dict[str, Any]:
    with _connection(database) as connection:
        require_module(connection, "intel-orchestrator")
        network_allowed = setting_bool(connection, "intel.allow_network", False)
        target_allowed = setting_bool(connection, "intel.allow_target_contact", False)
        switched_off = operator_disabled(connection)
        default_timeout = setting_int(
            connection, "intel.connector_timeout_seconds", DEFAULT_CONNECTOR_TIMEOUT_SECONDS, 5, 300
        )
        status_rows = {
            row["connector_id"]: dict(row)
            for row in connection.execute("SELECT * FROM intel_source_status")
        }
        disabled = _disabled_connectors(connection, connectors())
        today = {
            row["connector_id"]: dict(row)
            for row in connection.execute(
                """SELECT connector_id,
                          COUNT(DISTINCT CASE WHEN cached = 0 AND status IN ('ok', 'empty', 'error') THEN run_id END) AS requests,
                          COUNT(DISTINCT CASE WHEN status = 'error' THEN run_id END) AS errors,
                          COUNT(DISTINCT CASE WHEN cached = 1 THEN run_id END) AS cached
                   FROM intel_results WHERE fetched_at >= ? GROUP BY connector_id""",
                (utc_now()[:10],),
            )
        }
    keys = configured_providers(database)
    items = []
    for connector in connectors():
        status = status_rows.get(connector.connector_id)
        if connector.connector_id in switched_off:
            availability = "disabled"
        elif connector.connector_id in disabled:
            availability = "module-disabled"
        elif connector.network and not network_allowed:
            availability = "network-disabled"
        elif connector.contacts_target and not target_allowed:
            availability = "target-contact-disabled"
        elif connector.requires_key and connector.key_id not in keys:
            availability = "key-missing"
        elif not tool_available(connector):
            availability = "tool-missing"
        else:
            availability = "ready"
        items.append(
            {
                "connector_id": connector.connector_id,
                "name": connector.name,
                "description": connector.description,
                "accepts": list(connector.accepts),
                "network": connector.network,
                "requires_key": connector.requires_key,
                "key_id": connector.key_id,
                "key_configured": connector.key_id in keys,
                "contacts_target": connector.contacts_target,
                "rate_per_minute": connector.rate_per_minute,
                "ttl_seconds": connector.ttl_seconds,
                "source_url": connector.source_url,
                "timeout_seconds": connector.timeout_seconds or default_timeout,
                "enabled": connector.connector_id not in switched_off,
                "requires_tool": connector.requires_tool,
                "module_id": connector_module(connector),
                "availability": availability,
                "status": status,
                "average_ms": (
                    int(status["total_latency_ms"] / max(1, status["success_count"] + status["error_count"]))
                    if status and status.get("total_latency_ms") is not None
                    else None
                ),
                "today": today.get(connector.connector_id, {"requests": 0, "errors": 0, "cached": 0}),
            }
        )
    return {
        "network_allowed": network_allowed,
        "target_contact_allowed": target_allowed,
        "items": items,
        "total": len(items),
    }


# ---------------------------------------------------------------------------
# Orchestration


MAX_ATTEMPTS = 3
RETRY_BASE_SECONDS = 1.0
RETRY_JITTER_SECONDS = 0.5
SLEEP: Callable[[float], None] = time.sleep
_TRANSIENT = re.compile(r"HTTP 5\d\d|timed out|timeout|temporarily|connection (?:reset|refused|aborted)", re.IGNORECASE)


def retry_delay(attempt: int) -> float:
    """Exponential backoff with jitter: about 1 s, then 2 s (plus up to 0.5 s)."""
    return RETRY_BASE_SECONDS * (2**attempt) + random.uniform(0.0, RETRY_JITTER_SECONDS)


def _json_payload(value: Any) -> str:
    """Serialize connector data without letting odd values break a run."""
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return "{}"


def _normalize_findings(value: object) -> list[Finding]:
    """Accept only a sequence of Finding objects from a connector."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("connector results must be a list of Finding objects")
    return [item for item in value if isinstance(item, Finding)]


def _limit_findings(
    findings: list[Finding], max_results: int, used: int = 0, *, dedup: bool = True
) -> list[Finding]:
    """Drop exact duplicates and stop at the per-run result budget.

    A consumer that accounts for discarded duplicates itself (the Sniper
    engine records them in its audit trail) can opt out of the collapse while
    keeping the same hard result budget.
    """
    kept: list[Finding] = []
    seen: set[tuple[Any, ...]] = set()
    room = max(1, max_results) - max(0, used)
    for finding in findings:
        if room <= 0:
            break
        if not isinstance(finding, Finding):
            continue
        key = (
            finding.result_type,
            finding.value,
            finding.source_url,
            finding.response_sha256,
            _json_payload(finding.data),
        )
        if dedup and key in seen:
            continue
        if dedup:
            seen.add(key)
        kept.append(finding)
        room -= 1
    return kept


def _call_with_retry(
    connector: Connector, context: ConnectorContext, cancelled: Callable[[], bool] = lambda: False
) -> list[Finding]:
    """Run the connector, retrying transient network failures up to 3 attempts.

    Rate limits (429), policy refusals and 4xx answers are not retried, and a
    cancelled run stops retrying.
    """
    for attempt in range(MAX_ATTEMPTS):
        try:
            return connector.run(context)
        except NetworkError as exc:
            if attempt == MAX_ATTEMPTS - 1 or not _TRANSIENT.search(str(exc)) or cancelled():
                raise
            SLEEP(retry_delay(attempt))
    return []  # unreachable: the last attempt returns or raises


def _run_one(
    connector: Connector, context: ConnectorContext, cancelled: Callable[[], bool] = lambda: False
) -> tuple[str, list[Finding], str, int]:
    started = time.monotonic()
    try:
        findings = _normalize_findings(_call_with_retry(connector, context, cancelled))[:MAX_FINDINGS_PER_CONNECTOR]
        status = "ok" if findings else "empty"
        error = ""
    except NetworkPolicyError as exc:
        findings, status, error = [], "error", f"refused by network policy: {exc}"
    except (NetworkError, ValidationError, ValueError) as exc:
        findings, status, error = [], "error", str(exc)
    except BaseException:  # noqa: BLE001 - a connector must never break the run
        findings, status, error = [], "error", "connector failed unexpectedly"
    # A provider may echo a header, query parameter or JSON body in its error.
    # Scrub the key in every spelling plus any other credential-shaped field.
    error = mask_secrets(error, context.api_key)
    return status, findings, error, int((time.monotonic() - started) * 1000)


def run_query(
    database: str,
    *,
    value: object,
    query_type: object = None,
    connector_ids: object = None,
    investigation_id: object = None,
    use_cache: bool = True,
    wait: bool = True,
    dedup: bool = True,
) -> dict[str, Any]:
    """Fan one artifact out to every compatible connector and persist the run.

    Each source's results are written as soon as that source answers, so a
    caller that passes ``wait=False`` gets the run back at once (sources still
    working are ``pending``) and can poll ``get_run`` for progress. Exact
    duplicates are collapsed by default; set ``dedup=False`` when the caller
    needs the raw answers to record the discarded ones itself.
    """
    detected = detect_artifact(value)
    kind = detected["type"]
    if query_type not in (None, ""):
        if query_type not in ARTIFACT_TYPES:
            raise ValidationError(
                f"query_type must be one of: {', '.join(ARTIFACT_TYPES)}"
            )
        if query_type != kind:
            raise ValidationError(f"value was detected as {kind}, not {query_type}")
    case_id = None
    if investigation_id not in (None, ""):
        if not isinstance(investigation_id, str):
            raise ValidationError("investigation_id must be a string")
        case_id = investigation_id
    selected = connectors()
    if connector_ids not in (None, []):
        if not isinstance(connector_ids, list) or not all(
            isinstance(item, str) for item in connector_ids
        ):
            raise ValidationError("connectors must be a list of connector ids")
        known = {item.connector_id for item in selected}
        unknown = set(connector_ids) - known
        if unknown:
            raise ValidationError(f"unknown connectors: {', '.join(sorted(unknown))}")
        selected = [item for item in selected if item.connector_id in connector_ids]

    run_id = new_id()
    started_at = utc_now()
    with _connection(database) as connection:
        require_module(connection, "intel-orchestrator")
        if case_id is not None and connection.execute(
            "SELECT 1 FROM investigations WHERE id = ?", (case_id,)
        ).fetchone() is None:
            raise NotFoundError(f"investigation not found: {case_id}")
        network_allowed = setting_bool(connection, "intel.allow_network", False)
        target_allowed = setting_bool(connection, "intel.allow_target_contact", False)
        workers = setting_int(connection, "intel.max_workers", 4, 1, 16)
        max_results = setting_int(
            connection, "intel.max_results_per_run", MAX_RESULTS_PER_RUN, 50, 5000
        )
        timeout = setting_int(
            connection, "intel.connector_timeout_seconds", DEFAULT_CONNECTOR_TIMEOUT_SECONDS, 5, 300
        )
        disabled = _disabled_connectors(connection, selected)
        switched_off = operator_disabled(connection)
        connection.execute(
            """INSERT INTO intel_runs
               (id, investigation_id, query_type, query_value, status,
                connector_count, started_at)
               VALUES (?, ?, ?, ?, 'running', ?, ?)""",
            (run_id, case_id, kind, detected["value"], len(selected), started_at),
        )
        _beat(connection, run_id)
        cached: dict[str, list[Finding]] = {}
        if use_cache:
            for connector in selected:
                if connector.ttl_seconds > 0 and kind in connector.accepts:
                    hit = _cache_get(connection, connector.connector_id, kind, detected["value"])
                    if hit is not None:
                        cached[connector.connector_id] = hit

    context = ConnectorContext(database, kind, detected["value"], case_id)
    secrets = {
        connector.key_id: get_secret(database, connector.key_id)
        for connector in selected
        if connector.key_id
    }
    outcomes: dict[str, tuple[str, list[Finding], str, int, bool]] = {}
    runnable: list[Connector] = []
    alphanumeric_cnpj = kind == "cnpj" and not detected["value"].isdigit()
    for connector in selected:
        if kind not in connector.accepts:
            outcomes[connector.connector_id] = ("unsupported", [], "", 0, False)
        elif alphanumeric_cnpj and connector.connector_id not in ALPHANUMERIC_CNPJ_CONNECTORS:
            # A source written for 14 digits would strip the letters and look
            # up a different company; it is not asked until it is validated.
            outcomes[connector.connector_id] = (
                "unsupported", [], "this source is not validated for alphanumeric CNPJ", 0, False
            )
        elif connector.connector_id in switched_off:
            outcomes[connector.connector_id] = ("disabled", [], "", 0, False)
        elif connector.connector_id in disabled:
            outcomes[connector.connector_id] = ("module-disabled", [], "", 0, False)
        elif connector.connector_id in cached:
            hit = cached[connector.connector_id]
            outcomes[connector.connector_id] = ("ok" if hit else "empty", hit, "", 0, True)
        elif connector.network and not network_allowed:
            outcomes[connector.connector_id] = ("network-disabled", [], "", 0, False)
        elif connector.contacts_target and not target_allowed:
            outcomes[connector.connector_id] = ("target-contact-disabled", [], "", 0, False)
        elif connector.requires_key and not secrets.get(connector.key_id):
            outcomes[connector.connector_id] = ("key-missing", [], "", 0, False)
        elif not tool_available(connector):
            outcomes[connector.connector_id] = (
                "tool-missing", [], f"{connector.requires_tool} is not installed on this machine", 0, False
            )
        elif not RATE_LIMITER.acquire(connector.connector_id, connector.rate_per_minute):
            outcomes[connector.connector_id] = ("rate-limited", [], "", 0, False)
        else:
            runnable.append(connector)

    by_id = {item.connector_id: item for item in selected}
    with _connection(database) as connection:
        for connector_id, outcome in outcomes.items():
            _write_outcome(
                connection, run_id, by_id[connector_id], outcome, kind, detected["value"],
                ran=False, max_results=max_results, dedup=dedup,
            )
        for connector in runnable:
            _write_outcome(
                connection, run_id, connector, ("pending", [], "", 0, False), kind,
                detected["value"], ran=False, max_results=max_results, dedup=dedup,
            )

    cancel = threading.Event()
    with _CANCEL_LOCK:
        _CANCEL_EVENTS[run_id] = cancel
    job = partial(
        _execute, database, run_id, kind, detected["value"], case_id, runnable, context, secrets, workers,
        timeout, cancel, max_results, dedup,
    )
    if wait:
        job()
    else:
        _resize_background_pool(workers)
        _BACKGROUND.submit(job)
    return get_run(database, run_id)


def _write_outcome(
    connection: Any,
    run_id: str,
    connector: Connector,
    outcome: tuple[str, list[Finding], str, int, bool],
    kind: str,
    value: str,
    *,
    ran: bool,
    max_results: int = MAX_RESULTS_PER_RUN,
    dedup: bool = True,
) -> None:
    status, findings, error, elapsed, from_cache = outcome
    if ran:
        _record_status(connection, connector.connector_id, status, error, elapsed)
    used = connection.execute(
        """SELECT COUNT(*) FROM intel_results
           WHERE run_id = ? AND (value <> '' OR result_type <> '')""",
        (run_id,),
    ).fetchone()[0]
    findings = _limit_findings(findings, max_results, used, dedup=dedup)
    if ran and status in {"ok", "empty"} and connector.ttl_seconds > 0:
        _cache_put(connection, connector, kind, value, findings)
    fetched_at = utc_now()
    for finding in findings or [None]:
        connection.execute(
            """INSERT INTO intel_results
               (id, run_id, connector_id, status, cached, result_type, value,
                data_json, source_url, response_sha256, error, elapsed_ms,
                fetched_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                new_id(),
                run_id,
                connector.connector_id,
                status,
                1 if from_cache else 0,
                finding.result_type if finding else "",
                finding.value if finding else "",
                _json_payload(finding.data if finding else {}),
                (finding.source_url if finding else "") or connector.source_url,
                finding.response_sha256 if finding else "",
                error,
                elapsed,
                fetched_at,
            ),
        )


def _finish_run(
    connection: Any, run_id: str, kind: str, value: str, case_id: str | None, cancelled: bool = False
) -> None:
    statuses = {
        row["status"]
        for row in connection.execute(
            "SELECT DISTINCT status FROM intel_results WHERE run_id = ?", (run_id,)
        )
    }
    result_count = connection.execute(
        """SELECT COUNT(*) FROM intel_results
           WHERE run_id = ? AND (value <> '' OR result_type <> '')""",
        (run_id,),
    ).fetchone()[0]
    if cancelled:
        run_status = "cancelled"
    elif statuses & {"error", "timeout"}:
        run_status = "completed-with-errors"
    else:
        run_status = "completed"
    connection.execute(
        """UPDATE intel_runs SET status = ?, result_count = ?, finished_at = ?
           WHERE id = ?""",
        (run_status, result_count, utc_now(), run_id),
    )
    record_activity(
        connection,
        action="intel-run",
        target_type="intel_run",
        target_id=run_id,
        investigation_id=case_id,
        summary=f"Multi-source query: {kind} {value[:120]}",
    )


_CANCEL_EVENTS: dict[str, threading.Event] = {}
_CANCEL_LOCK = threading.Lock()
_POLL_SECONDS = 0.2


def _execute(
    database: str,
    run_id: str,
    kind: str,
    value: str,
    case_id: str | None,
    runnable: list[Connector],
    context: ConnectorContext,
    secrets: dict[str, str],
    workers: int,
    timeout: int = DEFAULT_CONNECTOR_TIMEOUT_SECONDS,
    cancel: threading.Event | None = None,
    max_results: int = MAX_RESULTS_PER_RUN,
    dedup: bool = True,
) -> None:
    """Run the connectors and write each one's outcome as it completes.

    A source that does not answer within its time budget is recorded as
    ``timeout`` and the run moves on; its thread is abandoned, not waited for.
    Cancelling the run marks every source still working as ``cancelled``.
    A heartbeat proves the run is still being watched while sources answer.
    """
    cancel = cancel or threading.Event()
    last_beat = 0.0

    def beat(force: bool = False) -> None:
        nonlocal last_beat
        now = time.monotonic()
        if not force and now - last_beat < _HEARTBEAT_INTERVAL_SECONDS:
            return
        last_beat = now
        try:
            with _connection(database) as connection:
                _beat(connection, run_id)
        except Exception:  # a failed heartbeat must not interrupt the queries
            pass

    def store(connector: Connector, outcome: tuple[str, list[Finding], str, int], ran: bool) -> None:
        status, findings, error, elapsed = outcome
        with _connection(database) as connection:
            # cancel_run may already have closed a *queued* run by writing a
            # cancelled row. Remove every row for this connector, not just
            # pending ones, so the job that eventually starts cannot leave a
            # second row behind for the same source.
            connection.execute(
                "DELETE FROM intel_results WHERE run_id = ? AND connector_id = ?",
                (run_id, connector.connector_id),
            )
            _write_outcome(
                connection, run_id, connector, (status, findings, error, elapsed, False), kind,
                value, ran=ran, max_results=max_results, dedup=dedup,
            )

    def safe_store(connector: Connector, outcome: tuple[str, list[Finding], str, int], ran: bool) -> None:
        try:
            store(connector, outcome, ran)
        except Exception:  # one unwritable source must not lose the others
            pass

    started: dict[str, float] = {}

    def attempt(connector: Connector, connector_context: ConnectorContext) -> tuple[str, list[Finding], str, int]:
        started[connector.connector_id] = time.monotonic()
        if cancel.is_set():
            return "cancelled", [], "the run was cancelled", 0
        return _run_one(connector, connector_context, cancel.is_set)

    pool = ThreadPoolExecutor(max_workers=max(1, min(workers, len(runnable) or 1)), thread_name_prefix="intel-source")
    beat(force=True)
    try:
        futures: dict[Future[Any], Connector] = {
            pool.submit(attempt, connector, replace(context, api_key=secrets.get(connector.key_id, ""))): connector
            for connector in runnable
        }
        pending = set(futures)
        while pending:
            done, pending = wait(pending, timeout=_POLL_SECONDS, return_when=FIRST_COMPLETED)
            beat()
            for future in done:
                connector = futures[future]
                if future.cancelled():
                    safe_store(connector, ("cancelled", [], "the run was cancelled", 0), False)
                    continue
                try:
                    outcome = future.result()
                except BaseException as exc:  # a connector escaped even _run_one
                    message = mask_secrets(str(exc), secrets.get(connector.key_id, ""))
                    outcome = ("error", [], message or "connector failed unexpectedly", 0)
                safe_store(connector, outcome, outcome[0] != "cancelled")
            now = time.monotonic()
            for future in list(pending):
                connector = futures[future]
                began = started.get(connector.connector_id)
                limit = connector.timeout_seconds or timeout
                if began is not None and now - began > limit:
                    pending.discard(future)
                    safe_store(
                        connector,
                        ("timeout", [], f"no answer within {limit} s", int((now - began) * 1000)),
                        True,
                    )
            if cancel.is_set() and pending:
                for future in pending:
                    future.cancel()
                    safe_store(futures[future], ("cancelled", [], "the run was cancelled", 0), False)
                pending = set()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        try:
            with _connection(database) as connection:
                # Anything still pending here was cut short by an unexpected failure.
                connection.execute(
                    """UPDATE intel_results SET status = 'error', error = 'the run was interrupted'
                       WHERE run_id = ? AND status = 'pending'""",
                    (run_id,),
                )
                _finish_run(connection, run_id, kind, value, case_id, cancelled=cancel.is_set())
        finally:
            # Clear the heartbeat first; unregister only after the terminal
            # state is committed, since cancel_run watches this entry.
            try:
                with _connection(database) as connection:
                    _clear_beat(connection, run_id)
            except Exception:
                pass
            with _CANCEL_LOCK:
                _CANCEL_EVENTS.pop(run_id, None)


def cancel_run(database: str, run_id: str) -> dict[str, Any]:
    """Stop a running query: sources not yet answered are marked cancelled."""
    with _connection(database) as connection:
        row = connection.execute("SELECT status FROM intel_runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"intel run not found: {run_id}")
    if row["status"] != "running":
        return get_run(database, run_id)
    with _CANCEL_LOCK:
        event = _CANCEL_EVENTS.get(run_id)
    if event is not None:
        event.set()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with _CANCEL_LOCK:
                if run_id not in _CANCEL_EVENTS:
                    break
            time.sleep(0.05)
        with _CANCEL_LOCK:
            queued = _CANCEL_EVENTS.pop(run_id, None) is not None
        if queued:
            # The worker never started (the background pool was saturated), so
            # nobody ran _execute's finally block. Close the run out here and
            # unregister the event to avoid leaking it. If the job starts later
            # it sees the cancel event and finalizes again with the same state.
            with _connection(database) as connection:
                connection.execute(
                    """UPDATE intel_results SET status = 'cancelled', error = 'the run was cancelled'
                       WHERE run_id = ? AND status IN ('pending', 'running')""",
                    (run_id,),
                )
                connection.execute(
                    "UPDATE intel_runs SET status = 'cancelled', finished_at = ? WHERE id = ?",
                    (utc_now(), run_id),
                )
                _clear_beat(connection, run_id)
    else:
        # Started by another process that is gone: close it here.
        with _connection(database) as connection:
            connection.execute(
                """UPDATE intel_results SET status = 'cancelled', error = 'the run was cancelled'
                   WHERE run_id = ? AND status = 'pending'""",
                (run_id,),
            )
            connection.execute(
                "UPDATE intel_runs SET status = 'cancelled', finished_at = ? WHERE id = ?",
                (utc_now(), run_id),
            )
            _clear_beat(connection, run_id)
    return get_run(database, run_id)


def recover_interrupted_runs(database: str) -> int:
    """Close abandoned 'running' queries, leaving live ones alone.

    A run with a recent heartbeat is still being driven by a worker, even if
    that worker lives in another process. Missing or stale heartbeats mark the
    runs whose process is gone (or was killed before it could clear them).
    """
    with _connection(database) as connection:
        _ensure_heartbeats(connection)
        now = datetime.now(timezone.utc)
        stale = [
            row["id"]
            for row in connection.execute(
                "SELECT id FROM intel_runs WHERE status = 'running'"
            ).fetchall()
            if not _heartbeat_fresh(connection, row["id"], now)
        ]
        for run_id in stale:
            connection.execute(
                """UPDATE intel_results SET status = 'error', error = 'the run was interrupted by a restart'
                   WHERE run_id = ? AND status = 'pending'""",
                (run_id,),
            )
            connection.execute(
                "UPDATE intel_runs SET status = 'interrupted', finished_at = ? WHERE id = ?",
                (utc_now(), run_id),
            )
            _clear_beat(connection, run_id)
    return len(stale)


def _decode_result(row: Any) -> dict[str, Any]:
    item = dict(row)
    try:
        item["data"] = json.loads(item.pop("data_json") or "{}")
    except ValueError:
        item["data"] = {}
    item["cached"] = bool(item["cached"])
    return item


def get_run(database: str, run_id: str) -> dict[str, Any]:
    with _connection(database) as connection:
        require_module(connection, "intel-orchestrator")
        run = connection.execute(
            "SELECT * FROM intel_runs WHERE id = ?", (run_id,)
        ).fetchone()
        if run is None:
            raise NotFoundError(f"intel run not found: {run_id}")
        rows = connection.execute(
            """SELECT * FROM intel_results WHERE run_id = ?
               ORDER BY connector_id, result_type, value""",
            (run_id,),
        ).fetchall()
    results = [_decode_result(row) for row in rows]
    sources: dict[str, dict[str, Any]] = {}
    for item in results:
        entry = sources.setdefault(
            item["connector_id"],
            {
                "connector_id": item["connector_id"],
                "status": item["status"],
                "cached": item["cached"],
                "error": item["error"],
                "elapsed_ms": item["elapsed_ms"],
                "count": 0,
            },
        )
        if item["value"] or item["result_type"]:
            entry["count"] += 1
    ordered = sorted(sources.values(), key=lambda item: item["connector_id"])
    payload = {
        **dict(run),
        "progress": {
            "total": len(ordered),
            "pending": sum(1 for item in ordered if item["status"] == "pending"),
        },
        "sources": ordered,
        "results": [item for item in results if item["value"] or item["result_type"]],
    }
    from .dossier import build as build_dossier

    payload["dossier"] = build_dossier(payload)
    return payload


def list_runs(database: str, *, limit: int = 25) -> dict[str, Any]:
    limit = max(1, min(int(limit), MAX_RUNS_LISTED))
    with _connection(database) as connection:
        require_module(connection, "intel-orchestrator")
        rows = connection.execute(
            "SELECT * FROM intel_runs ORDER BY started_at DESC LIMIT ?", (limit,)
        ).fetchall()
        total = connection.execute("SELECT COUNT(*) FROM intel_runs").fetchone()[0]
    return {"items": [dict(row) for row in rows], "total": total}


MAX_OBSERVATION_CHARS = 20_000


def record_run_observation(
    database: str,
    run_id: str,
    *,
    investigation_id: object,
    connector_ids: object = None,
) -> dict[str, Any]:
    """Write a run's findings into a case as one sourced observation.

    The observation text lists every finding with its connector and source URL,
    so the existing indicator extraction and exact-value correlation see it.
    The observation's own reference points back to the run.
    """
    from .store import add_observation

    if not isinstance(investigation_id, str) or not investigation_id:
        raise ValidationError("investigation_id is required")
    run = get_run(database, run_id)
    selected = None
    if connector_ids not in (None, []):
        if not isinstance(connector_ids, list) or not all(
            isinstance(item, str) for item in connector_ids
        ):
            raise ValidationError("connectors must be a list of connector ids")
        selected = set(connector_ids)
    results = [
        item
        for item in run["results"]
        if selected is None or item["connector_id"] in selected
    ]
    if not results:
        raise ValidationError("the run has no findings to record")
    lines = [
        f"Multi-source query {run['query_type']} {run['query_value']} "
        f"(run {run['id']}, {run['started_at']}).",
        "Findings are copied from public sources and have not been independently verified.",
        "Source URLs and response digests are kept in the run record, not in this text,",
        "so connector endpoints are not mistaken for indicators of the case.",
        "",
    ]
    for item in results:
        detail = ", ".join(
            f"{key}={value}"
            for key, value in sorted(item["data"].items())
            if value not in (None, "", [], {})
        )
        line = f"[{item['connector_id']}] {item['result_type']}: {item['value']}"
        if detail:
            line += f" ({detail})"
        lines.append(line)
    content = "\n".join(lines)
    truncated = len(content) > MAX_OBSERVATION_CHARS
    if truncated:
        content = content[: MAX_OBSERVATION_CHARS - 40].rsplit("\n", 1)[0]
        content += "\n[truncated at the observation size limit]"
    observation = add_observation(
        database,
        investigation_id,
        f"Multi-source query: {run['query_value']}"[:300],
        content,
        f"note://garbage/intel-run/{run['id']}",
        "public",
    )
    with _connection(database) as connection:
        connection.execute(
            "UPDATE intel_runs SET investigation_id = ? WHERE id = ? AND investigation_id IS NULL",
            (investigation_id, run["id"]),
        )
    return {"observation": observation, "finding_count": len(results), "truncated": truncated}


PROMOTABLE_TYPES = {
    "dns-a": "ipv4",
    "dns-aaaa": "ipv6",
    "dns-ns": "domain",
    "dns-cname": "domain",
    "dns-mx": "domain",
    "nameserver": "domain",
    "ct-name": "domain",
    "cert-san": "domain",
    "organization": "organization",
    "abuse-contact": "email",
    "archive-capture": "url",
    "http-redirect": "url",
    "lookalike": "domain",
    "asn": "other",
    "as-name": "organization",
    "cidr": "other",
    "hostname": "domain",
    "subdomain": "domain",
    "origin-asn": "other",
    "as-holder": "organization",
    "network-owner": "organization",
    "network-operator": "organization",
    "announced-prefix": "other",
    "malicious-url": "url",
    "final-url": "url",
    "dns-record": "other",
    "website": "url",
    "repository": "url",
    "repo-homepage": "url",
    "fork-of": "url",
    "security-contact-email": "email",
    "security-contact-url": "url",
    "security-policy": "url",
    "typosquat": "domain",
}
MAX_PROMOTIONS = 50


def promotion_value(result_type: str, value: str) -> str:
    """Turn a finding into an entity identifier (MX priority, wildcard, dot)."""
    clean = value.strip()
    if result_type == "dns-mx":
        clean = clean.split()[-1] if clean.split() else ""
    if result_type in {"ct-name", "cert-san"} and clean.startswith("*."):
        clean = clean[2:]
    return clean.rstrip(".")


def promote_results(
    database: str,
    run_id: str,
    *,
    source_entity_id: object,
    items: object,
    investigation_id: object = None,
) -> dict[str, Any]:
    """Pivot step approved by the analyst: selected findings become shared
    entities linked to the source entity by recorded, unverified
    relationships that cite the finding's source."""
    from .entities import (
        _normalize_identifier,
        create_entity,
        create_relationship,
        get_entity,
        link_entity_to_investigation,
    )
    from .errors import ConflictError

    if not isinstance(source_entity_id, str) or not source_entity_id:
        raise ValidationError("source_entity_id is required")
    if not isinstance(items, list) or not items:
        raise ValidationError("items must be a non-empty list")
    if len(items) > MAX_PROMOTIONS:
        raise ValidationError(f"at most {MAX_PROMOTIONS} findings can be promoted at once")
    case_id = investigation_id if isinstance(investigation_id, str) and investigation_id else None
    get_entity(database, source_entity_id, include_relations=False)
    run = get_run(database, run_id)
    if case_id:
        # The pivot source must be in the case too, or the case graph would
        # show the new entities without the relationships that explain them.
        link_entity_to_investigation(database, case_id, source_entity_id)
    results = {item["id"]: item for item in run["results"]}
    created: list[dict[str, Any]] = []
    reused: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("result_id"), str):
            raise ValidationError("each item needs a result_id")
        finding = results.get(item["result_id"])
        if finding is None:
            raise NotFoundError(f"finding not found in this run: {item['result_id']}")
        entity_type = item.get("entity_type") or PROMOTABLE_TYPES.get(finding["result_type"], "other")
        relationship_type = item.get("relationship_type") or "related-to"
        identifier = promotion_value(finding["result_type"], finding["value"])
        if not identifier or finding["data"].get("null_mx"):
            skipped.append({"result_id": finding["id"], "reason": "finding has no usable identifier"})
            continue
        reference = finding["source_url"]
        if not reference.startswith(("https://", "http://")):
            reference = f"note://garbage/intel-run/{run['id']}"
        description = (
            f"Pivot from {run['query_type']} {run['query_value']} via "
            f"{finding['connector_id']} ({finding['result_type']})."
        )
        try:
            entity = create_entity(
                database,
                entity_type=entity_type,
                name=identifier,
                identifier=identifier,
                description=description,
                source_reference=reference,
                collection_basis="public",
            )
            created.append(entity)
        except ValidationError as exc:
            # One malformed finding (a hostname with an underscore, say)
            # must not abort the rest of the pivot.
            skipped.append({"result_id": finding["id"], "reason": f"invalid identifier: {exc}"})
            continue
        except ConflictError:
            normalized = _normalize_identifier(str(entity_type), identifier)
            with _connection(database) as connection:
                row = connection.execute(
                    "SELECT id FROM entities WHERE entity_type = ? AND identifier = ?",
                    (entity_type, normalized),
                ).fetchone()
            if row is None:
                raise
            entity = get_entity(database, row["id"], include_relations=False)
            reused.append(entity)
        if entity["id"] == source_entity_id:
            skipped.append({"result_id": finding["id"], "reason": "same entity as the pivot source"})
            continue
        if case_id:
            link_entity_to_investigation(database, case_id, entity["id"])
        with _connection(database) as connection:
            duplicate = connection.execute(
                """SELECT id FROM relationships
                   WHERE source_entity_id = ? AND target_entity_id = ?
                     AND relationship_type = ?""",
                (source_entity_id, entity["id"], relationship_type),
            ).fetchone()
        if duplicate is not None:
            skipped.append({"result_id": finding["id"], "reason": "relationship already recorded"})
            continue
        relationships.append(
            create_relationship(
                database,
                source_entity_id=source_entity_id,
                target_entity_id=entity["id"],
                relationship_type=relationship_type,
                description=description,
                source_reference=reference,
                confidence="possible",
                verification_status="not-verified",
                investigation_id=case_id,
            )
        )
    return {
        "created_entities": created,
        "reused_entities": reused,
        "relationships": relationships,
        "skipped": skipped,
    }


# ---------------------------------------------------------------------------
# Built-in local connectors (no network)


def _structure_connector(context: ConnectorContext) -> list[Finding]:
    if context.query_type == "cve":
        match = _CVE.fullmatch(context.query_value)
        return [
            Finding("fact", context.query_value, {"label": "Year", "value": match.group(1)})
        ] if match else []
    inspection = inspect_value(context.query_value)
    findings = [
        Finding("fact", str(fact.get("value", "")), {"label": fact.get("label", "")})
        for fact in inspection.get("facts", [])
    ]
    findings.extend(
        Finding("warning", str(warning), {})
        for warning in inspection.get("warnings", [])
    )
    return findings


def _workspace_connector(context: ConnectorContext) -> list[Finding]:
    from .workspace import inspect_local_indicator

    if context.query_type == "cve":
        return []
    local = inspect_local_indicator(
        context.database,
        value=context.query_value,
        investigation_id=context.investigation_id,
    )["local"]
    findings: list[Finding] = []
    for entity in local["entities"]:
        findings.append(
            Finding(
                "entity",
                entity["name"],
                {
                    "id": entity["id"],
                    "entity_type": entity["entity_type"],
                    "identifier": entity["identifier"],
                    "verification_status": entity["verification_status"],
                },
            )
        )
    for record in local["evidence"]:
        findings.append(
            Finding(
                "evidence",
                record["title"],
                {
                    "id": record["id"],
                    "investigation_id": record["investigation_id"],
                    "sha256": record["sha256"],
                    "integrity_status": record["integrity_status"],
                },
            )
        )
    for analysis in local["file_analyses"]:
        findings.append(
            Finding(
                "file-analysis",
                analysis["file_name"],
                {"id": analysis["id"], "format": analysis["format"], "sha256": analysis["sha256"]},
            )
        )
    indicator = local["indicator"]
    if indicator is not None:
        findings.append(
            Finding(
                "indicator",
                indicator["value"],
                {
                    "type": indicator["type"],
                    "origin_count": indicator.get("origin_count", 0),
                    "verification_status": indicator.get("verification_status", ""),
                },
            )
        )
    for item in local["cooccurring"]:
        findings.append(
            Finding("co-occurrence", item["value"], {"type": item["type"], "count": item["count"]})
        )
    for item in local["lookalikes"].get("items", []):
        findings.append(
            Finding(
                "lookalike",
                item.get("value", ""),
                {key: value for key, value in item.items() if key != "value"},
            )
        )
    return findings


register_connector(
    Connector(
        connector_id="local-structure",
        name="Structural facts",
        description="Syntax, canonical form and structural facts of the artifact; nothing leaves the machine.",
        accepts=CORE_ARTIFACT_TYPES,
        run=_structure_connector,
    )
)
register_connector(
    Connector(
        connector_id="local-workspace",
        name="Local workspace",
        description="Exact matches in local entities, evidence, file analyses and indicator index.",
        accepts=tuple(item for item in CORE_ARTIFACT_TYPES if item != "cve"),
        run=_workspace_connector,
    )
)

# Public network connectors register themselves on import. Imported last so
# the registry and Finding types above are fully defined.
from .modules import intel_connectors as _intel_connectors  # noqa: E402,F401
from .modules import intel_target_connectors as _intel_target_connectors  # noqa: E402,F401
from .modules import intel_open_connectors as _intel_open_connectors  # noqa: E402,F401
from .modules import intel_keyed_connectors as _intel_keyed_connectors  # noqa: E402,F401
from .modules import intel_org_connectors as _intel_org_connectors  # noqa: E402,F401
from .modules import intel_account_connectors as _intel_account_connectors  # noqa: E402,F401
from .modules import intel_posture_connectors as _intel_posture_connectors  # noqa: E402,F401
from .modules import intel_web_surface as _intel_web_surface  # noqa: E402,F401
from .modules import intel_research_connectors as _intel_research_connectors  # noqa: E402,F401
from .modules import intel_host_connectors as _intel_host_connectors  # noqa: E402,F401
from .modules import intel_ip_connectors as _intel_ip_connectors  # noqa: E402,F401
from .modules import intel_list_connectors as _intel_list_connectors  # noqa: E402,F401
from .modules import intel_ransomware_connectors as _intel_ransomware_connectors  # noqa: E402,F401
from . import cti_platforms as _cti_platforms  # noqa: E402,F401
from .modules import typosquat as _typosquat  # noqa: E402,F401
from .modules import intel_br_connectors as _intel_br_connectors  # noqa: E402,F401
from .sniper import connectors_open as _sniper_open  # noqa: E402,F401
from .sniper import connectors_keyed as _sniper_keyed  # noqa: E402,F401
from .sniper import connectors_cli as _sniper_cli  # noqa: E402,F401
from .modules import osint_connectors as _osint_connectors  # noqa: E402,F401
