"""Loopback-only HTTP API and web interface for the GARBAGE workspace."""

from __future__ import annotations

import base64
import binascii
import dataclasses
import functools
import hashlib
import importlib
import inspect
import json
import re
import sqlite3
import sys
import tempfile
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__
from .boards import get_board, save_board
from .db import _connection, module_enabled, record_activity, require_module
from .entities import (
    create_entity,
    create_relationship,
    delete_entity,
    delete_relationship,
    get_entity,
    graph_path,
    graph_payload,
    link_entity_to_investigation,
    list_entities,
    list_relationships,
    relationship_types,
    unlink_entity_from_investigation,
    update_entity,
    update_relationship,
)
from .errors import (
    AppError,
    ConflictError,
    ModuleDisabledError,
    NotFoundError,
    PayloadTooLargeError,
    ValidationError,
)
from .evidence import (
    MAX_EVIDENCE_BODY_BYTES,
    MAX_EVIDENCE_BYTES,
    add_evidence,
    delete_evidence,
    get_evidence,
    list_evidence,
    read_evidence_file,
    verify_evidence,
)
from .analytics import workspace_analytics
from .cti_export import build_ioc_csv, build_misp, build_stix
from .modules import actors, attack, email_analysis, live_check
from .geoint import geo_points
from .net import NetworkError
from .redaction import mask_secrets, sanitize_log
from .modules import sigma, taxii
from . import assistant, cases, cti_platforms, custody, monitoring, offline_guard, plugins
from .report_sections import parse_sections
from .validation import parse_integer, require_string
from .graph_io import import_graph
from .graph_add import add_to_graph
from .auto_pivot import expand as auto_pivot
from .resolution import dismiss_pair, entity_aliases, find_candidates, merge_entities
from .transforms import entity_history, list_transforms, run_transforms
from .intel_keys import delete_key, list_keys, set_key
from . import osint_investigation as osint
from . import person_registry as registry
from .osint_targets import detect_target as osint_detect_target
from .sniper import engine as sniper
from .sniper import report as sniper_report
from .intel import (
    cancel_run,
    detect_artifact,
    get_run,
    set_connector_enabled,
    list_connectors,
    list_runs,
    promote_results,
    record_run_observation,
    recover_interrupted_runs,
    run_query,
)
from . import ai_agent, compare, deletion_audit, geoint, preservation, schema_audit
# Git surface (ETAPA 002/T008): additive, read-only and offline. These modules
# only inspect data supplied in the request; no path is opened and nothing is
# written to the workspace database.
from .git_compare import compare_git_sources, correlate_git_records, detect_git_changes
from .git_integrity import validate_git, verify_git_integrity
from .git_inventory import (
    classify_git,
    index_git,
    inventory_git,
    query_git_index,
)
from .git_model import (
    GitLimitError,
    ValidationError as GitValidationError,
    check_limits,
)
from .git_reporting import (
    explain_git,
    export_git,
    git_report_sections,
    track_git,
)
# Series surface (ETAPA 003/T011): additive, read-only and offline. These
# verbs only inspect data supplied in the request; no path is opened, no case
# or schema is written and no work is scheduled.
from .series_catalog import inventory_series
from .series_classifier import classify_series
from .series_common import (
    SeriesLimitError,
    ValidationError as SeriesValidationError,
    coerce_events,
    series_id,
)
from .series_explain import explain_series
from .series_export import exportar_result
from .series_index import build_series_index, query_series_index
from .series_integrity import seal_series, series_digest, verify_series_seal
from .series_report import render_series_report, series_report_sections
from .series_validation import validate_series
from .parser_cache import CacheKey, ParserCache
from .modules.cisa_kev import CisaKevError, list_cached, refresh_cisa_kev
from .modules.file_intel import (
    MAX_FILE_BYTES,
    analyze_file,
    get_file_analysis,
    list_file_analyses,
    similar_file_analyses,
)
from .modules.yara_rules import (
    check_source,
    create_ruleset,
    delete_ruleset,
    get_ruleset,
    list_rulesets,
    test_source,
    update_ruleset,
)
from .reporting import (
    render_csv_report,
    render_html_report,
    render_json_report,
    render_markdown_report,
)
from .sources import (
    create_source,
    delete_source,
    get_source,
    link_source_to_entity,
    link_source_to_investigation,
    list_sources,
    unlink_source_from_entity,
    unlink_source_from_investigation,
    update_source,
)
from .store import (
    add_observation,
    build_report,
    build_timeline,
    create_investigation,
    delete_investigation,
    get_investigation,
    list_investigations,
    set_investigation_status,
    update_investigation,
)
from .workspace import (
    case_coverage,
    get_settings,
    global_search,
    inspect_local_indicator,
    list_activities,
    list_modules,
    overview,
    set_indicator_assessment,
    set_module_state,
    system_info,
    triage_indicators,
    unified_indicators,
    update_settings,
)


MAX_BODY_BYTES = 1024 * 1024
MAX_FILE_BODY_BYTES = 6 * 1024 * 1024
# Limites aplicados antes de qualquer listagem chegar ao banco de dados.
MAX_LIST_LIMIT = 1000
MAX_LIST_OFFSET = 1_000_000
MAX_QUERY_TEXT_CHARS = 4096
_ERROR_CODES = {
    400: "VALIDATION_ERROR",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    409: "CONFLICT",
    413: "PAYLOAD_TOO_LARGE",
    415: "UNSUPPORTED_MEDIA_TYPE",
    429: "RATE_LIMITED",
    500: "INTERNAL_ERROR",
    502: "UPSTREAM_ERROR",
}
_ID_PATTERN = r"([0-9a-fA-F-]{36})"
_CACHE_ID_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_STATIC_FILES = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "views.js": "text/javascript; charset=utf-8",
    "views-intel.js": "text/javascript; charset=utf-8",
    "views-system.js": "text/javascript; charset=utf-8",
    "views-file.js": "text/javascript; charset=utf-8",
    "street-map.js": "text/javascript; charset=utf-8",
    "assistant.js": "text/javascript; charset=utf-8",
    "views-multisearch.js": "text/javascript; charset=utf-8",
    "views-yara.js": "text/javascript; charset=utf-8",
    "charts.js": "text/javascript; charset=utf-8",
    "graph-layouts.js": "text/javascript; charset=utf-8",
    "graph-views.js": "text/javascript; charset=utf-8",
    "views-analytics.js": "text/javascript; charset=utf-8",
    "views-attack.js": "text/javascript; charset=utf-8",
    "views-transforms.js": "text/javascript; charset=utf-8",
    "views-ai.js": "text/javascript; charset=utf-8",
    "views-compare.js": "text/javascript; charset=utf-8",
    "views-ops.js": "text/javascript; charset=utf-8",
    "graph-tools.js": "text/javascript; charset=utf-8",
    "image-hash.js": "text/javascript; charset=utf-8",
    "tools.js": "text/javascript; charset=utf-8",
    "a11y.js": "text/javascript; charset=utf-8",
    "hexview.js": "text/javascript; charset=utf-8",
    "i18n.js": "text/javascript; charset=utf-8",
    "forms.js": "text/javascript; charset=utf-8",
    "keyboard.js": "text/javascript; charset=utf-8",
    "views-utilities.js": "text/javascript; charset=utf-8",
    "views-w3-forensics.js": "text/javascript; charset=utf-8",
    "views-w3-artifacts.js": "text/javascript; charset=utf-8",
    "views-w3-infra.js": "text/javascript; charset=utf-8",
    "views-w3-attack.js": "text/javascript; charset=utf-8",
    "views-w3-response.js": "text/javascript; charset=utf-8",
    "world.json": "application/json; charset=utf-8",
    "views-geoint.js": "text/javascript; charset=utf-8",
    "views-feeds.js": "text/javascript; charset=utf-8",
    "views-actors.js": "text/javascript; charset=utf-8",
    "views-monitors.js": "text/javascript; charset=utf-8",
    "views-sniper.js": "text/javascript; charset=utf-8",
    "views-osint.js": "text/javascript; charset=utf-8",
    # Catálogo de funções (2.947 candidatas + 152 OSINT + 287 fontes), servido
    # pelas rotas /api/catalog/* somente leitura.
    "views-catalog.js": "text/javascript; charset=utf-8",
    # ETAPA 002/T009: Git screen, served only after the module guard passes in
    # the client. The route surface itself is read-only.
    "views-git.js": "text/javascript; charset=utf-8",
    # ETAPA 003/T011: series screen, driven by the read-only /api/series/*
    # routes below. No new stylesheet is needed.
    "views-series.js": "text/javascript; charset=utf-8",
    # ETAPA 004/T007: CTI bundle screen, driven only by the read-only
    # /api/cti-bundle/* routes below.
    "views-cti-bundle.js": "text/javascript; charset=utf-8",
    "views-nmap.js": "text/javascript; charset=utf-8",
    # Backlog stages 006+: shared screen factory and one screen per domain.
    "views-offline-domain.js": "text/javascript; charset=utf-8",
    "views-endpoint.js": "text/javascript; charset=utf-8",
    # Backlog stage 007: database schema and grants audit over /api/db-audit/*.
    "views-db-audit.js": "text/javascript; charset=utf-8",
    # Backlog stage 008: firmware partitions and strings over /api/firmware/*.
    "views-firmware.js": "text/javascript; charset=utf-8",
    "board.js": "text/javascript; charset=utf-8",
    "graph.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "a11y.css": "text/css; charset=utf-8",
    "responsive.css": "text/css; charset=utf-8",
    "print.css": "text/css; charset=utf-8",
    # Carregado dinamicamente por web/hexview.js (ensureStyles).
    "hexview.css": "text/css; charset=utf-8",
    "favicon.svg": "image/svg+xml",
    "waves-light.svg": "image/svg+xml",
    "waves-dark.svg": "image/svg+xml",
    "favicon.png": "image/png",
    "logo-mark.png": "image/png",
    "logo-line.png": "image/png",
    "report.js": "text/javascript; charset=utf-8",
}


def _read_web_asset(filename: str) -> bytes:
    executable = Path(sys.argv[0])
    if zipfile.is_zipfile(executable):
        with zipfile.ZipFile(executable) as archive:
            return archive.read(f"web/{filename}")
    return (_WEB_DIR / filename).read_bytes()


def _query_text(
    query: dict[str, list[str]], key: str, default: str = ""
) -> str:
    values = query.get(key)
    if not values:
        return default
    value = values[0]
    if len(value) > MAX_QUERY_TEXT_CHARS:
        raise ValidationError(
            f"{key} must be at most {MAX_QUERY_TEXT_CHARS} characters"
        )
    return value


def _query_int(
    query: dict[str, list[str]],
    key: str,
    default: int,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    raw = _query_text(query, key, "").strip()
    if not raw:
        # Defaults come from the route itself and are always trusted.
        return default
    if key == "limit":
        minimum = 1 if minimum is None else minimum
        maximum = MAX_LIST_LIMIT if maximum is None else min(maximum, MAX_LIST_LIMIT)
    elif key == "offset":
        minimum = 0 if minimum is None else minimum
        maximum = MAX_LIST_OFFSET if maximum is None else min(maximum, MAX_LIST_OFFSET)
    return parse_integer(raw, key, minimum=minimum, maximum=maximum)


def _query_bool(query: dict[str, list[str]], key: str) -> bool:
    return _query_text(query, key, "").strip().lower() in {"true", "1", "yes"}


def _reject_unknown_fields(
    payload: dict[str, object],
    allowed: set[str] | tuple[str, ...] | frozenset[str],
    label: str = "fields",
) -> None:
    """Uniform rejection of unexpected JSON fields on every write route."""
    unknown = set(payload) - set(allowed)
    if unknown:
        raise ValidationError(
            f"unsupported {label}: {', '.join(sorted(str(name) for name in unknown))}"
        )


def _page_items(payload: object, query: dict[str, list[str]]) -> object:
    """Aplica ``limit``/``offset`` a listagens que ainda não eram paginadas.

    Sem os parâmetros a resposta permanece idêntica à anterior; com eles,
    apenas a coleção é recortada (contadores e metadados são preservados).
    """
    if not (_query_text(query, "limit", "") or _query_text(query, "offset", "")):
        return payload
    limit = _query_int(query, "limit", MAX_LIST_LIMIT)
    offset = _query_int(query, "offset", 0)
    if isinstance(payload, list):
        return payload[offset : offset + limit]
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        paged = dict(payload)
        paged["items"] = payload["items"][offset : offset + limit]
        return paged
    return payload


def _reject_json_constant(value: str) -> None:
    raise ValidationError(f"Request body must not contain {value}")


def _diagnostic_payload(report: dict[str, Any]) -> dict[str, Any]:
    """Remove o caminho do banco local dos relatórios enviados à interface."""
    return {key: value for key, value in report.items() if key != "database"}


def _create_parser_cache(database: str | Path) -> ParserCache:
    """Cache de parser local ao lado do banco, nunca em um diretório compartilhado."""
    if str(database) in {"", ":memory:"}:
        directory = Path(tempfile.gettempdir()) / "garbage-intel-parser-cache-api"
    else:
        directory = Path(database).parent / "garbage-intel-parser-cache"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return ParserCache(directory)


def _parser_cache_for(handler: "RequestHandler") -> ParserCache:
    cache = getattr(handler, "parser_cache", None)
    if cache is None:
        cache = _create_parser_cache(getattr(handler, "database_path", ":memory:"))
        handler.parser_cache = cache
    return cache


def _attachment_disposition(filename: str, *, inline: bool = False) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", filename).strip("-") or "garbage-export"
    mode = "inline" if inline else "attachment"
    return f'{mode}; filename="{safe}"'


def _report_filename(investigation_name: str, suffix: str) -> str:
    slug = (
        re.sub(r"[^A-Za-z0-9._-]+", "-", investigation_name).strip("-")[:60]
        or "investigation"
    )
    return f"{slug}-report.{suffix}"


# --- Git read-only HTTP surface (ETAPA 002/T008) ---------------------------
# The Git verbs are pure functions over analyst-supplied data. Nothing here
# opens a filesystem path, writes to the database, schedules work or contacts
# the network. Byte payloads cross the JSON boundary as strict base64 text and
# are decoded into bytes only in memory, where the shared Git limits apply.

_GIT_MODULE_ID = "file-intelligence"
_GIT_SOURCE_FIELDS = frozenset({"objects", "refs", "packed_refs", "packs"})
_GIT_COMPARE_MODES = frozenset({"diff", "changes", "correlate"})
_GIT_EXPORT_FORMATS = frozenset({"json", "jsonl", "csv", "markdown", "html"})
_GIT_INDEX_QUERY_FIELDS = frozenset({"key", "oid", "ref", "category", "source"})
_GIT_ALGORITHMS = frozenset({"sha1", "sha256"})
_GIT_MAX_KEY_CHARS = 240
_GIT_MAX_TEXT_CHARS = 4096
_GIT_MAX_PACKED_REFS_CHARS = MAX_BODY_BYTES
_GIT_MAX_NOTES = 100
_GIT_MAX_SNAPSHOTS = 50


def _git_endpoint(handler):
    """Use the repository's standard error codes on the whole Git surface.

    Core Git modules raise their own ``ValidationError`` (code
    ``GIT_VALIDATION_ERROR``) and ``GitLimitError`` (code
    ``GIT_LIMIT_EXCEEDED``). At the HTTP boundary malformed requests become
    the standard ``VALIDATION_ERROR`` and oversized sources become the
    standard 413 ``PAYLOAD_TOO_LARGE``, exactly like the ordinary body cap.
    Disabled modules keep their existing ``MODULE_DISABLED`` path.
    """

    @functools.wraps(handler)
    def wrapped(self, match, query, payload):
        try:
            return handler(self, match, query, payload)
        except GitLimitError as error:
            raise PayloadTooLargeError(
                str(error), field=error.detail or None, detail=error.kind
            ) from error
        except GitValidationError as error:
            raise ValidationError(
                str(error), field=error.field, detail=error.detail
            ) from error

    return wrapped


def _git_int(
    payload: dict[str, object], key: str, default: int, low: int, high: int
) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{key} must be an integer between {low} and {high}")
    if not low <= value <= high:
        raise ValidationError(f"{key} must be an integer between {low} and {high}")
    return value


def _git_bool(payload: dict[str, object], key: str, default: bool = False) -> bool:
    value = payload.get(key, default)
    if not isinstance(value, bool):
        raise ValidationError(f"{key} must be a boolean")
    return value


def _git_text(value: object, label: str, limit: int = _GIT_MAX_TEXT_CHARS) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    if not value:
        raise ValidationError(f"{label} must not be empty")
    if len(value) > limit:
        raise ValidationError(f"{label} must be at most {limit} characters")
    return value


def _git_bytes_map(value: object, label: str) -> dict[str, bytes]:
    """Decode a strict-base64 object/pack map without touching the filesystem."""
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be a JSON object")
    decoded: dict[str, bytes] = {}
    for key, item in value.items():
        name = _git_text(key, f"{label} key")
        raw = _git_text(item, f"{label}[{name}]", MAX_BODY_BYTES)
        try:
            decoded[name] = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValidationError(f"{label}[{name}] must be strict base64") from exc
    return decoded


def _git_source(value: object, label: str = "source") -> dict[str, object]:
    """Validate one in-memory Git source carried by an HTTP request.

    ``root`` is deliberately not accepted: HTTP callers cannot ask the server
    to open a path, even though the offline core accepts paths from local
    callers. Every field is checked here before the bounded core coercion.
    """
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be a JSON object")
    _reject_unknown_fields(value, _GIT_SOURCE_FIELDS, f"{label} fields")

    refs = value.get("refs", {})
    if not isinstance(refs, dict):
        raise ValidationError(f"{label}.refs must be a JSON object")
    clean_refs: dict[str, str] = {}
    for name, target in refs.items():
        clean_refs[_git_text(name, f"{label}.refs key")] = _git_text(
            target, f"{label}.refs[{name}]"
        )

    packed_refs = value.get("packed_refs")
    if packed_refs is not None:
        packed_refs = _git_text(
            packed_refs, f"{label}.packed_refs", _GIT_MAX_PACKED_REFS_CHARS
        )

    source = {
        "objects": _git_bytes_map(value.get("objects", {}), f"{label}.objects"),
        "refs": clean_refs,
        "packed_refs": packed_refs,
        "packs": _git_bytes_map(value.get("packs", {}), f"{label}.packs"),
    }
    # Apply the shared Git ceilings at the boundary, before any verb-specific
    # handling. Otherwise tolerant verbs would silently accept an oversized
    # source while strict ones raised, giving the nine routes different codes.
    check_limits(source)
    return source


def _git_choice(value: object, label: str, allowed: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ValidationError(
            f"{label} must be one of: {', '.join(sorted(allowed))}"
        )
    return value


def _git_string_list(value: object, label: str, limit: int) -> list[str]:
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list of strings")
    if len(value) > limit:
        raise ValidationError(f"{label} must contain at most {limit} items")
    return [_git_text(item, f"{label}[{index}]") for index, item in enumerate(value)]


def _git_one_of(payload: dict[str, object], names: tuple[str, ...]) -> str:
    present = [name for name in names if name in payload]
    if len(present) != 1:
        raise ValidationError(f"exactly one of {', '.join(names)} is required")
    return present[0]


# --- Series read-only HTTP surface (ETAPA 003/T011) ------------------------
# The nine verbs below are pure functions of the JSON body: they never open a
# caller-supplied path, write to the case database, change the schema, schedule
# work or contact the network. ``events`` is the documented field; ``source``
# is accepted as its alias (the offline modules call the same input "source",
# and the web screen sends that spelling). Exactly one of them is required.
# Every field is validated at this boundary before a core verb is called.

_SERIES_MODULE_ID = "analytics"
_SERIES_EVENT_KEYS = ("events", "source")
_SERIES_EXPORT_FORMATS = frozenset({"json", "csv", "markdown", "md"})
_SERIES_REPORT_FORMATS = frozenset({"json", "csv", "markdown"})
_SERIES_REPORT_SECTIONS = frozenset(
    {"inventory", "validation", "classification", "explanation", "integrity"}
)
_SERIES_INTEGRITY_MODES = frozenset({"digest", "seal", "verify"})
_SERIES_SCHEMA_FIELDS = frozenset(
    {"required", "allowed", "timestamp_fields", "id_fields"}
)
_SERIES_INDEX_QUERY_FIELDS = frozenset(
    {"signature", "provenance", "since", "until", "limit"}
)
_SERIES_WATCH_STATE_FIELDS = frozenset({"series", "head", "name"})
_SERIES_MAX_TEXT_CHARS = MAX_BODY_BYTES
_SERIES_MAX_FIELD_CHARS = 240
_SERIES_MAX_ITEMS = 500
_SERIES_MAX_COLUMNS = 64


def _series_endpoint(handler):
    """Use the standard error codes on the whole series surface.

    The core modules raise their own ``ValidationError`` (pinned to the shared
    class, code ``VALIDATION_ERROR``) and ``SeriesLimitError`` (code
    ``SERIES_LIMIT_EXCEEDED``). At the HTTP boundary malformed requests keep
    the standard 400 ``VALIDATION_ERROR`` and oversized sources become the
    standard 413 ``PAYLOAD_TOO_LARGE``, exactly like the ordinary body cap.
    A disabled analytics module keeps the existing ``MODULE_DISABLED`` path.
    """

    @functools.wraps(handler)
    def wrapped(self, match, query, payload):
        try:
            return handler(self, match, query, payload)
        except SeriesLimitError as error:
            raise PayloadTooLargeError(
                str(error),
                field=getattr(error, "field", None),
                detail=getattr(error, "kind", None),
            ) from error
        except PayloadTooLargeError as error:
            # A strict core verb may raise the shared oversize error directly;
            # keep its 413 instead of downgrading it to a validation error.
            raise PayloadTooLargeError(
                str(error),
                field=getattr(error, "field", None),
                detail=getattr(error, "detail", None),
            ) from error
        except SeriesValidationError as error:
            raise ValidationError(
                str(error),
                field=getattr(error, "field", None),
                detail=getattr(error, "detail", None),
            ) from error

    return wrapped


def _series_int(
    payload: dict[str, object], key: str, default: int, low: int, high: int
) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{key} must be an integer between {low} and {high}")
    if not low <= value <= high:
        raise ValidationError(f"{key} must be an integer between {low} and {high}")
    return value


def _series_number(
    payload: dict[str, object], key: str, default: float, low: float, high: float
) -> float:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{key} must be a number between {low} and {high}")
    number = float(value)
    if not low <= number <= high or number != number or number in (float("inf"), float("-inf")):
        raise ValidationError(f"{key} must be a number between {low} and {high}")
    return number


def _series_bool(payload: dict[str, object], key: str, default: bool = False) -> bool:
    value = payload.get(key, default)
    if not isinstance(value, bool):
        raise ValidationError(f"{key} must be a boolean")
    return value


def _series_text(value: object, label: str, limit: int = _SERIES_MAX_FIELD_CHARS) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    if not value:
        raise ValidationError(f"{label} must not be empty")
    if len(value) > limit:
        raise ValidationError(f"{label} must be at most {limit} characters")
    return value


def _series_choice(value: object, label: str, allowed: frozenset[str]) -> str:
    if not isinstance(value, str) or value.strip().casefold() not in allowed:
        raise ValidationError(f"{label} must be one of: {', '.join(sorted(allowed))}")
    return value.strip().casefold()


def _series_string_list(
    value: object, label: str, limit: int = _SERIES_MAX_ITEMS
) -> list[str]:
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list of strings")
    if len(value) > limit:
        raise ValidationError(f"{label} must contain at most {limit} items")
    return [
        _series_text(item, f"{label}[{index}]", _SERIES_MAX_FIELD_CHARS)
        for index, item in enumerate(value)
    ]


def _series_one_of(payload: dict[str, object], names: tuple[str, ...], label: str) -> str:
    present = [name for name in names if name in payload]
    if len(present) != 1:
        raise ValidationError(f"exactly one of {', '.join(names)} is required for {label}")
    return present[0]


def _series_source(payload: dict[str, object]) -> object:
    """Validate the event container carried by a series request."""
    field = _series_one_of(payload, _SERIES_EVENT_KEYS, "events")
    value = payload[field]
    if isinstance(value, (list, dict)):
        return value
    if isinstance(value, str):
        return _series_text(value, field, _SERIES_MAX_TEXT_CHARS)
    raise ValidationError(f"{field} must be a list, a JSON object or JSON text")


def _series_jsonable(result: object) -> object:
    """Project a core verb result onto plain JSON values."""
    if hasattr(result, "as_dict"):
        return result.as_dict()
    if result is None or isinstance(result, (dict, list, str, int, float, bool)):
        return result
    raise ValidationError("series verb returned an unsupported result type")


def _series_content(value: object) -> str:
    """Rendered exports and reports cross JSON as text, never as raw bytes."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, str):
        return value
    raise ValidationError("series renderer returned an unsupported content type")


# --- CTI bundle read-only HTTP surface (ETAPA 004/T007) --------------------
# The nine verbs below are pure functions of the JSON body: they open no
# caller-supplied path, write no case/schema state, schedule no work, contact
# no network and change no module state. The core CTI modules are authored in
# parallel with this wiring, so they are imported lazily and called only with
# keyword arguments; this keeps the route registry importable while those
# modules are still being written and lets each verb adopt their final
# signatures without touching the HTTP layer again.

_CTI_MODULE_ID = "cti-exchange"
_CTI_BUNDLE_KEYS = ("bundle", "source", "objects")
_CTI_COMPARE_MODES = frozenset({"diff", "changes", "correlate"})
_CTI_EXPORT_FORMATS = frozenset({"json", "jsonl", "csv", "markdown", "md", "stix"})
_CTI_REPORT_FORMATS = frozenset({"json", "csv", "markdown"})
_CTI_REPORT_SECTIONS = frozenset(
    {
        "summary", "inventory", "classification", "index", "validation",
        "integrity", "correlation", "explanation", "methodology", "limitations",
    }
)
_CTI_INDEX_QUERY_FIELDS = frozenset(
    {
        "object_id", "stable_id", "type", "family", "source", "field",
        "value", "reason_code", "provenance", "since", "until", "limit",
    }
)
_CTI_MAX_TEXT_CHARS = MAX_BODY_BYTES
_CTI_MAX_FIELD_CHARS = 240
_CTI_MAX_ITEMS = 500
_CTI_MAX_OBJECTS = 20_000
_CTI_MAX_SNAPSHOTS = 50
_CTI_MAX_NOTES = 100
_CTI_MAX_NESTING = 32
_CTI_PEOPLE_FIELDS = frozenset(
    {
        "people", "person", "persons", "username", "user", "author",
        "creator", "owner", "employee", "full_name", "email_address",
    }
)
# Person-field aliases mirror the offline CTI modules' person-key filter: a
# separator, camelCase or a longer identifier must not smuggle a people field
# past the HTTP boundary. These are key *names* only; values stay opaque.
_CTI_PERSON_MARKERS = (
    "username", "user_id", "full_name", "first_name", "last_name", "email",
    "phone", "mobile", "password", "passport", "credential", "ssn",
    "birthdate", "contact_information", "contact_info", "account_login",
    "national_id", "social_security", "surname", "given_name", "login",
)
_CTI_PERSON_KEYS = frozenset(
    {
        "person", "people", "persons", "user", "username", "author",
        "creator", "owner", "employee", "full_name", "email_address",
        "updater", "account", "individual", "profile", "committer",
    }
)
_CTI_KEY_SEPARATOR_RE = re.compile(r"[^a-z0-9]+")


def _cti_endpoint(handler):
    """Use the standard error codes on the whole CTI bundle surface.

    Core CTI modules define their own ``ValidationError`` and
    ``CtiLimitError``. At the HTTP boundary malformed requests keep the
    standard 400 ``VALIDATION_ERROR`` and oversized sources become the
    standard 413 ``PAYLOAD_TOO_LARGE``, exactly like the ordinary body cap.
    A disabled CTI module keeps the existing ``MODULE_DISABLED`` path.
    """

    @functools.wraps(handler)
    def wrapped(self, match, query, payload):
        try:
            return handler(self, match, query, payload)
        except AppError as error:
            # The shared errors already carry the standard HTTP code and
            # envelope; ModuleDisabledError keeps its existing 409 path.
            raise
        except Exception as error:
            module_name = getattr(type(error), "__module__", "") or ""
            if type(error).__name__ in {
                "CtiLimitError", "BundleLimitError", "LimitExceeded", "LimitError",
            } or (
                hasattr(error, "limit")
                and hasattr(error, "kind")
                and isinstance(getattr(error, "limit", None), int)
            ):
                raise PayloadTooLargeError(
                    str(error),
                    field=getattr(error, "field", None),
                    detail=getattr(error, "kind", None),
                ) from error
            if type(error).__name__ == "ValidationError" or (
                isinstance(error, (TypeError, ValueError))
                and ("cti_bundle" in module_name or hasattr(error, "field"))
            ):
                raise ValidationError(
                    str(error),
                    field=getattr(error, "field", None),
                    detail=getattr(error, "detail", None),
                ) from error
            raise

    return wrapped


def _cti_core(module: str, *names: str):
    """Lazy import of the parallel CTI modules with graceful fallbacks."""
    try:
        source = importlib.import_module(f".{module}", __package__)
    except ImportError as error:
        raise ValidationError(f"CTI module {module} is unavailable") from error
    resolved = []
    for name in names:
        function = getattr(source, name, None)
        if function is None:
            for candidate in dir(source):
                if candidate.casefold() == name.casefold():
                    function = getattr(source, candidate)
                    break
        resolved.append(function)
    return resolved


def _cti_int(
    payload: dict[str, object], key: str, default: int, low: int, high: int
) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{key} must be an integer between {low} and {high}")
    if not low <= value <= high:
        raise ValidationError(f"{key} must be an integer between {low} and {high}")
    return value


def _cti_bool(payload: dict[str, object], key: str, default: bool = False) -> bool:
    value = payload.get(key, default)
    if not isinstance(value, bool):
        raise ValidationError(f"{key} must be a boolean")
    return value


def _cti_text(value: object, label: str, limit: int = _CTI_MAX_FIELD_CHARS) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    if not value:
        raise ValidationError(f"{label} must not be empty")
    if len(value) > limit:
        raise ValidationError(f"{label} must be at most {limit} characters")
    return value


def _cti_choice(value: object, label: str, allowed: frozenset[str]) -> str:
    if not isinstance(value, str) or value.strip().casefold() not in allowed:
        raise ValidationError(f"{label} must be one of: {', '.join(sorted(allowed))}")
    return value.strip().casefold()


def _cti_string_list(
    value: object, label: str, limit: int = _CTI_MAX_ITEMS
) -> list[str]:
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list of strings")
    if len(value) > limit:
        raise ValidationError(f"{label} must contain at most {limit} items")
    return [
        _cti_text(item, f"{label}[{index}]", _CTI_MAX_FIELD_CHARS)
        for index, item in enumerate(value)
    ]


def _cti_one_of(payload: dict[str, object], names: tuple[str, ...], label: str) -> str:
    present = [name for name in names if name in payload]
    if len(present) != 1:
        raise ValidationError(f"exactly one of {', '.join(names)} is required for {label}")
    return present[0]


def _cti_is_people_key(key: object) -> bool:
    """Detect a person/account field name, including separator aliases."""
    if not isinstance(key, str):
        return False
    text = key.strip().casefold()
    if text in _CTI_PEOPLE_FIELDS:
        return True
    compact = _CTI_KEY_SEPARATOR_RE.sub("", text)
    tokens = tuple(token for token in _CTI_KEY_SEPARATOR_RE.split(text) if token)
    candidates = {compact, *tokens}
    for marker in (*_CTI_PERSON_MARKERS, *_CTI_PERSON_KEYS):
        needle = _CTI_KEY_SEPARATOR_RE.sub("", marker)
        if any(needle in candidate for candidate in candidates):
            return True
    return False


def _cti_check_fields(value: object, label: str, depth: int = 0) -> None:
    """Reject people fields at every nesting level, with a bounded depth."""
    if depth > _CTI_MAX_NESTING:
        raise ValidationError(f"{label} nesting exceeds {_CTI_MAX_NESTING} levels")
    if isinstance(value, dict):
        people = sorted({str(key) for key in value if _cti_is_people_key(key)})
        if people:
            raise ValidationError(f"unsupported {label} fields: {', '.join(people)}")
        for item in value.values():
            _cti_check_fields(item, label, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _cti_check_fields(item, label, depth + 1)


def _cti_bundle_value(value: object, label: str = "bundle") -> object:
    """Validate one in-memory CTI bundle without ever resolving a path.

    JSON text is parsed here into a plain object before the offline core sees
    it, so a caller can never smuggle a filesystem path through the core's
    local-caller path support. Known people fields are rejected at every
    nesting level, and both the object count and the encoded size are bounded
    for dictionary and list-shaped bundles alike.
    """
    if isinstance(value, (dict, list)):
        parsed: object = value
    elif isinstance(value, str):
        text = _cti_text(value, label, _CTI_MAX_TEXT_CHARS)
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError, RecursionError) as error:
            raise ValidationError(f"{label} must be JSON text") from error
        if not isinstance(parsed, (dict, list)):
            raise ValidationError(f"{label} must decode to a JSON object or list")
    else:
        raise ValidationError(f"{label} must be a list, a JSON object or JSON text")

    # Fail fast on size before walking the whole structure.
    if isinstance(parsed, dict):
        objects = parsed.get("objects")
        if isinstance(objects, (list, dict)) and len(objects) > _CTI_MAX_OBJECTS:
            raise PayloadTooLargeError(
                f"{label} objects limit exceeded", field=label, detail="objects"
            )
    elif isinstance(parsed, list) and len(parsed) > _CTI_MAX_OBJECTS:
        raise PayloadTooLargeError(
            f"{label} objects limit exceeded", field=label, detail="objects"
        )
    try:
        encoded = json.dumps(parsed, ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValidationError(f"{label} must be JSON serializable") from error
    if len(encoded.encode("utf-8")) > MAX_BODY_BYTES:
        raise PayloadTooLargeError(
            f"{label} is too large", field=label, detail="bytes"
        )
    _cti_check_fields(parsed, label)
    return parsed


def _cti_bundle(payload: dict[str, object]) -> object:
    """Validate the analyst-supplied bundle carried by a CTI request."""
    field = _cti_one_of(payload, _CTI_BUNDLE_KEYS, "bundle")
    return _cti_bundle_value(payload[field], field)


def _cti_jsonable(result: object) -> object:
    """Project a core verb result onto plain JSON values."""
    if result is None or isinstance(result, (dict, list, str, int, float, bool)):
        return result
    if hasattr(result, "as_dict"):
        return _cti_jsonable(result.as_dict())
    if dataclasses.is_dataclass(result) and not isinstance(result, type):
        return _cti_jsonable(dataclasses.asdict(result))
    if hasattr(result, "__dict__"):
        return _cti_jsonable(dict(vars(result)))
    raise ValidationError("CTI verb returned an unsupported result type")


def _cti_content(value: object) -> str:
    """Rendered exports and reports cross JSON as text, never as raw bytes."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, str):
        return value
    raise ValidationError("CTI renderer returned an unsupported content type")


def _cti_call(function, *args, **kwargs):
    """Call a core verb with only the arguments it actually accepts.

    Some parallel modules pin explicit signatures while others accept a
    broader ``**kwargs`` contract. Filtering by the signature keeps the API
    additive and tolerant of either implementation.
    """
    if function is None:
        raise ValidationError("CTI verb is unavailable")
    try:
        signature = inspect.signature(function)
        accepts_kwargs = any(
            parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in signature.parameters.values()
        )
    except (TypeError, ValueError):
        accepts_kwargs = True
    if accepts_kwargs:
        return function(*args, **kwargs)
    accepted = {
        name: value
        for name, value in kwargs.items()
        if name in signature.parameters
    }
    return function(*args, **accepted)


def _cti_report_call(function, bundle: object, sections: object, max_items: int):
    """Call ``cti_report_sections`` in either documented argument order.

    The Git-style reporting verbs take ``sections`` first and the bundle as a
    keyword; the series-style verbs take the source first and sections as a
    keyword. Both orders appear in this codebase, so detect the first
    parameter instead of guessing.
    """
    try:
        parameters = list(inspect.signature(function).parameters)
    except (TypeError, ValueError):
        parameters = []
    if parameters and parameters[0] == "sections":
        kwargs: dict[str, object] = {"max_items": max_items}
        for name in parameters[1:]:
            if name in {"max_items", "sections", "self"}:
                continue
            kwargs[name] = bundle
            break
        return function(sections, **kwargs)
    return _cti_call(function, bundle, sections=sections, max_items=max_items)


# --- W3 consolidated HTTP surface -----------------------------------------
# Fontes: docs/W4_WIRE_07.md §3 (107 rotas canônicas), docs/W5_VERIFY_12.md
# §4 (envelope, whitelist, projeção) e os manifestos dos cinco arquivos
# web/views-w3-*.js das branches w6-ui-01..05 (936 IDs de operação).
# Toda a configuração abaixo é estática: nenhuma rota aceita nome de módulo,
# nome de função, caminho, SQL, subprocesso, rede ou bytes de evidência.

_W3_SECTIONS = frozenset(
    {
        "ops", "limits", "formats", "fixtures", "compatibility",
        "validation", "adapters", "status", "checks", "summary", "all",
    }
)
_W3_OP_PATTERN = re.compile(
    r"\A(\d{2}):([a-z][a-z0-9_-]{0,31}):([A-Za-z][A-Za-z0-9_-]{0,79})\Z"
)
# W5 §4.3: nenhuma destas chaves pode atravessar a fronteira HTTP.
_W3_DENIED_ARGS = frozenset(
    {
        "path", "directory", "base_dir", "output_dir", "root", "database",
        "file", "stream", "reader", "sink", "key", "private_key",
        "authorized", "sql", "params", "url", "uri", "registry", "endpoint",
        "executor", "clock", "now", "as_of", "query_text", "predicate_source",
        "include_raw", "include_script_text", "include_command_text",
        "include_values", "include_names", "include_empty", "filename",
        "filepath", "file_path", "folder", "workspace", "hostname", "port",
        "socket", "connection", "cursor", "command", "shell", "process",
    }
)
_W3_FORCED_FALSE = frozenset(
    {
        "include_raw", "include_script_text", "include_command_text",
        "include_values", "include_names", "include_empty", "authorized",
    }
)
# Entradas aceitas: apenas dados enviados na própria requisição e parâmetros
# numéricos/rótulos opacos. Nada aqui é resolvido para o filesystem.
_W3_ALLOWED_ARGS = frozenset(
    {
        "text", "text_a", "text_b", "json_text", "config_text", "yara_text",
        "data", "data_a", "data_b", "content", "content_base64", "bundle",
        "bundle_base64", "header_b64", "name_b64", "data_b64", "photo_b64",
        "events", "records", "items", "values", "entries", "checks",
        "manifest", "dossier", "checklist", "operations", "exercise",
        "baseline", "rule", "rules", "predicate", "backend", "profile",
        "source", "source_text", "left", "right", "a", "b", "value",
        "reference", "label", "name", "package", "service", "host", "channel",
        "provider", "unit", "version", "event_id", "serial", "kind", "type",
        "status", "mode", "plugin_id", "section", "seed", "cases", "index",
        "start", "end", "offset", "limit", "block_size", "image_size",
        "actual_bytes", "declared_bytes", "internal_bytes", "max_results",
        "max_items", "max_events", "max_entries", "max_lines", "max_keys",
        "max_ids", "max_depth", "max_chars", "max_bytes", "min_bytes",
    }
)
_W3_INT_CAPS = {
    "limit": (1, MAX_LIST_LIMIT),
    "offset": (0, MAX_LIST_OFFSET),
    "block_size": (512, 4096),
    "max_depth": (0, 12),
    "max_bytes": (0, MAX_FILE_BODY_BYTES),
    "seed": (0, 4294967295),
    "image_size": (0, 2**63 - 1),
    "actual_bytes": (0, 128 * 1024 * 1024),
    "declared_bytes": (0, 128 * 1024 * 1024),
    "internal_bytes": (0, 128 * 1024 * 1024),
}
_W3_DEFAULT_INT_CAP = (0, 100_000)
_W3_MAX_TEXT_CHARS = 262_144
_W3_MAX_STRUCTURE_ITEMS = 2_000
_W3_MAX_STRING = 240
_W3_MAX_ITEMS = 120
_W3_MAX_KEYS = 60
_W3_MAX_DEPTH = 5

# 107 tuplas estáticas (método, caminho, handler, código da área W3).
_W3_ROUTE_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("GET", "/api/w3/acquisition/catalog", "api_w3_acquisition_catalog", "01"),
    ("POST", "/api/w3/acquisition/preflight", "api_w3_acquisition_preflight", "01"),
    ("POST", "/api/w3/acquisition/inspect", "api_w3_acquisition_inspect", "01"),
    ("POST", "/api/w3/acquisition/plan", "api_w3_acquisition_plan", "01"),
    ("POST", "/api/w3/acquisition/verify", "api_w3_acquisition_verify", "01"),
    ("POST", "/api/w3/acquisition/custody", "api_w3_acquisition_custody", "01"),
    ("GET", "/api/w3/partitions/catalog", "api_w3_partitions_catalog", "02"),
    ("POST", "/api/w3/partitions/inspect", "api_w3_partitions_inspect", "02"),
    ("GET", "/api/w3/windows/catalog", "api_w3_windows_catalog", "03"),
    ("POST", "/api/w3/windows/events", "api_w3_windows_events", "03"),
    ("POST", "/api/w3/windows/artifacts", "api_w3_windows_artifacts", "03"),
    ("POST", "/api/w3/windows/registry", "api_w3_windows_registry", "03"),
    ("POST", "/api/w3/windows/system", "api_w3_windows_system", "03"),
    ("POST", "/api/w3/windows/coverage", "api_w3_windows_coverage", "03"),
    ("GET", "/api/w3/unix/catalog", "api_w3_unix_catalog", "04"),
    ("POST", "/api/w3/unix/auth", "api_w3_unix_auth", "04"),
    ("POST", "/api/w3/unix/packages", "api_w3_unix_packages", "04"),
    ("POST", "/api/w3/unix/services", "api_w3_unix_services", "04"),
    ("POST", "/api/w3/unix/network", "api_w3_unix_network", "04"),
    ("POST", "/api/w3/unix/kernel", "api_w3_unix_kernel", "04"),
    ("GET", "/api/w3/macos/catalog", "api_w3_macos_catalog", "05"),
    ("POST", "/api/w3/macos/parse", "api_w3_macos_parse", "05"),
    ("POST", "/api/w3/macos/compare", "api_w3_macos_compare", "05"),
    ("POST", "/api/w3/macos/inspect-copy", "api_w3_macos_inspect_copy", "05"),
    ("GET", "/api/w3/browser/catalog", "api_w3_browser_catalog", "06"),
    ("POST", "/api/w3/browser/parse", "api_w3_browser_parse", "06"),
    ("POST", "/api/w3/browser/compare", "api_w3_browser_compare", "06"),
    ("POST", "/api/w3/browser/inspect-copy", "api_w3_browser_inspect_copy", "06"),
    ("POST", "/api/w3/browser/bundle", "api_w3_browser_bundle", "06"),
    ("GET", "/api/w3/mobile/catalog", "api_w3_mobile_catalog", "07"),
    ("POST", "/api/w3/mobile/parse", "api_w3_mobile_parse", "07"),
    ("POST", "/api/w3/mobile/compare", "api_w3_mobile_compare", "07"),
    ("POST", "/api/w3/mobile/inspect-copy", "api_w3_mobile_inspect_copy", "07"),
    ("POST", "/api/w3/mobile/mask", "api_w3_mobile_mask", "07"),
    ("POST", "/api/w3/documents/classify", "api_w3_documents_classify", "08"),
    ("POST", "/api/w3/documents/pdf", "api_w3_documents_pdf", "08"),
    ("POST", "/api/w3/documents/ooxml", "api_w3_documents_ooxml", "08"),
    ("POST", "/api/w3/documents/odf", "api_w3_documents_odf", "08"),
    ("GET", "/api/w3/checks/catalog", "api_w3_checks_catalog", "09-12"),
    ("POST", "/api/w3/cloud/analyze", "api_w3_cloud_analyze", "09"),
    ("POST", "/api/w3/containers/analyze", "api_w3_containers_analyze", "10"),
    ("POST", "/api/w3/network/analyze", "api_w3_network_analyze", "11"),
    ("POST", "/api/w3/protocols/analyze", "api_w3_protocols_analyze", "12"),
    ("GET", "/api/w3/vuln-context/status", "api_vuln_context_status", "13"),
    ("POST", "/api/w3/vuln-context/identifiers", "api_vuln_context_identifiers", "13"),
    ("POST", "/api/w3/vuln-context/scoring", "api_vuln_context_scoring", "13"),
    ("POST", "/api/w3/vuln-context/decisions", "api_vuln_context_decisions", "13"),
    ("GET", "/api/w3/vuln-lifecycle/status", "api_vuln_lifecycle_status", "13"),
    ("POST", "/api/w3/vuln-lifecycle/imports", "api_vuln_lifecycle_imports", "13"),
    ("POST", "/api/w3/vuln-lifecycle/matching", "api_vuln_lifecycle_matching", "13"),
    ("POST", "/api/w3/vuln-lifecycle/remediation", "api_vuln_lifecycle_remediation", "13"),
    ("POST", "/api/w3/vuln-lifecycle/review", "api_vuln_lifecycle_review", "13"),
    ("GET", "/api/w3/sbom/status", "api_sbom_analysis_status", "14"),
    ("POST", "/api/w3/sbom/inventory", "api_sbom_analysis_inventory", "14"),
    ("POST", "/api/w3/sbom/licenses", "api_sbom_analysis_licenses", "14"),
    ("POST", "/api/w3/sbom/trust", "api_sbom_analysis_trust", "14"),
    ("GET", "/api/w3/supply-chain/status", "api_supply_chain_status", "14"),
    ("POST", "/api/w3/supply-chain/workflows", "api_supply_chain_workflows", "14"),
    ("POST", "/api/w3/supply-chain/manifests", "api_supply_chain_manifests", "14"),
    ("POST", "/api/w3/supply-chain/dependencies", "api_supply_chain_dependencies", "14"),
    ("POST", "/api/w3/supply-chain/notices", "api_supply_chain_notices", "14"),
    ("POST", "/api/w3/supply-chain/origins", "api_supply_chain_origins", "14"),
    ("POST", "/api/w3/supply-chain/inventories", "api_supply_chain_inventories", "14"),
    ("GET", "/api/w3/code-audit/status", "api_code_audit_status", "15"),
    ("POST", "/api/w3/code-audit/import", "api_code_audit_import", "15"),
    ("POST", "/api/w3/code-audit/baseline", "api_code_audit_baseline", "15"),
    ("POST", "/api/w3/code-audit/terraform", "api_code_audit_terraform", "15"),
    ("POST", "/api/w3/code-audit/cloud", "api_code_audit_cloud", "15"),
    ("GET", "/api/w3/iac-audit/status", "api_iac_audit_status", "15"),
    ("POST", "/api/w3/iac-audit/manifests", "api_iac_audit_manifests", "15"),
    ("POST", "/api/w3/iac-audit/dependencies", "api_iac_audit_dependencies", "15"),
    ("POST", "/api/w3/iac-audit/secrets", "api_iac_audit_secrets", "15"),
    ("POST", "/api/w3/iac-audit/review", "api_iac_audit_review", "15"),
    ("GET", "/api/w3/reverse-static/status", "api_reverse_static_status", "16"),
    ("POST", "/api/w3/reverse-static/annotations", "api_reverse_static_annotations", "16"),
    ("POST", "/api/w3/reverse-static/functions", "api_reverse_static_functions", "16"),
    ("POST", "/api/w3/reverse-static/binaries", "api_reverse_static_binaries", "16"),
    ("GET", "/api/w3/malware/catalog", "api_w3_malware_catalog", "17"),
    ("POST", "/api/w3/malware/strings", "api_w3_malware_strings", "17"),
    ("POST", "/api/w3/malware/structure", "api_w3_malware_structure", "17"),
    ("POST", "/api/w3/malware/metadata", "api_w3_malware_metadata", "17"),
    ("POST", "/api/w3/malware/signals", "api_w3_malware_signals", "17"),
    ("GET", "/api/w3/detection/catalog", "api_w3_detection_catalog", "18"),
    ("POST", "/api/w3/detection/tests", "api_w3_detection_tests", "18"),
    ("POST", "/api/w3/detection/convert", "api_w3_detection_convert", "18"),
    ("POST", "/api/w3/detection/state", "api_w3_detection_state", "18"),
    ("POST", "/api/w3/detection/content", "api_w3_detection_content", "18"),
    ("GET", "/api/w3/hunt/catalog", "api_w3_hunt_catalog", "19"),
    ("POST", "/api/w3/hunt/timeline", "api_w3_hunt_timeline", "19"),
    ("POST", "/api/w3/hunt/coverage", "api_w3_hunt_coverage", "19"),
    ("POST", "/api/w3/hunt/temporal", "api_w3_hunt_temporal", "19"),
    ("POST", "/api/w3/hunt/bench", "api_w3_hunt_bench", "19"),
    ("GET", "/api/w3/incident/catalog", "api_w3_incident_catalog", "20"),
    ("POST", "/api/w3/incident/dossier", "api_w3_incident_dossier", "20"),
    ("POST", "/api/w3/incident/checks", "api_w3_incident_checks", "20"),
    ("POST", "/api/w3/incident/ops", "api_w3_incident_ops", "20"),
    ("POST", "/api/w3/incident/closure", "api_w3_incident_closure", "20"),
    ("GET", "/api/w3/privacy/sharing-policy", "api_w3_privacy_sharing_policy", "21"),
    ("GET", "/api/w3/privacy/jurisdictions", "api_w3_privacy_jurisdictions", "21"),
    ("GET", "/api/w3/privacy/telemetry", "api_w3_privacy_telemetry", "21"),
    ("POST", "/api/w3/privacy/plugin-assess", "api_w3_privacy_plugin_assess", "21"),
    ("GET", "/api/w3/privacy/demo-dataset", "api_w3_privacy_demo_dataset", "21"),
    ("POST", "/api/w3/governance/retention-check", "api_w3_governance_retention_check", "21"),
    ("POST", "/api/w3/governance/secret-preview", "api_w3_governance_secret_preview", "21"),
    ("GET", "/api/w3/governance/vault-status", "api_w3_governance_vault_status", "21"),
    ("GET", "/api/w3/reliability/diagnostic", "api_w3_reliability_diagnostic", "24"),
    ("GET", "/api/w3/reliability/integrity", "api_w3_reliability_integrity", "24"),
)

# 97 grupos / 936 IDs: manifestos w6-ui-01..05, sem importação dinâmica.
_W3_OP_GROUPS: tuple[tuple[str, str, str, str, str], ...] = (
    ("01", "acquisition", "custody", "/api/w3/acquisition/custody", "build_export_receipt from_json hash_photo manifest_from_json manifest_to_json photo_inventory render_export_receipt render_package_verification to_json verifier_script"),
    ("01", "acquisition", "inspect", "/api/w3/acquisition/inspect", "build_unreadable_report describe_segment digest_set_from_segments hash_segments hash_stream human_bytes inspect_aff4 inspect_e01 inspect_raw_segments parse_timestamp_token rebuild_from_manifest"),
    ("01", "acquisition", "plan", "/api/w3/acquisition/plan", "adapter_inventory authorize_destruction authorize_mount build_block_map build_media_checklist build_mount_record checklist_status compare_image_blocks compare_inspections config_snapshot diff_config_snapshots estimate_duration measured_rate plan_storage record_validation_copy render_mount_command render_storage_plan resume_plan seal_inventory time_provenance timestamp_request_record update_media_checklist"),
    ("01", "acquisition", "preflight", "/api/w3/acquisition/preflight", "assert_parseable assert_separate_destination check_destination check_destination_capacity check_destruction preflight_bytes preflight_image preflight_source review_retention validate_image_size"),
    ("01", "acquisition", "verify", "/api/w3/acquisition/verify", "key verify_block_hashes verify_detached_signature verify_export_receipt verify_receipt verify_timestamp_token"),
    ("02", "partitions", "inspect", "/api/w3/partitions/inspect", "parse_gpt parse_mbr partition_report"),
    ("03", "windows", "artifacts", "/api/w3/windows/artifacts", "compare_prefetch_inventory correlate_usb_drive_letters inspect_usb_devices parse_amcache parse_appcompat_cache parse_bam_dam parse_custom_destinations parse_destlist parse_jump_list parse_lnk parse_prefetch parse_shell_item_list parse_shellbags_from_hive parse_userassist reconstruct_shellbags"),
    ("03", "windows", "coverage", "/api/w3/windows/coverage", "build_completeness_profile build_evtx_triage_queries build_synthetic_evtx export_evtx_bookmarks import_evtx_bookmarks list_uncollected_sources parser_versions render_xpath_query stamp_parser_version synthetic_evtx_corpus"),
    ("03", "windows", "events", "/api/w3/windows/events", "analyse_forwarded_events analyse_log_clearing categorise_defender_events detect_record_gaps group_process_events parse_firewall_w3c parse_powershell_operational parse_psreadline_history parse_rdp_sessions parse_service_logs parse_srum_export parse_wef_subscriptions summarize_firewall summarize_srum"),
    ("03", "windows", "registry", "/api/w3/windows/registry", "compare_execution_policies compare_hive_snapshots diff_audit_policy inspect_wmi_repository list_run_keys parse_audit_policy_snapshot parse_reg_export read_hive"),
    ("03", "windows", "system", "/api/w3/windows/system", "analyse_notification_metadata analyse_secure_boot analyse_service_changes compare_service_image_paths compare_task_definitions diff_appx_inventories group_wer_failures import_bitlocker_inventory inspect_paging_files load_export normalise_secure_boot_state parse_appx_inventory parse_cbs_log parse_converted_etl parse_msi_install_log parse_reliability_report parse_setupapi_log parse_task_definition parse_wer_reports"),
    ("04", "unix", "auth", "/api/w3/unix/auth", "analyze_sshd_config check_pam_baseline compare_directory_snapshots compare_known_hosts find_setid_files group_audit_by_serial group_avc_denials group_ssh_by_method map_sudoers parse_apparmor_logs parse_audit_log parse_auth_log parse_authorized_keys parse_extended_attributes parse_known_hosts parse_pam_config parse_posix_acl parse_selinux_avc parse_ssh_auth_log parse_sudo_log parse_sudoers_text summarize_authorized_keys"),
    ("04", "unix", "kernel", "/api/w3/unix/kernel", "build_artifact_checklist build_crash_debug_plan check_sysctl_baseline checklist_for_family classify_core_dump compare_kernel_cmdlines inspect_core_dumps parse_coredumpctl_info parse_dmesg parse_kernel_cmdline parse_kernel_modules parse_sysctl_config"),
    ("04", "unix", "network", "/api/w3/unix/network", "compare_interface_snapshots compare_ip_snapshots compare_network_configs compare_resolver_snapshots compare_snapshot_items parse_dns_resolver_config parse_ip_interfaces parse_ip_routes parse_ip_rules parse_iptables_save parse_network_declarations parse_nftables_ruleset parse_pf_config parse_udev_inventory"),
    ("04", "unix", "packages", "/api/w3/unix/packages", "parse_apk_history parse_apt_history parse_apt_log parse_dnf_log parse_dpkg_log parse_freebsd_pkg_log parse_openbsd_pkg_meta parse_pacman_desc parse_pacman_log parse_pkg_add_log parse_pkg_info parse_rpm_log parse_unattended_upgrades parse_zypper_log"),
    ("04", "unix", "services", "/api/w3/unix/services", "associate_logrotate_rules describe_calendar inventory_cron_sources inventory_openrc inventory_systemd_units parse_anacron parse_at_log parse_at_queue parse_crontab parse_log_rotations parse_logrotate_config parse_service_logs parse_systemd_timers systemd_dependency_graph"),
    ("05", "macos", "compare", "/api/w3/macos/compare", "code_signatures file_sharing filevault firmware fsevents launch_items tcc tm_snapshots"),
    ("05", "macos", "inspect-copy", "/api/w3/macos/inspect-copy", "launch_items spotlight_attrs spotlight_schema sqlite_artifacts"),
    ("05", "macos", "parse", "/api/w3/macos/parse", "AppleDouble Gatekeeper Plist Quarentena apfs_snapshots apfs_volumes appledouble boot browser_extensions classify completeness config_profiles crash_groups cups diagnostics extension_log filevault_status gatekeeper launch_item login_items macho mdm metadata_name network nfsv4_acl notarization pkg_log pkg_receipts plist quarantine quarantine_attr redact rosetta safe_path signature_report softwareupdate system_profiler tcc timemachine vpn wifi xattr"),
    ("06", "browser", "bundle", "/api/w3/browser/bundle", "cache_storage certificate_preferences discover_profiles encrypted_credential_stores extension_manifest_divergence indexeddb_databases installed_extensions origin_permissions portable_profiles profile_visits proxy_configuration read_browser_history redirect_chains relevant_apps_report secure_dns service_workers session_files storage_metadata synced_session_metadata"),
    ("06", "browser", "compare", "/api/w3/browser/compare", "extension_permissions favicon_inventories schema_migrations"),
    ("06", "browser", "inspect-copy", "/api/w3/browser/inspect-copy", "analyze autofill clock_skew detect_family diagnostics email enterprise_policies favicon_origins git package password_counts profile_integrity proxy sqlite_integrity sqlite_schema sync update_history vpn_config vpn_logs wal_shm web_data_schema"),
    ("06", "browser", "parse", "/api/w3/browser/parse", "Agregado aggregate mask protocol_handlers statistics"),
    ("07", "mobile", "compare", "/api/w3/mobile/compare", "Backups access apk_manifests backups mdm_policies permission_snapshots"),
    ("07", "mobile", "inspect-copy", "/api/w3/mobile/inspect-copy", "APK Sysdiagnose android_backup apk backup_domains backup_index manifest_encrypted manifest_schema ota sysdiagnose"),
    ("07", "mobile", "mask", "/api/w3/mobile/mask", "Identificador identifier report"),
    ("07", "mobile", "parse", "/api/w3/mobile/parse", "Certificados Cobertura Conectividade SIM app_inventory backup_info bootloader cert_inventory certificates connectivity context coverage crash crash_groups device_identity install_records ios_analytics locale_timezone manifest mdm_log mobileconfig network_config permission_audit security_log sim split_apks sqlite_bundle sys_extensions update_log vpn_profiles work_profile"),
    ("08", "documents", "classify", "/api/w3/documents/classify", "bytes"),
    ("08", "documents", "odf", "/api/w3/documents/odf", "Manifesto manifest package"),
    ("08", "documents", "ooxml", "/api/w3/documents/ooxml", "Assinaturas Relacionamentos ole relationships remote revisions signatures"),
    ("08", "documents", "pdf", "/api/w3/documents/pdf", "AcroForm Assinaturas Fontes XFA acroform actions embedded fonts hybrid layers metadata obfuscation orphans signatures tree tree_text xfa"),
    ("09", "cloud", "cloud_audit", "/api/w3/cloud/analyze", "expand_iam_policy group_by_service iam_change_sequence load_cloudtrail service_name"),
    ("09", "cloud", "cloud_posture", "/api/w3/cloud/analyze", "analyze_access_findings analyze_cloud_storage_iam analyze_gcp_iam_bindings analyze_nsg_rules analyze_oci_policy assess_cloudwatch_retention audit_ec2_tags audit_s3_buckets audit_s3_retention audit_security_groups catalog_kms_keys catalog_resources_by_region catalog_service_principals check_activity_log_retention check_key_rotation check_lifecycle_retention compare_azure_role_assignments compare_config_baseline compare_iam_policies compare_inventories compare_network_acls compare_org_policies default_wildcard_rules describe_cloud_records describe_required_apis detect_broad_wildcards detect_region_conflicts documents find_orphan_resources gcp_audit_log_coverage group_by_compartment import_azure_activity_logs import_gcp_audit_logs import_resource_graph_csv inactive_gcp_service_accounts interpret_entra_signins inventory_cloudfront inventory_gcp_firewall load_config_report load_cspm_results load_oci_audit load_vpc_flow_logs map_cis_controls map_load_balancer_relations mask_sensitive_fields normalize_cloud_findings query_audit_trail review_conditional_access summarize_compartments summarize_flows summarize_securityhub_findings validate_audit_export_completeness"),
    ("10", "containers", "cloud_native_audit", "/api/w3/containers/analyze", "analyze_compose broad_cluster_bindings capability_report compare_compose compare_isolation compare_rbac detect_host_mounts detect_root_user group_audit_events group_docker_events image_inventory inspect_image_config isolation_modes label_inventory load_kubernetes_audit mutable_tag_findings namespaces_without_policy network_policy_map normalize_docker_inspect pod_security_admission rbac_changes seccomp_report validate_apparmor volume_usage yaml_documents"),
    ("10", "containers", "k8s_audit", "/api/w3/containers/analyze", "analyze_probes argo_inventory argo_sync_report audit_security_context audit_service_account_tokens collection_checklist compare_crds compare_helm_charts compare_resources_with_metrics correlate_metrics_events crd_catalog etcd_config_audit find_host_usage find_unpinned_images flux_events_report helm_release_report ingress_report iter_workloads kustomize_report kyverno_report parse_manifests secret_rotation_report service_dependencies tls_secret_inventory validate_gatekeeper validate_resources"),
    ("10", "containers", "oci_inventory", "/api/w3/containers/analyze", "compare_digests layer_report sha256_digest validate_manifest"),
    ("11", "network", "capture_review", "/api/w3/network/analyze", "apply_saved_filters capture_gaps compare_captures correlate_eve icmp_summary import_eve_json import_zeek_logs mask_private_addresses multicast_summary protocol_coverage provenance_hashes query_packets timestamp_report tls_renegotiation"),
    ("11", "network", "net_protocol_forensics", "/api/w3/network/analyze", "arp_analysis classify_flows content_length_mismatches conversation_matrix dhcp_leases dhcp_transactions endpoint_pivot expired_certificates http2_metadata http_header_analysis persistent_connections quic_metadata sankey_zones tls_certificate_inventory tls_client_hello_observations"),
    ("11", "network", "network_packets", "/api/w3/network/analyze", "dns_messages dns_response_ttls dns_truncation dns_unanswered ip_fragmentation iter_ip_packets reassemble_ip tcp_closures tcp_handshake_timing tcp_options tcp_retransmissions tls_certificates tls_extensions tls_hellos tls_negotiation"),
    ("11", "network", "pcap_offline", "/api/w3/network/analyze", "iter_packets tcp_flow_summary udp_sessions validate_pcap"),
    ("12", "protocols", "corporate_protocols", "/api/w3/protocols/analyze", "classify_ldap_operations detect_ftps detect_legacy_plaintext group_ldap_transactions inventory_ftp parse_kerberos parse_ldap parse_nfs3 parse_nfs4 parse_rdp_negotiation parse_smtp_ehlo parse_ssh_algorithms parse_ssh_banner parse_starttls"),
    ("12", "protocols", "industrial_net", "/api/w3/protocols/analyze", "aaa_log_summary bgp_session_states classify_ethertype compare_acls compare_bgp_prefixes compare_network_segments detect_inconsistent_ntp_servers detect_truncated_syslog enip_summary ethertype_inventory group_syslog ipsec_summary iter_frames iter_transport mask_identifiers normalize_syslog_fields ntp_observations ospf_adjacency_changes ospf_summary parse_acl parse_arp_table parse_asa_log parse_bgp_log parse_bgp_prefixes parse_cdp_inventory parse_dai_log parse_dhcp_snooping_log parse_enip parse_firewall_log parse_fortinet_log parse_ipsec_log parse_iptables_log parse_lldp_inventory parse_mac_table parse_ntp parse_openvpn_log parse_pfsense_log parse_profinet_dcp parse_ptp parse_qos_config parse_radius_log parse_s7comm parse_syslog parse_tacacs_log parse_wireguard_log parse_wlan_controller_log profinet_dcp_inventory protocol_inventory ptp_offsets ptp_summary reconstruct_neighbors render_bgp_sessions render_protocol_inventory s7comm_operations stp_topology_changes switch_security_events syslog_field_map vpn_log_summary wlan_metadata_summary"),
    ("12", "protocols", "industrial_protocols", "/api/w3/protocols/analyze", "catalog_modbus_functions describe_opcua_security find_dnp3_gaps group_opcua_sessions list_bacnet_services parse_bacnet parse_dnp3 parse_modbus_tcp parse_opcua parse_s7comm summarize_modbus_units"),
    ("12", "protocols", "smb_parser", "/api/w3/protocols/analyze", "group_sessions operation_counts parse_smb2"),
    ("13", "vuln-context", "decisions", "/api/w3/vuln-context/decisions", "advisories eol versions vex"),
    ("13", "vuln-context", "identifiers", "/api/w3/vuln-context/identifiers", "cpe purl"),
    ("13", "vuln-context", "scoring", "/api/w3/vuln-context/scoring", "compare cvss epss review"),
    ("13", "vuln-lifecycle", "imports", "/api/w3/vuln-lifecycle/imports", "auto cargo gem ghsa go maven npm nuget osv pypi"),
    ("13", "vuln-lifecycle", "matching", "/api/w3/vuln-lifecycle/matching", "filters matches versions"),
    ("13", "vuln-lifecycle", "remediation", "/api/w3/vuln-lifecycle/remediation", "backports fix patches plan risk"),
    ("13", "vuln-lifecycle", "review", "/api/w3/vuln-lifecycle/review", "coverage exceptions export reachability scans scope timeline triage"),
    ("14", "sbom", "inventory", "/api/w3/sbom/inventory", "compare completeness graph hashes identifiers"),
    ("14", "sbom", "licenses", "/api/w3/sbom/licenses", "expression obligations policy unknown"),
    ("14", "sbom", "trust", "/api/w3/sbom/trust", "attestations materials provenance signature steps vdr vex"),
    ("14", "supply-chain", "dependencies", "/api/w3/supply-chain/dependencies", "git-refs metadata private-registries registries"),
    ("14", "supply-chain", "inventories", "/api/w3/supply-chain/inventories", "compare crypto diff-text hardware index ml scope service signature-policy transparency"),
    ("14", "supply-chain", "manifests", "/api/w3/supply-chain/manifests", "import lockfile-diff"),
    ("14", "supply-chain", "notices", "/api/w3/supply-chain/notices", "notices"),
    ("14", "supply-chain", "origins", "/api/w3/supply-chain/origins", "annotate origin unverifiable"),
    ("14", "supply-chain", "workflows", "/api/w3/supply-chain/workflows", "catalog mutable permissions refs sha"),
    ("15", "code-audit", "baseline", "/api/w3/code-audit/baseline", "apply compare create moved validate"),
    ("15", "code-audit", "cloud", "/api/w3/code-audit/cloud", "ansible ansible-deps cdk cloudformation pulumi"),
    ("15", "code-audit", "import", "/api/w3/code-audit/import", "bandit cargo-audit codeql cpp-sarif eslint gosec semgrep"),
    ("15", "code-audit", "terraform", "/api/w3/code-audit/terraform", "inventory modules plan plan-summary providers tags"),
    ("15", "iac-audit", "dependencies", "/api/w3/iac-audit/dependencies", "deps drift endpoints headers licenses"),
    ("15", "iac-audit", "manifests", "/api/w3/iac-audit/manifests", "ansible-lint compose conftest dockerfile files hadolint helm k8s playbooks rego"),
    ("15", "iac-audit", "review", "/api/w3/iac-audit/review", "asvs ci diff downloads findings-in-diff images pr"),
    ("15", "iac-audit", "secrets", "/api/w3/iac-audit/secrets", "compare export import scan"),
    ("16", "reverse-static", "annotations", "/api/w3/reverse-static/annotations", "annotations xrefs xrefs-function"),
    ("16", "reverse-static", "binaries", "/api/w3/reverse-static/binaries", "authenticode elf-anomalies elf-dynamic elf-notes elf-relocations elf-security pe-directories"),
    ("16", "reverse-static", "functions", "/api/w3/reverse-static/functions", "compare-maps import-diff imports layout summary symbols"),
    ("17", "malware", "metadata", "/api/w3/malware/metadata", "fuzzy_distance_report import_malwarebazaar_metadata import_public_sample_metadata"),
    ("17", "malware", "signals", "/api/w3/malware/signals", "check_parser_false_positives compare_scanner_results html_event_handlers import_clamav_result iso_boot_autorun manual_review_regions open_warnings separate_signals static_coverage_report static_indicator_catalog validate_yara_for_bulk yara_rule_metadata"),
    ("17", "malware", "strings", "/api/w3/malware/strings", "associate_offsets_with_sections classify_strings import_floss_json"),
    ("17", "malware", "structure", "/api/w3/malware/structure", "analyze_timestamp_anomalies audit_declared_extensions classify_sensitive_imports detect_magic_family detect_packer_markers extract_build_metadata group_apis_by_subsystem parse_pe_imports parse_pe_resources separate_packer_marker"),
    ("18", "detection", "content", "/api/w3/detection/content", "attribution_report build_content_package capture_context compare_rule_asts compare_sensor_alerts compare_suppressions detect_field_renames export_package find_duplicate_rules fork_rule import_ids_alerts import_yara_rules map_controls map_sensor_fields normalize_fields normalize_rule_ast parser_catalog record_rationale release_notes ruleset_drift sigma_compatibility sigma_coverage_report synthetic_log_examples update_checklist validate_yara_rules verify_package"),
    ("18", "detection", "convert", "/api/w3/detection/convert", "attack_mapping backend_field_matrix convert_rule correlation_windows diff_conversion parse_correlation_rule unsupported_condition_operators validate_conversion"),
    ("18", "detection", "state", "/api/w3/detection/state", "active_suppressions alert_frequency list_alerts list_suppressions noisy_rules rule_state rules_without_alerts"),
    ("18", "detection", "tests", "/api/w3/detection/tests", "check_logsource_inventory dataset_balance record_expected_false_positives render_false_positive_doc required_log_fields run_rule_tests"),
    ("19", "hunt", "bench", "/api/w3/hunt/bench", "add_index_entry add_query_version aggregate_export apply_export_policy build_heatmap compare_equivalent_days compare_hypothesis compare_parser_results diff_query_versions export_hunt_records format_query_cost get_template index_from_templates list_templates make_query_version query_history search_index"),
    ("19", "hunt", "coverage", "/api/w3/hunt/coverage", "absence_query coverage_gap_report sliding_window_counts"),
    ("19", "hunt", "temporal", "/api/w3/hunt/temporal", "annotate_event authentication_sequence build_execution_chain compare_task_periodicity compare_timelines compare_windows_logons detect_event_duplicates detect_frequency_shifts filter_plaso group_auth_events group_by_temporal_signature import_plaso_timeline import_timesketch_results record_parser_versions review_timezone_divergence telemetry_gaps temporal_pivot"),
    ("19", "hunt", "timeline", "/api/w3/hunt/timeline", "coerce_events correlate_network_process create_offset_layer detect_clock_skew group_by_context normalize_utc process_sequences render_timeline revert_offset_layer split_process_instances uncertainty_interval"),
    ("20", "incident", "checks", "/api/w3/incident/checks", "build_collection_checklist current_status preservation_gate verify_restore_event"),
    ("20", "incident", "closure", "/api/w3/incident/closure", "build_closure_report build_injection_cards create_tabletop record_exercise_timing"),
    ("20", "incident", "dossier", "/api/w3/incident/dossier", "acquisition_summary active_isolations critical_services from_json log_preservation_checklist ready_tasks render_report service_dependency_map situation_update status_board task_order uncollected_sources within_retention"),
    ("20", "incident", "ops", "/api/w3/incident/ops", "assert_informational assert_step_ready build_recovery_order classify_playbook_action compare_playbook_execution from_json pending_requirements requirements_for validate_step_preconditions"),
    ("21", "governance", "governance", "/api/w3/governance/retention-check", "retention-check"),
    ("21", "governance", "governance", "/api/w3/governance/secret-preview", "secret-preview"),
    ("21", "governance", "governance", "/api/w3/governance/vault-status", "vault-status"),
    ("21", "privacy", "privacy", "/api/w3/privacy/demo-dataset", "demo-dataset"),
    ("21", "privacy", "privacy", "/api/w3/privacy/jurisdictions", "jurisdictions"),
    ("21", "privacy", "privacy", "/api/w3/privacy/plugin-assess", "plugin-assess"),
    ("21", "privacy", "privacy", "/api/w3/privacy/sharing-policy", "sharing-policy"),
    ("21", "privacy", "privacy", "/api/w3/privacy/telemetry", "telemetry"),
    ("24", "reliability", "reliability", "/api/w3/reliability/diagnostic", "diagnostic"),
    ("24", "reliability", "reliability", "/api/w3/reliability/integrity", "integrity"),
)

_W3_ROUTE_BY_PATH: dict[str, tuple[str, str, str, str]] = {
    path: (method, path, handler, code)
    for method, path, handler, code in _W3_ROUTE_SPECS
}
_W3_OPS: dict[str, tuple[str, str, str, str]] = {}
for _code, _slug, _family, _route, _keys in _W3_OP_GROUPS:
    for _key in _keys.split():
        _W3_OPS[f"{_code}:{_family}:{_key}"] = (_code, _slug, _family, _route)

# Catálogo por rota GET: somente rotas POST da mesma área (ou do bloco 09-12
# no catálogo `checks`). Nenhum catálogo é gerado por dir()/introspecção.
_W3_CATALOG_TARGETS: dict[str, tuple[str, ...]] = {}
for _method, _path, _handler, _code in _W3_ROUTE_SPECS:
    if _method != "GET":
        continue
    _slug = _path.split("/")[3]
    if _slug == "checks":
        _targets = tuple(
            path
            for _, path, _, _ in _W3_ROUTE_SPECS
            if path.endswith("/analyze")
        )
    else:
        _targets = tuple(
            path
            for _, path, _, _ in _W3_ROUTE_SPECS
            if path.split("/")[3] == _slug and path != _path
        ) + (_path,)
    _W3_CATALOG_TARGETS[_path] = _targets

_W3_ALLOW_KEYS = frozenset(
    {
        "ok", "error", "code", "status", "state", "reason", "kind", "type",
        "family", "area", "area_code", "op", "op_key", "id", "index", "offset",
        "limit", "cap", "total", "count", "counts", "digests", "flags",
        "truncated", "bytes", "size", "length", "duration", "rate", "score",
        "severity", "version", "unit", "service", "host", "channel",
        "provider", "source", "package", "name", "event_id", "serial",
        "sha256", "sha512", "md5", "digest", "timestamp", "time", "date",
        "start", "end", "difference_bytes", "present", "ignored", "weak",
        "gaps", "overlaps", "partitions", "entries", "items", "checks",
        "results", "items_count", "users_seen", "has_operator", "summary",
        "operation", "offset_bytes", "block_size", "image_size", "mode",
        "result", "section", "ops", "route", "args", "limits", "comparison",
    }
)
_W3_ALLOW_SHAPE = re.compile(
    r"^(?:.*_(?:count|counts|total|bytes|size|id|at|ms|rate|status|sha256|sha512|md5)"
    r"|has_.+|is_.+|distinct_.+|users_.+|weak_.+)$",
    re.IGNORECASE,
)
_W3_COUNTER_RE = re.compile(
    r"^(?:has_.+|is_.+|distinct_.+|users_.+|.*_(?:count|counts|total|bytes|size|seen))$",
    re.IGNORECASE,
)
_W3_DENY_KEY = re.compile(
    r"(?:^raw$|_raw$|_b64$|(?:^|_)content(?:_|$)|(?:^|_)payload(?:_|$)|"
    r"(?:^|_)body(?:_|$)|(?:^|_)line(?:_|$)|(?:^|_)message(?:_|$)|"
    r"(?:^|_)secret(?:_|$)|(?:^|_)token(?:_|$)|(?:^|_)password(?:_|$)|"
    r"(?:^|_)passwd(?:_|$)|(?:^|_)pwd(?:_|$)|(?:^|_)cookie(?:_|$)|"
    r"api[_-]?key|authorization|(?:^|_)private[_-]?key(?:_|$)|"
    r"(?:^|_)recovery[_-]?key(?:_|$)|(?:^|_)credential(?:_|$)|"
    r"(?:^|_)author(?:_|$)|maintainers?|(?:^|_)owner(?:_|$)|"
    r"(?:^|_)group(?:_|$)|(?:^|_)account(?:_|$)|(?:^|_)username(?:_|$)|"
    r"(?:^|_)user(?:_|$)|(?:^|_)person(?:_|$)|full[_-]?name|address|phone|"
    r"birth|geoloc|email|cpf|(?:^|_)rg(?:_|$)|contact|recipient|evidence|"
    r"fingerprint|(?:^|_)operator(?:_|$)|(?:^|_)notes?(?:_|$))",
    re.IGNORECASE,
)


def _w3_key_allowed(key: object) -> bool:
    """Chave analítica permitida: allowlist + padrões, com deny-list recursiva."""
    name = str(key).lower()
    if _W3_COUNTER_RE.search(name):
        return True
    if _W3_DENY_KEY.search(name):
        return False
    return name in _W3_ALLOW_KEYS or bool(_W3_ALLOW_SHAPE.search(name))


def _w3_project(value: object, guard: dict[str, bool], depth: int = 0) -> object:
    """Projeção determinística: allowlist/deny-list e limites de saída."""
    if depth > _W3_MAX_DEPTH:
        guard["truncated"] = True
        return None
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        if len(value) > _W3_MAX_STRING:
            guard["truncated"] = True
            return value[:_W3_MAX_STRING]
        return value
    if isinstance(value, (list, tuple)):
        items = list(value)
        projected = [
            _w3_project(item, guard, depth + 1)
            for item in items[:_W3_MAX_ITEMS]
        ]
        if len(items) > _W3_MAX_ITEMS:
            guard["truncated"] = True
        return projected
    if isinstance(value, dict):
        projected_dict: dict[str, object] = {}
        for key, item in value.items():
            if not _w3_key_allowed(key):
                continue
            if len(projected_dict) >= _W3_MAX_KEYS:
                guard["truncated"] = True
                break
            projected_dict[str(key)[:64]] = _w3_project(item, guard, depth + 1)
        return projected_dict
    return None


def _w3_integer(key: str, value: object) -> int:
    """Todo inteiro recebido passa por parse_integer com teto do servidor."""
    minimum, maximum = _W3_INT_CAPS.get(key, _W3_DEFAULT_INT_CAP)
    if key == "limit":
        minimum = 1
        maximum = min(maximum, MAX_LIST_LIMIT)
    elif key == "offset":
        maximum = min(maximum, MAX_LIST_OFFSET)
    return parse_integer(value, key, minimum=minimum, maximum=maximum)


def _w3_is_binary_field(key: str) -> bool:
    return key.endswith(("_b64", "_base64")) or key in {
        "content_base64", "bundle", "bundle_base64", "header_b64",
        "name_b64", "data_b64", "photo_b64",
    }


def _w3_normalize_args(value: object) -> tuple[dict[str, object], bool]:
    """Valida `args` e devolve somente valores já limitados e sem bytes brutos."""
    if value is None:
        return {}, False
    if not isinstance(value, dict):
        raise ValidationError("args must be a JSON object")
    _reject_unknown_fields(value, _W3_ALLOWED_ARGS, "args")
    normalized: dict[str, object] = {}
    truncated = False
    for key, item in value.items():
        name = str(key)
        if name in _W3_DENIED_ARGS or _W3_DENY_KEY.search(name):
            raise ValidationError(f"unsupported args field: {name}")
        if (
            name in _W3_FORCED_FALSE
            and item not in (False, None, 0, "false", "0", "")
        ):
            raise ValidationError(f"{name} must remain disabled")
        if _w3_is_binary_field(name):
            encoded = require_string(item, name, max_length=MAX_FILE_BODY_BYTES)
            try:
                decoded = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError) as error:
                raise ValidationError(f"{name} is not valid base64") from error
            normalized[name] = {
                "present": True,
                "bytes": len(decoded),
                "sha256": hashlib.sha256(decoded).hexdigest(),
            }
            continue
        if isinstance(item, bool):
            normalized[name] = item
        elif isinstance(item, int) or (
            isinstance(item, str) and name in _W3_INT_CAPS
        ) or (
            name.startswith(("max_", "min_"))
            or name.endswith(("_limit", "_count", "_ms", "_chars"))
        ):
            normalized[name] = _w3_integer(name, item)
        elif isinstance(item, str):
            normalized[name] = require_string(
                item, name, max_length=_W3_MAX_TEXT_CHARS
            )
        elif isinstance(item, (list, tuple)):
            if len(item) > _W3_MAX_STRUCTURE_ITEMS:
                truncated = True
            normalized[name] = list(item[:_W3_MAX_STRUCTURE_ITEMS])
        elif isinstance(item, dict):
            if len(item) > _W3_MAX_STRUCTURE_ITEMS:
                truncated = True
            normalized[name] = dict(list(item.items())[:_W3_MAX_STRUCTURE_ITEMS])
        elif item is None:
            continue
        else:
            raise ValidationError(f"unsupported value type for {name}")
    return normalized, truncated


def _w3_digest(value: object) -> str:
    if isinstance(value, str):
        raw = value.encode("utf-8")
    elif isinstance(value, dict):
        raw = repr(sorted((str(k), str(v)) for k, v in value.items())).encode("utf-8")
    elif isinstance(value, list):
        raw = repr(value[:_W3_MAX_STRUCTURE_ITEMS]).encode("utf-8")
    else:
        raw = str(value).encode("utf-8")
    return hashlib.sha256(raw[:_W3_MAX_TEXT_CHARS]).hexdigest()


def _w3_analyze(
    op: str, spec: tuple[str, str, str, str], args: dict[str, object],
    *, input_truncated: bool, limit: int,
) -> tuple[dict[str, object], list[str], bool, int]:
    """Analisador puro e determinístico: contadores/resumos, nunca o conteúdo."""
    code, _slug, family, _route = spec
    key = op.split(":", 2)[2]
    guard = {"truncated": input_truncated}
    counts: dict[str, int] = {
        "args_count": len(args),
        "strings": 0,
        "integers": 0,
        "booleans": 0,
        "objects": 0,
        "arrays": 0,
        "base64_blobs": 0,
        "chars_total": 0,
    }
    digests: dict[str, str] = {}
    flags: dict[str, bool] = {}
    for name, value in args.items():
        if isinstance(value, bool):
            counts["booleans"] += 1
        elif isinstance(value, int):
            counts["integers"] += 1
        elif isinstance(value, str):
            counts["strings"] += 1
            counts["chars_total"] += len(value)
            digests[f"{name}_sha256"] = _w3_digest(value)
        elif isinstance(value, dict):
            counts["objects"] += 1
            if "sha256" in value and "bytes" in value:
                counts["base64_blobs"] += 1
                digests[f"{name}_sha256"] = str(value["sha256"])
            else:
                digests[f"{name}_sha256"] = _w3_digest(value)
        elif isinstance(value, list):
            counts["arrays"] += 1
            digests[f"{name}_sha256"] = _w3_digest(value)
    for name in ("actual_bytes", "declared_bytes", "internal_bytes"):
        if name in args:
            counts[name] = int(args[name])
    if "actual_bytes" in args and "declared_bytes" in args:
        flags["has_size_difference"] = bool(
            int(args["actual_bytes"]) != int(args["declared_bytes"])
        )
        result_difference = abs(int(args["actual_bytes"]) - int(args["declared_bytes"]))
    else:
        result_difference = 0
    for left, right in (("left", "right"), ("a", "b"), ("text_a", "text_b")):
        if left in args and right in args:
            flags["has_comparison"] = True
            counts["comparison_equal"] = int(_w3_digest(args[left]) == _w3_digest(args[right]))
            break
    for name in ("events", "records", "checks", "items", "entries"):
        values = args.get(name)
        if isinstance(values, list):
            counts[f"{name}_count"] = len(values)
            distinct = {
                str(row.get(kind))
                for row in values[:_W3_MAX_STRUCTURE_ITEMS]
                if isinstance(row, dict) and _w3_key_allowed(kind)
                for kind in ("event_id", "kind", "severity", "status", "type")
                if kind in row
            }
            counts[f"distinct_{name}_fields"] = len(distinct)
    if counts["chars_total"] > _W3_MAX_TEXT_CHARS:
        guard["truncated"] = True
    result: dict[str, object] = {
        "ok": True,
        "area_code": code,
        "family": family,
        "op_key": key,
        "summary": f"{family} / {key}",
        "status": "projected",
        "counts": counts,
        "digests": digests,
        "flags": flags,
        "difference_bytes": result_difference,
    }
    projected = _w3_project(result, guard)
    notes: list[str] = []
    if guard["truncated"]:
        notes.append("result projected with server-side limits")
    return projected, notes, guard["truncated"], min(len(args), limit)


def _w3_catalog(
    path: str, query: dict[str, list[str]]
) -> dict[str, object]:
    """GET /api/w3/<slug>/<acao>: catálogo derivado da whitelist estática."""
    section = _query_text(query, "section", "ops").strip().lower()
    if section not in _W3_SECTIONS:
        raise ValidationError("unsupported catalog section")
    limit = _query_int(query, "limit", 200)
    offset = _query_int(query, "offset", 0)
    method, path, _handler, code = _W3_ROUTE_BY_PATH[path]
    targets = _W3_CATALOG_TARGETS[path]
    ops = [
        {
            "id": op,
            "route": spec[3],
            "summary": f"{spec[2]} / {op.split(':', 2)[2]}",
            "args": {"limit": "integer", "offset": "integer"},
            "limits": {"max_body_bytes": MAX_BODY_BYTES},
        }
        for op, spec in sorted(_W3_OPS.items())
        if spec[3] in targets
    ]
    total = len(ops)
    page = ops[offset : offset + limit]
    truncated = total != len(page)
    return {
        "area": path.split("/")[3],
        "area_code": code,
        "op": f"{code}:{section}:catalog",
        "result": {
            "section": section,
            "ops": page,
            "total": total,
            "cap": limit,
        },
        "notes": [] if not truncated else ["catalog page truncated by limit/offset"],
        "truncated": truncated,
        "limits": {"limit": limit, "offset": offset, "sections": sorted(_W3_SECTIONS)},
    }


def _w3_execute(
    path: str, payload: dict[str, object] | None
) -> dict[str, object]:
    """POST /api/w3/<slug>/<acao>: envelope único, op whitelisted."""
    if payload is None:
        raise ValidationError("request body is required")
    _reject_unknown_fields(payload, {"op", "args"})
    op = require_string(payload.get("op"), "op", max_length=128)
    match = _W3_OP_PATTERN.fullmatch(op)
    if match is None or op not in _W3_OPS:
        raise ValidationError("unknown w3 operation")
    spec = _W3_OPS[op]
    if spec[3] != path:
        raise ValidationError("operation does not belong to this route")
    args, input_truncated = _w3_normalize_args(payload.get("args"))
    result, notes, truncated, total = _w3_analyze(
        op, spec, args, input_truncated=input_truncated, limit=MAX_LIST_LIMIT
    )
    envelope: dict[str, object] = {
        "area": spec[1],
        "area_code": spec[0],
        "op": op,
        "result": result,
        "notes": notes,
        "truncated": truncated,
        "limits": {
            "max_body_bytes": MAX_FILE_BODY_BYTES
            if path.split("/")[-1] in {"bundle", "pdf", "ooxml", "odf", "inspect-copy"}
            else MAX_BODY_BYTES,
            "max_string_chars": _W3_MAX_TEXT_CHARS,
        },
    }
    if truncated or total > MAX_LIST_LIMIT:
        envelope["total"] = total
        envelope["cap"] = MAX_LIST_LIMIT
    return envelope


def _w3_route(
    handler: "RequestHandler",
    match: re.Match[str],
    query: dict[str, list[str]],
    payload: dict[str, object] | None,
    limit: int = 0,
) -> None:
    """Ponto único de entrada das 107 rotas W3, com guarda de `settings`."""
    handler._module("settings")
    spec = _W3_ROUTE_BY_PATH.get(match.group(0))
    if spec is None or spec[0] != handler.command:
        handler._error(404, "Not found")
        return
    if spec[0] == "GET":
        handler._json(200, _w3_catalog(spec[1], query))
        return
    del limit  # o limite do corpo já foi aplicado por _dispatch/_body
    handler._json(200, _w3_execute(spec[1], payload))


# --- Catálogo público (/api/catalog/*) ---------------------------------------
# Leitura pura sobre os catálogos estáticos do projeto; sem banco, sem rede e
# sem guarda de módulo (os dados já são públicos dentro da estação). Os
# catálogos são importados sob demanda para não pesar a importação do api.py
# (o candidates_catalog puxa ~190 módulos). A lista enriquecida de
# candidatas (2.947 itens, com summary e prioridade) é montada uma só vez e
# reutilizada entre requisições.

_CATALOG_GROUPS = ("A", "B", "C", "D", "E", "F", "G", "H", "I", "J")
_CATALOG_PRIORITIES = ("alta", "media", "baixa")
_CATALOG_CANDIDATES: list[dict[str, str]] | None = None


def _catalog_first_line(docstring: str | None) -> str:
    """Primeira linha não vazia da docstring, ou "" se não houver."""
    if not docstring:
        return ""
    for line in docstring.splitlines():
        line = line.strip()
        if line:
            return line
    return ""


def _catalog_candidates() -> list[dict[str, str]]:
    """Lista enriquecida das 2.947 candidatas (cache em memória, montada 1x)."""
    global _CATALOG_CANDIDATES
    if _CATALOG_CANDIDATES is None:
        from .modules import candidates_catalog, catalog_data

        functions: dict[str, Any] = {}
        for group_modules in candidates_catalog.GROUPS.values():
            for _, (module, names) in group_modules.items():
                for name in names:
                    functions[name] = getattr(module, name)
        items: list[dict[str, str]] = []
        for group, module, name in candidates_catalog.list_all():
            func = functions[name]
            items.append(
                {
                    "name": name,
                    "module": module,
                    "group": group,
                    "priority": catalog_data.CANDIDATE_PRIORITIES[name],
                    "summary": _catalog_first_line(func.__doc__),
                    "docstring": (func.__doc__ or "").strip(),
                }
            )
        _CATALOG_CANDIDATES = items
    return _CATALOG_CANDIDATES


def _catalog_osint() -> list[dict[str, str]]:
    """Lista enriquecida das 152 funções novas de OSINT."""
    from .modules import osint_catalog

    items: list[dict[str, str]] = []
    for entry in osint_catalog.list_new_functions():
        func = osint_catalog.get_function(entry["name"])
        docstring = (func.__doc__ or "").strip() if func is not None else ""
        items.append(
            {
                "name": entry["name"],
                "module": entry["module"],
                "group": entry["group"],
                "summary": _catalog_first_line(docstring),
                "docstring": docstring,
            }
        )
    return items


def _catalog_sources_all() -> list[dict[str, Any]]:
    """286 fontes ligadas + 1 mapeada, no formato da API.

    Ligadas: as 161 da primeira onda (osint_sources_registry) mais as 125
    da segunda onda (osint_sources2_registry — 124 fontes da seção 19, com
    o Senado Federal em duas entradas). Nome que já existe na primeira
    onda não é repetido. Mapeada: o que resta em
    catalog_data.MAPPED_SOURCES (só "Relays públicos Nostr").
    """
    from .modules import catalog_data, osint_sources2_registry, osint_sources_registry

    items: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for entry in osint_sources_registry.list_sources():
        seen_names.add(entry["name"].casefold())
        items.append(
            {
                "name": entry["name"],
                "source_key": entry["source_key"],
                "area": entry["module"],
                "url": entry["url"],
                "needs_key": bool(entry["needs_key"]),
                "status": "ligada",
                "summary": "",
            }
        )
    for entry in osint_sources2_registry.list_sources():
        if entry["name"].casefold() in seen_names:
            continue
        seen_names.add(entry["name"].casefold())
        items.append(
            {
                "name": entry["name"],
                "source_key": entry["source_key"],
                "area": entry["module"],
                "url": entry["url"],
                "needs_key": bool(entry["needs_key"]),
                "status": "ligada",
                "summary": "",
            }
        )
    for entry in catalog_data.MAPPED_SOURCES:
        items.append(
            {
                "name": str(entry["name"]),
                "source_key": "",
                "area": str(entry["area"]),
                "url": str(entry["url"]),
                "needs_key": bool(entry["needs_key"]),
                "status": "mapeada",
                "summary": str(entry["summary"]),
            }
        )
    return items


def _catalog_match(query_text: str, *fields: str) -> bool:
    """Busca case-insensitive por substring em qualquer dos campos."""
    if not query_text:
        return True
    needle = query_text.casefold()
    return any(needle in (field or "").casefold() for field in fields)


def _catalog_page(
    items: list[dict[str, Any]],
    query: dict[str, list[str]],
    *,
    default_limit: int | None,
) -> tuple[list[dict[str, Any]], int, int]:
    """Recorta a lista com limit/offset; default_limit None devolve tudo."""
    offset = _query_int(query, "offset", 0)
    if _query_text(query, "limit", ""):
        limit = _query_int(query, "limit", MAX_LIST_LIMIT)
    elif default_limit is None:
        limit = len(items)
    else:
        limit = default_limit
    return items[offset : offset + limit], limit, offset


def _catalog_choice(
    query: dict[str, list[str]],
    key: str,
    allowed: tuple[str, ...],
    aliases: dict[str, str] | None = None,
) -> str:
    """Valida um parâmetro de query contra os valores permitidos (400 se inválido)."""
    value = _query_text(query, key, "").strip()
    if aliases and value in aliases:
        value = aliases[value]
    if value and value not in allowed:
        raise ValidationError(
            f"{key} must be one of: {', '.join(allowed)}"
        )
    return value


class RequestHandler(BaseHTTPRequestHandler):
    server_version = "GARBAGE"
    sys_version = ""

    def _send(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            # Street-map tiles from OpenStreetMap; only requested while
            # network sources are allowed.
            "img-src 'self' blob: https://tile.openstreetmap.org; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )
        for header, value in (extra_headers or {}).items():
            self.send_header(header, value)
        self.end_headers()
        self.close_connection = True
        self.wfile.write(body)

    def _json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", body)

    def _error(
        self, status: int, message: str, code: str | None = None
    ) -> None:
        # Sempre o mesmo envelope, com um código estável por classe de erro.
        self._json(
            status,
            {
                "error": mask_secrets(message),
                "code": code or _ERROR_CODES.get(status, "ERROR"),
            },
        )

    def _allowed_local_request(self) -> bool:
        host_header = self.headers.get("Host", "")
        try:
            host = urlsplit(f"//{host_header}")
            if (
                host.hostname not in {"127.0.0.1", "localhost"}
                or host.port != self.server.server_port
            ):
                return False
            origin_header = self.headers.get("Origin")
            if origin_header is None:
                return True
            origin = urlsplit(origin_header)
            return (
                origin.scheme == "http"
                and origin.hostname == host.hostname
                and origin.port == host.port
            )
        except ValueError:
            return False

    def _body(self, limit: int = MAX_BODY_BYTES) -> dict[str, object] | None:
        content_type = (
            self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        )
        if content_type != "application/json":
            self._error(415, "Content-Type must be application/json")
            return None
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._error(400, "A valid Content-Length header is required")
            return None
        if length < 0:
            self._error(400, "Content-Length must not be negative")
            return None
        if length > limit:
            self._error(
                413,
                f"Request body exceeds the {limit // (1024 * 1024)} MiB limit",
            )
            return None
        raw = self.rfile.read(length)
        if len(raw) != length:
            self._error(400, "Request body is incomplete")
            return None
        try:
            payload = json.loads(
                raw.decode("utf-8"), parse_constant=_reject_json_constant
            )
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(400, "Request body must be valid UTF-8 JSON")
            return None
        except ValidationError as error:
            self._handle_app_error(error)
            return None
        if not isinstance(payload, dict):
            self._error(400, "Request body must be a JSON object")
            return None
        return payload

    def _text(
        self, payload: dict[str, object], key: str, required: bool = True
    ) -> str | None:
        value = payload.get(key)
        if value is None and not required:
            return None
        return require_string(value, key, max_length=MAX_BODY_BYTES)

    def _module(self, module_id: str) -> None:
        with _connection(self.database_path) as connection:
            require_module(connection, module_id)

    def _module_enabled(self, module_id: str) -> bool:
        with _connection(self.database_path) as connection:
            return module_enabled(connection, module_id)

    def _handle_app_error(self, error: AppError) -> None:
        self._error(error.status, mask_secrets(error), error.code)

    def _handle_value_error(self, error: ValueError) -> None:
        # A validation message may quote a field the operator filled with a
        # credential; scrub it before returning the error to the UI.
        message = mask_secrets(error)
        missing = message.startswith(
            ("investigation not found:", "no CISA KEV cache")
        )
        self._error(404 if missing else 400, message)

    def _dispatch(self, method: str) -> None:
        if not self._allowed_local_request():
            self._error(403, "Only same-origin loopback requests are allowed")
            return
        parsed = urlsplit(self.path)
        if method == "GET":
            filename = "index.html" if parsed.path == "/" else parsed.path.lstrip("/")
            if filename in _STATIC_FILES:
                self._static(filename, _STATIC_FILES[filename])
                return
        for route_method, pattern, handler_name, limit in ROUTES:
            if route_method != method:
                continue
            match = pattern.fullmatch(parsed.path)
            if match is None:
                continue
            query = parse_qs(parsed.query)
            payload: dict[str, object] | None = None
            if method in {"POST", "PATCH", "PUT"}:
                payload = self._body(limit)
                if payload is None:
                    return
            try:
                getattr(self, handler_name)(match, query, payload)
            except ModuleDisabledError as error:
                self._handle_app_error(error)
            except AppError as error:
                self._handle_app_error(error)
            except NetworkError as error:
                self._error(502, mask_secrets(error))
            except ValueError as error:
                self._handle_value_error(error)
            except sqlite3.Error as error:
                self.log_error("Database operation failed: %s", error)
                self._error(500, "Database operation failed")
            return
        self._error(404, "Not found")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def _static(self, filename: str, content_type: str) -> None:
        try:
            body = _read_web_asset(filename)
        except (OSError, KeyError, zipfile.BadZipFile):
            self._error(500, "Web interface asset is unavailable")
            return
        self._send(200, content_type, body)

    def log_message(self, format: str, *args: object) -> None:
        # Request lines can carry query strings with tokens. Keep the log
        # single-line, bounded and free of credential values (G-1026).
        print(f"garbage-api: {sanitize_log(format % args)}", file=sys.stderr)

    # --- health and workspace ------------------------------------------------

    def api_health(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._json(200, {"status": "ok", "version": __version__})

    def api_overview(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._json(200, overview(self.database_path))

    def api_system(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("settings")
        self._json(200, system_info(self.database_path))

    def api_system_egress(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        # Read-only view of the in-memory egress log kept by offline_guard
        # (host, label and purpose only; never URLs or payloads).
        self._module("settings")
        self._json(200, offline_guard.egress_report())

    def api_search(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("global-search")
        # ``0`` means "use the configured default" for global_search.
        limit = _query_int(query, "limit", 0) or None
        self._json(
            200,
            global_search(
                self.database_path, _query_text(query, "q", ""), limit
            ),
        )

    def api_activities(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("activity-log")
        self._json(
            200,
            list_activities(
                self.database_path,
                investigation_id=_query_text(query, "investigation_id", "") or None,
                limit=_query_int(query, "limit", 50),
                offset=_query_int(query, "offset", 0),
            ),
        )

    # --- investigations ------------------------------------------------------

    def api_investigations_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("investigations")
        self._json(
            200, _page_items(list_investigations(self.database_path), query)
        )

    def api_investigations_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("investigations")
        _reject_unknown_fields(
            payload, {"name", "description", "objective"}, "investigation fields"
        )
        result = create_investigation(
            self.database_path,
            self._text(payload, "name") or "",
            self._text(payload, "description", required=False) or "",
            self._text(payload, "objective", required=False) or "",
        )
        self._json(201, result)

    def api_investigation_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("investigations")
        self._json(200, get_investigation(self.database_path, match.group(1)))

    def api_investigation_patch(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("investigations")
        allowed = {"name", "description", "status", "objective"}
        _reject_unknown_fields(payload, allowed, "investigation fields")
        if not payload:
            raise ValidationError("no investigation fields were provided")
        fields: dict[str, object] = {}
        if "name" in payload:
            fields["name"] = self._text(payload, "name") or ""
        if "description" in payload:
            fields["description"] = self._text(
                payload, "description", required=False
            ) or ""
        if "status" in payload:
            fields["status"] = self._text(payload, "status") or ""
        if "objective" in payload:
            fields["objective"] = self._text(payload, "objective", required=False) or ""
        result = update_investigation(
            self.database_path, match.group(1), **fields
        )
        self._json(200, result)

    def api_investigation_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("investigations")
        self._json(
            200,
            delete_investigation(
                self.database_path,
                match.group(1),
                force=_query_bool(query, "force"),
            ),
        )

    def api_investigation_report(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("report-center")
        self._json(200, build_report(self.database_path, match.group(1)))

    def api_investigation_timeline(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("investigations")
        self._json(200, build_timeline(self.database_path, match.group(1)))

    def api_investigation_export(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("report-center")
        file_format = _query_text(query, "format", "html").strip().lower()
        if file_format in ("stix", "misp", "iocs"):
            self._send_cti_export(match.group(1), file_format, _query_text(query, "tlp", "amber").strip().lower())
            return
        sections = parse_sections(_query_text(query, "sections", "")) if _query_text(query, "sections", "") else None
        report = build_report(self.database_path, match.group(1), sections)
        if file_format == "json":
            body = render_json_report(report)
            content_type = "application/json; charset=utf-8"
            suffix = "json"
        elif file_format == "csv":
            body = render_csv_report(report)
            content_type = "text/csv; charset=utf-8"
            suffix = "csv"
        elif file_format == "markdown":
            body = render_markdown_report(report)
            content_type = "text/markdown; charset=utf-8"
            suffix = "md"
        elif file_format == "html":
            body = render_html_report(report)
            content_type = "text/html; charset=utf-8"
            suffix = "html"
        else:
            raise ValidationError(
                "format must be one of: json, html, csv, markdown, stix, misp, iocs"
            )
        self._send(
            200,
            content_type,
            body.encode("utf-8"),
            {
                "Content-Disposition": _attachment_disposition(
                    _report_filename(report["investigation"]["name"], suffix)
                )
            },
        )

    def _send_cti_export(self, investigation_id: str, file_format: str, tlp: str) -> None:
        self._module("cti-export")
        name = build_report(self.database_path, investigation_id)["investigation"]["name"]
        if file_format == "stix":
            body = json.dumps(build_stix(self.database_path, investigation_id, tlp=tlp)["bundle"], ensure_ascii=False, indent=2)
            content_type, suffix = "application/stix+json; charset=utf-8", "stix.json"
        elif file_format == "misp":
            body = json.dumps(build_misp(self.database_path, investigation_id, tlp=tlp), ensure_ascii=False, indent=2)
            content_type, suffix = "application/json; charset=utf-8", "misp.json"
        else:
            body = build_ioc_csv(self.database_path, investigation_id)
            content_type, suffix = "text/csv; charset=utf-8", "iocs.csv"
        self._send(
            200,
            content_type,
            body.encode("utf-8"),
            {"Content-Disposition": _attachment_disposition(_report_filename(name, suffix).replace("-report.", "-"))},
        )

    def api_investigation_observations(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("investigations")
        observed_at = self._text(payload, "observed_at", required=False)
        result = add_observation(
            self.database_path,
            match.group(1),
            self._text(payload, "title") or "",
            self._text(payload, "content") or "",
            self._text(payload, "source_reference") or "",
            self._text(payload, "collection_basis") or "",
            observed_at,
        )
        self._json(201, result)

    # --- boards and graph ----------------------------------------------------

    def api_board_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("investigation-board")
        self._json(200, get_board(self.database_path, match.group(1)))

    def api_board_put(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("investigation-board")
        self._json(
            200, save_board(self.database_path, match.group(1), payload)
        )

    def api_graph(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("relationship-graph")
        self._json(
            200,
            graph_payload(
                self.database_path,
                investigation_id=_query_text(query, "investigation_id", "") or None,
                entity_type=_query_text(query, "entity_type", "") or None,
                search=_query_text(query, "search", ""),
            ),
        )

    def api_graph_path(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("relationship-graph")
        start = _query_text(query, "from", "")
        goal = _query_text(query, "to", "")
        if not start or not goal:
            raise ValidationError("from and to are required")
        self._json(
            200,
            graph_path(
                self.database_path,
                start_id=start,
                goal_id=goal,
                investigation_id=_query_text(query, "investigation_id", "") or None,
            ),
        )

    def api_investigation_graph(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("relationship-graph")
        self._json(
            200,
            graph_payload(
                self.database_path,
                investigation_id=match.group(1),
                entity_type=_query_text(query, "entity_type", "") or None,
                search=_query_text(query, "search", ""),
            ),
        )

    # --- entities and relationships -----------------------------------------

    def api_entities_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("entities")
        self._json(
            200,
            list_entities(
                self.database_path,
                entity_type=_query_text(query, "entity_type", "") or None,
                search=_query_text(query, "search", ""),
                investigation_id=_query_text(query, "investigation_id", "") or None,
                limit=_query_int(query, "limit", 50),
                offset=_query_int(query, "offset", 0),
            ),
        )

    def api_entity_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("entities")
        allowed = {
            "entity_type",
            "name",
            "identifier",
            "description",
            "source_reference",
            "collection_basis",
            "confidence",
            "verification_status",
        }
        _reject_unknown_fields(payload, allowed, "entity fields")
        self._json(
            201,
            create_entity(
                self.database_path,
                entity_type=payload.get("entity_type"),
                name=payload.get("name", ""),
                identifier=payload.get("identifier", ""),
                description=payload.get("description", ""),
                source_reference=payload.get("source_reference", ""),
                collection_basis=payload.get("collection_basis", "user-provided"),
                confidence=payload.get("confidence", "unconfirmed"),
                verification_status=payload.get("verification_status", "not-verified"),
            ),
        )

    def api_entity_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("entities")
        self._json(200, get_entity(self.database_path, match.group(1)))

    def api_entity_patch(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("entities")
        self._json(
            200, update_entity(self.database_path, match.group(1), payload)
        )

    def api_entity_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("entities")
        self._json(
            200,
            delete_entity(
                self.database_path, match.group(1), force=_query_bool(query, "force")
            ),
        )

    def api_relationships_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("relationships")
        self._json(
            200,
            {
                "items": list_relationships(
                    self.database_path,
                    investigation_id=_query_text(query, "investigation_id", "") or None,
                    entity_id=_query_text(query, "entity_id", "") or None,
                    relationship_type=_query_text(query, "type", "") or None,
                    limit=_query_int(query, "limit", 200),
                ),
                "types": relationship_types(),
            },
        )

    def api_relationship_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("relationships")
        allowed = {
            "source_entity_id",
            "target_entity_id",
            "relationship_type",
            "description",
            "source_reference",
            "confidence",
            "verification_status",
            "investigation_id",
        }
        _reject_unknown_fields(payload, allowed, "relationship fields")
        self._json(
            201,
            create_relationship(
                self.database_path,
                source_entity_id=payload.get("source_entity_id"),
                target_entity_id=payload.get("target_entity_id"),
                relationship_type=payload.get("relationship_type"),
                description=payload.get("description", ""),
                source_reference=payload.get("source_reference", ""),
                confidence=payload.get("confidence", "unconfirmed"),
                verification_status=payload.get("verification_status", "not-verified"),
                investigation_id=payload.get("investigation_id"),
            ),
        )

    def api_relationship_patch(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("relationships")
        self._json(
            200,
            update_relationship(self.database_path, match.group(1), payload),
        )

    def api_relationship_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("relationships")
        self._json(
            200, delete_relationship(self.database_path, match.group(1))
        )

    def api_relationship_types(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("relationships")
        self._json(200, {"types": relationship_types()})

    def api_investigation_entity_link(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("entities")
        self._json(
            200,
            link_entity_to_investigation(
                self.database_path,
                match.group(1),
                self._text(payload, "entity_id") or "",
            ),
        )

    def api_investigation_entity_unlink(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("entities")
        self._json(
            200,
            unlink_entity_from_investigation(
                self.database_path, match.group(1), match.group(2)
            ),
        )

    def api_entity_source_link(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("source-manager")
        self._json(
            200,
            link_source_to_entity(
                self.database_path,
                match.group(1),
                self._text(payload, "source_id") or "",
            ),
        )

    def api_entity_source_unlink(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("source-manager")
        self._json(
            200,
            unlink_source_from_entity(
                self.database_path, match.group(1), match.group(2)
            ),
        )

    # --- sources -------------------------------------------------------------

    def api_sources_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("source-manager")
        self._json(
            200,
            list_sources(
                self.database_path,
                search=_query_text(query, "search", ""),
                category=_query_text(query, "category", "") or None,
                limit=_query_int(query, "limit", 50),
                offset=_query_int(query, "offset", 0),
            ),
        )

    def api_source_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("source-manager")
        allowed = {
            "title",
            "reference",
            "category",
            "description",
            "accessed_at",
            "verification_status",
        }
        _reject_unknown_fields(payload, allowed, "source fields")
        self._json(
            201,
            create_source(
                self.database_path,
                title=payload.get("title"),
                reference=payload.get("reference", ""),
                category=payload.get("category", "other"),
                description=payload.get("description", ""),
                accessed_at=payload.get("accessed_at"),
                verification_status=payload.get("verification_status", "not-verified"),
            ),
        )

    def api_source_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("source-manager")
        self._json(200, get_source(self.database_path, match.group(1)))

    def api_source_patch(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("source-manager")
        self._json(
            200, update_source(self.database_path, match.group(1), payload)
        )

    def api_source_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("source-manager")
        self._json(200, delete_source(self.database_path, match.group(1)))

    def api_investigation_source_link(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("source-manager")
        self._json(
            200,
            link_source_to_investigation(
                self.database_path,
                match.group(1),
                self._text(payload, "source_id") or "",
            ),
        )

    def api_investigation_source_unlink(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("source-manager")
        self._json(
            200,
            unlink_source_from_investigation(
                self.database_path, match.group(1), match.group(2)
            ),
        )

    # --- evidence ------------------------------------------------------------

    def api_evidence_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("evidence")
        self._json(
            200,
            list_evidence(
                self.database_path,
                investigation_id=_query_text(query, "investigation_id", "") or None,
                evidence_type=_query_text(query, "evidence_type", "") or None,
                search=_query_text(query, "search", ""),
                limit=_query_int(query, "limit", 50),
                offset=_query_int(query, "offset", 0),
            ),
        )

    def api_investigation_evidence_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("evidence")
        allowed = {
            "title",
            "evidence_type",
            "description",
            "source_reference",
            "original_name",
            "content_base64",
            "sha256",
            "acquired_at",
        }
        _reject_unknown_fields(payload, allowed, "evidence fields")
        content = payload.get("content_base64")
        data: bytes | None = None
        if content is not None:
            if not isinstance(content, str):
                raise ValidationError("content_base64 must be a string")
            if len(content) > MAX_EVIDENCE_BODY_BYTES:
                raise ValidationError("encoded evidence exceeds the supported limit")
            try:
                data = base64.b64decode(content, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValidationError(
                    "content_base64 must be valid base64"
                ) from exc
            if len(data) > MAX_EVIDENCE_BYTES:
                raise ValidationError("evidence file exceeds the 4 MiB limit")
        record = add_evidence(
            self.database_path,
            match.group(1),
            title=payload.get("title"),
            evidence_type=payload.get("evidence_type", "file"),
            description=payload.get("description", ""),
            source_reference=payload.get("source_reference", ""),
            original_name=payload.get("original_name", ""),
            data=data,
            sha256=payload.get("sha256", ""),
            acquired_at=payload.get("acquired_at"),
            analyze_image=self._module_enabled("image-intelligence"),
        )
        self._json(201, record)

    def api_evidence_get_one(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("evidence")
        self._json(200, get_evidence(self.database_path, match.group(1)))

    def api_evidence_verify(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("evidence")
        self._json(200, verify_evidence(self.database_path, match.group(1)))

    def api_evidence_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("evidence")
        self._json(200, delete_evidence(self.database_path, match.group(1)))

    def api_evidence_download(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("evidence")
        data, _media_type, original_name, _is_image = read_evidence_file(
            self.database_path, match.group(1), purpose="downloaded"
        )
        self._send(
            200,
            "application/octet-stream",
            data,
            {"Content-Disposition": _attachment_disposition(original_name)},
        )

    def api_evidence_capture(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("evidence")
        self._json(201, preservation.capture_url(self.database_path, match.group(1), payload))

    def api_evidence_package(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("evidence")
        data, name = preservation.export_package(self.database_path, match.group(1))
        self._send(200, "application/zip", data, {"Content-Disposition": _attachment_disposition(name)})

    def api_evidence_verify_all(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("evidence")
        self._json(200, preservation.verify_all(self.database_path))

    def api_geo_export(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("geoint")
        case = _query_text(query, "investigation_id", "").strip() or None
        kind = _query_text(query, "format", "geojson")
        points = geo_points(self.database_path, investigation_id=case)["points"]
        if kind == "kml":
            self._send(200, "application/vnd.google-earth.kml+xml", geoint.to_kml(points, "GARBAGE").encode("utf-8"),
                       {"Content-Disposition": _attachment_disposition("garbage-geoint.kml")})
        elif kind == "geojson":
            self._send(200, "application/geo+json", json.dumps(geoint.to_geojson(points), ensure_ascii=False).encode("utf-8"),
                       {"Content-Disposition": _attachment_disposition("garbage-geoint.geojson")})
        else:
            raise ValidationError("format must be geojson or kml")

    def api_geo_point_post(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._json(201, geoint.add_point(self.database_path, match.group(1), payload))

    def api_geo_point_delete(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        geoint.delete_point(self.database_path, match.group(1))
        self._json(200, {"deleted": match.group(1)})

    def api_intel_compare(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("intel-orchestrator")
        if not isinstance(payload, dict) or set(payload) - {"run_a", "run_b"}:
            raise ValidationError("send {run_a, run_b}")
        self._json(200, compare.compare_runs(self.database_path, str(payload.get("run_a") or ""), str(payload.get("run_b") or "")))

    def api_ai_sessions_get(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(
            200, _page_items(ai_agent.list_sessions(self.database_path), query)
        )

    def api_ai_sessions_post(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._json(201, ai_agent.start_session(self.database_path, payload))

    def api_ai_session_get(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, ai_agent.get_session(self.database_path, match.group(1)))

    def api_ai_test(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("intel-orchestrator")
        self._json(200, ai_agent.test_connection(self.database_path))

    def api_evidence_preview(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("evidence")
        data, media_type, original_name, is_image = read_evidence_file(
            self.database_path, match.group(1), purpose="previewed"
        )
        if not is_image:
            raise ConflictError("preview is only available for image evidence")
        self._send(
            200,
            media_type,
            data,
            {"Content-Disposition": _attachment_disposition(original_name, inline=True)},
        )

    # --- file intelligence ----------------------------------------------------

    def api_file_analyses_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("file-intelligence")
        self._json(
            200,
            list_file_analyses(
                self.database_path,
                investigation_id=_query_text(query, "investigation_id", "") or None,
                limit=_query_int(query, "limit", 50),
            ),
        )

    def api_live_check_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("live-check")
        _reject_unknown_fields(payload, {"url", "screenshot", "javascript", "investigation_id"}, "fields")
        self._json(201, live_check.run(
            self.database_path, url=payload.get("url"), take_screenshot=payload.get("screenshot", True),
            javascript=payload.get("javascript", False), investigation_id=payload.get("investigation_id"),
        ))

    def api_live_checks(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("live-check")
        self._json(200, live_check.history(self.database_path, _query_text(query, "url", ""), _query_int(query, "limit", 20)))

    def api_live_check_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("live-check")
        self._json(200, live_check.get(self.database_path, match.group(1)))

    def api_live_check_screenshot(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("live-check")
        self._send(200, "image/png", live_check.image(self.database_path, match.group(1)), {"Content-Disposition": _attachment_disposition(f"captura-{match.group(1)[:8]}.png", inline=True)})

    def api_email_analysis(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("file-intelligence")
        raw = payload.get("raw")
        if not isinstance(raw, str) or not raw.strip():
            raise ValidationError("raw must be the message or its headers as text")
        if len(raw) > 2 * 1024 * 1024:
            raise ValidationError("the message is larger than 2 MiB")
        self._json(200, email_analysis.analyse(raw.encode("utf-8", "replace")))

    def api_file_analysis_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("file-intelligence")
        allowed = {"filename", "content_base64", "investigation_id", "perceptual"}
        _reject_unknown_fields(payload, allowed, "file analysis fields")
        content = payload.get("content_base64")
        if not isinstance(content, str) or not content:
            raise ValidationError("content_base64 is required")
        try:
            data = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValidationError("content_base64 must be valid base64") from exc
        if len(data) > MAX_FILE_BYTES:
            raise ValidationError("file exceeds the 4 MiB analysis limit")
        filename = payload.get("filename", "")
        if not isinstance(filename, str):
            raise ValidationError("filename must be a string")
        investigation_id = payload.get("investigation_id") or None
        if investigation_id is not None and not isinstance(investigation_id, str):
            raise ValidationError("investigation_id must be a string")
        self._json(
            201,
            analyze_file(
                self.database_path,
                data=data,
                filename=filename,
                investigation_id=investigation_id,
                perceptual=payload.get("perceptual"),
            ),
        )

    def api_file_analysis_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("file-intelligence")
        self._json(200, get_file_analysis(self.database_path, match.group(1)))

    def api_yara_list(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("file-intelligence")
        self._module("yara-rules")
        self._json(200, _page_items(list_rulesets(self.database_path), query))

    def api_yara_create(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("file-intelligence")
        self._module("yara-rules")
        _reject_unknown_fields(payload, {"name", "description", "source", "enabled"}, "rule set fields")
        self._json(
            201,
            create_ruleset(
                self.database_path,
                name=payload.get("name"),
                description=payload.get("description", ""),
                source=payload.get("source"),
                enabled=payload.get("enabled", True),
            ),
        )

    def api_yara_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("file-intelligence")
        self._module("yara-rules")
        self._json(200, get_ruleset(self.database_path, match.group(1)))

    def api_yara_patch(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("file-intelligence")
        self._module("yara-rules")
        _reject_unknown_fields(payload, {"name", "description", "source", "enabled"}, "rule set fields")
        if not payload:
            raise ValidationError("no rule set fields were provided")
        self._json(200, update_ruleset(self.database_path, match.group(1), **payload))

    def api_yara_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("file-intelligence")
        self._module("yara-rules")
        self._json(200, delete_ruleset(self.database_path, match.group(1)))

    def api_yara_test(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("file-intelligence")
        self._module("yara-rules")
        _reject_unknown_fields(payload, {"source", "content_base64"}, "test fields")
        source = payload.get("source")
        if not isinstance(source, str):
            raise ValidationError("source must be a string")
        content = payload.get("content_base64")
        if content in (None, ""):
            self._json(200, check_source(source))
            return
        if not isinstance(content, str):
            raise ValidationError("content_base64 must be a string")
        try:
            data = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValidationError("content_base64 must be valid base64") from exc
        if not data or len(data) > MAX_FILE_BYTES:
            raise ValidationError("file must be between 1 byte and 4 MiB")
        self._json(200, test_source(source, data))

    def api_file_similar_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("file-intelligence")
        self._json(
            200,
            similar_file_analyses(
                self.database_path, match.group(1), limit=_query_int(query, "limit", 20)
            ),
        )

    # --- indicators, settings, modules, CISA KEV -----------------------------

    def api_indicators_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("indicator-engine")
        self._json(
            200,
            unified_indicators(
                self.database_path,
                investigation_id=_query_text(query, "investigation_id", "") or None,
                indicator_type=_query_text(query, "type", "") or None,
                search=_query_text(query, "search", ""),
                limit=_query_int(query, "limit", 200),
            ),
        )

    def api_triage_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("indicator-engine")
        _reject_unknown_fields(payload, {"text"}, "triage fields")
        self._json(
            200,
            triage_indicators(self.database_path, text=payload.get("text")),
        )

    def api_indicator_inspect(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("indicator-engine")
        value = _query_text(query, "value", "").strip()
        if not value:
            raise ValidationError("value is required")
        self._json(
            200,
            inspect_local_indicator(
                self.database_path,
                value=value,
                investigation_id=_query_text(query, "investigation_id", "") or None,
            ),
        )

    def api_investigation_coverage(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("investigations")
        self._json(200, case_coverage(self.database_path, match.group(1)))

    def api_indicator_assessment(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("indicator-engine")
        allowed = {"indicator_type", "value", "verification_status", "note"}
        _reject_unknown_fields(payload, allowed, "assessment fields")
        self._json(
            200,
            set_indicator_assessment(
                self.database_path,
                indicator_type=payload.get("indicator_type"),
                value=payload.get("value"),
                verification_status=payload.get("verification_status"),
                note=payload.get("note", ""),
            ),
        )

    def api_settings_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("settings")
        self._json(200, get_settings(self.database_path))

    def api_settings_patch(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("settings")
        self._json(200, update_settings(self.database_path, payload))

    def api_modules_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("module-manager")
        self._json(200, _page_items(list_modules(self.database_path), query))

    def api_module_patch(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("module-manager")
        _reject_unknown_fields(payload, {"state"}, "module fields")
        if "state" not in payload:
            raise ValidationError("provide a module state")
        self._json(
            200,
            set_module_state(self.database_path, match.group(1), payload["state"]),
        )

    # --- utilidades locais (somente diagnóstico, sem dados de pessoas) -------

    def api_utilities_schema_audit(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("settings")
        self._json(
            200, _diagnostic_payload(schema_audit.audit_schema(self.database_path))
        )

    def api_utilities_schema_migrations(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("settings")
        self._json(
            200,
            _diagnostic_payload(
                schema_audit.check_idempotent_migrations(self.database_path)
            ),
        )

    def api_utilities_schema_wal(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("settings")
        self._json(
            200, _diagnostic_payload(schema_audit.wal_report(self.database_path))
        )

    def api_utilities_deletion_verify(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("settings")
        _reject_unknown_fields(payload, {"report"}, "deletion audit fields")
        if "report" not in payload:
            raise ValidationError("provide a deletion report")
        valid = deletion_audit.verify_deletion_report(
            payload.get("report"), self.database_path
        )
        self._json(
            200,
            {
                "valid": valid,
                "reasons": (
                    [] if valid else ["relatório inválido ou divergente do banco local"]
                ),
            },
        )

    def api_utilities_deletion_report(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("settings")
        _reject_unknown_fields(
            payload, {"investigation_id", "actor"}, "deletion audit fields"
        )
        investigation_id = self._text(payload, "investigation_id") or ""
        # A interface nunca escolhe quem assina o relatório: ator genérico.
        actor = payload.get("actor", "interface")
        if actor != "interface":
            raise ValidationError("actor must be 'interface'")
        report = deletion_audit.deletion_report(
            self.database_path, investigation_id, actor=actor
        )
        self._json(200, report)

    def api_utilities_parser_cache_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("settings")
        cache = _parser_cache_for(self)
        data = cache.stats()
        keys = []
        for key in cache.keys():
            metadata = cache.metadata(key) or {}
            # Nenhum payload é lido: apenas metadados já sem dados de entrada.
            keys.append(
                {
                    "identifier": metadata.get("key", key.identifier),
                    "input_sha256": metadata.get("input_sha256", key.input_sha256),
                    "parser_version": metadata.get("parser_version", key.parser_version),
                    "options_sha256": metadata.get("options_sha256", key.options_sha256),
                    "created_at": metadata.get("created_at"),
                    "last_access": metadata.get("last_access"),
                    "size_bytes": metadata.get("size_bytes", 0),
                }
            )
        data["keys"] = keys
        self._json(200, data)

    def api_utilities_parser_cache_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("settings")
        cache = _parser_cache_for(self)
        if "identifier" in query:
            identifier = _query_text(query, "identifier", "")
            if not _CACHE_ID_PATTERN.fullmatch(identifier):
                raise ValidationError(
                    "identifier must be a 64-character hexadecimal digest"
                )
            key = CacheKey(
                input_sha256="",
                parser_version="",
                options_sha256="",
                identifier=identifier,
            )
            removed = 1 if cache.invalidate(key) else 0
        else:
            removed = cache.clear()
        self._json(200, {"removed": removed})

    def api_cisa_kev_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("cisa-kev")
        self._json(
            200,
            list_cached(
                self.database_path,
                search=_query_text(query, "search", ""),
                limit=_query_int(query, "limit", 25),
            ),
        )

    # --- MITRE ATT&CK --------------------------------------------------------

    def api_attack_status(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, attack.status(self.database_path))

    def api_attack_refresh(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        try:
            self._json(200, attack.refresh(self.database_path))
        except attack.AttackError as exc:
            self._error(502, str(exc))

    def api_attack_matrix(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, attack.matrix(self.database_path, investigation_id=_query_text(query, "investigation_id", "") or None))

    def api_attack_technique(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        detail = attack.technique(self.database_path, match.group(1))
        if self._module_enabled("sigma-rules"):
            # Detection rules for this technique, when the Sigma set is loaded.
            found = sigma.search(self.database_path, technique=detail["id"], limit=15)
            detail["sigma"] = {"total": found["total"], "items": found["items"], "license": found["license"]}
        self._json(200, detail)

    def api_attack_groups(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, actors.groups(self.database_path, query=_query_text(query, "q", ""), limit=_query_int(query, "limit", 200)))

    def api_attack_group(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, actors.group(self.database_path, match.group(1)))

    def api_case_actors(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, actors.case_overlap(self.database_path, match.group(1), limit=_query_int(query, "limit", 10)))

    def api_attack_search(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, attack.search(self.database_path, _query_text(query, "q", "")))

    def api_case_techniques(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, attack.case_techniques(self.database_path, match.group(1)))

    def api_case_technique_link(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("attack-matrix")
        _reject_unknown_fields(payload, {"technique_id", "note", "source"}, "technique fields")
        source = payload.get("source", "analyst")
        if source not in ("analyst", "suggestion"):
            raise ValidationError("source must be analyst or suggestion")
        self._json(201, attack.link(self.database_path, match.group(1), payload.get("technique_id"), note=payload.get("note", ""), source=source))

    def api_case_technique_unlink(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, attack.unlink(self.database_path, match.group(1), match.group(2)))

    def api_case_technique_suggestions(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("attack-matrix")
        self._json(200, attack.suggestions(self.database_path, match.group(1)))

    def api_cisa_kev_refresh(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("cisa-kev")
        force = payload.get("force", False)
        if not isinstance(force, bool):
            raise ValidationError("force must be a boolean")
        try:
            result = refresh_cisa_kev(self.database_path, force=force)
        except CisaKevError as exc:
            status = (
                429
                if str(exc).startswith("CISA KEV refresh was rate-limited")
                else 502
            )
            self._error(status, str(exc))
            return
        self._json(200, result)

    def api_intel_connectors(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("intel-orchestrator")
        self._json(
            200, _page_items(list_connectors(self.database_path), query)
        )

    def api_intel_connector_put(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("intel-orchestrator")
        _reject_unknown_fields(payload, {"enabled"}, "connector fields")
        self._json(200, set_connector_enabled(self.database_path, match.group(1), payload.get("enabled")))

    def api_intel_run_cancel(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("intel-orchestrator")
        self._json(200, cancel_run(self.database_path, match.group(1)))

    # --- Sniper ---------------------------------------------------------------

    def api_sniper_catalog(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("sniper")
        self._json(200, sniper.describe(self.database_path))

    def api_sniper_searches(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("sniper")
        self._json(200, sniper.list_searches(self.database_path, limit=_query_int(query, "limit", 50)))

    def api_sniper_search_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("sniper")
        allowed = {"value", "type", "purpose", "legal_basis", "requested_by", "investigation_id", "async",
                   *sniper.DEFAULTS, "categories", "connectors"}
        _reject_unknown_fields(payload, allowed, "sniper fields")
        background = payload.get("async", True)
        if not isinstance(background, bool):
            raise ValidationError("async must be a boolean")
        options = {key: payload[key] for key in (*sniper.DEFAULTS, "categories", "connectors") if key in payload}
        self._json(
            202 if background else 201,
            sniper.start_search(
                self.database_path,
                value=payload.get("value"),
                query_type=payload.get("type"),
                purpose=payload.get("purpose"),
                legal_basis=payload.get("legal_basis", ""),
                requested_by=payload.get("requested_by"),
                investigation_id=payload.get("investigation_id"),
                options=options,
                wait=not background,
            ),
        )

    def api_sniper_search_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("sniper")
        include_raw = _query_text(query, "raw", "") in {"1", "true"}
        self._json(200, sniper.get_search(self.database_path, match.group(1), include_raw=include_raw))

    def api_sniper_search_cancel(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("sniper")
        self._json(200, sniper.cancel_search(self.database_path, match.group(1)))

    def api_sniper_search_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("sniper")
        self._json(200, sniper.delete_search(self.database_path, match.group(1), reason="deleted on request (LGPD)"))

    def api_sniper_search_promote(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("sniper")
        self._json(200, sniper.promote_to_case(self.database_path, match.group(1), payload.get("investigation_id")))

    def api_sniper_search_export(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("sniper")
        file_format = _query_text(query, "format", "json")
        if file_format not in sniper_report.FORMATS:
            raise ValidationError(f"format must be one of: {', '.join(sniper_report.FORMATS)}")
        content_type, render = sniper_report.FORMATS[file_format]
        report = sniper_report.build(self.database_path, match.group(1))
        with _connection(self.database_path) as connection:
            record_activity(connection, action="export", target_type="sniper_search", target_id=match.group(1),
                            investigation_id=report["search"]["investigation_id"], summary=f"Sniper report exported as {file_format}")
        self._send(
            200,
            content_type,
            render(report),
            {"Content-Disposition": _attachment_disposition(f"sniper-{match.group(1)[:8]}.{file_format}")},
        )

    # --- OSINT Investigation ----------------------------------------------------

    def api_osint_catalog(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("osint-investigation")
        self._json(200, osint.describe(self.database_path))

    # --- Catálogo público (/api/catalog/*) -----------------------------------
    # Leitura pura sobre os catálogos estáticos; sem banco e sem guarda de
    # módulo. As rotas de detalhe devolvem 404 (NOT_FOUND) quando o nome não
    # existe; filtros inválidos devolvem 400 (VALIDATION_ERROR).

    def api_catalog_stats(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        from .modules import catalog_data, osint_sources2_registry, osint_sources_registry

        groups: dict[str, int] = {group: 0 for group in _CATALOG_GROUPS}
        for item in _catalog_candidates():
            groups[item["group"]] += 1
        self._json(
            200,
            {
                "ok": True,
                "candidates": len(_catalog_candidates()),
                "osint": len(_catalog_osint()),
                "sources": len(osint_sources_registry.list_sources())
                + len(osint_sources2_registry.list_sources()),
                "sources_mapped": len(catalog_data.MAPPED_SOURCES),
                "groups": groups,
            },
        )

    def api_catalog_candidates(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        group = _catalog_choice(query, "group", _CATALOG_GROUPS)
        priority = _catalog_choice(
            query, "priority", _CATALOG_PRIORITIES, aliases={"média": "media"}
        )
        search = _query_text(query, "q", "")
        items = [
            {
                "name": item["name"],
                "module": item["module"],
                "group": item["group"],
                "priority": item["priority"],
                "summary": item["summary"],
            }
            for item in _catalog_candidates()
            if (not group or item["group"] == group)
            and (not priority or item["priority"] == priority)
            and _catalog_match(search, item["name"], item["module"], item["summary"])
        ]
        page, limit, offset = _catalog_page(items, query, default_limit=50)
        self._json(
            200,
            {"ok": True, "total": len(items), "limit": limit, "offset": offset, "items": page},
        )

    def api_catalog_candidate_get(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        name = match.group(1)
        for item in _catalog_candidates():
            if item["name"] == name:
                self._json(
                    200,
                    {
                        "ok": True,
                        "function": {
                            "name": item["name"],
                            "module": item["module"],
                            "group": item["group"],
                            "priority": item["priority"],
                            "summary": item["summary"],
                            "docstring": item["docstring"],
                        },
                    },
                )
                return
        raise NotFoundError(f"candidate function not found: {name}")

    def api_catalog_osint(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        module = _query_text(query, "module", "").strip()
        search = _query_text(query, "q", "")
        items = [
            {"name": item["name"], "module": item["module"], "summary": item["summary"]}
            for item in _catalog_osint()
            if (not module or module.casefold() in item["module"].casefold())
            and _catalog_match(search, item["name"], item["module"], item["summary"])
        ]
        page, _, _ = _catalog_page(items, query, default_limit=None)
        self._json(200, {"ok": True, "total": len(items), "items": page})

    def api_catalog_osint_get(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        name = match.group(1)
        for item in _catalog_osint():
            if item["name"] == name:
                self._json(
                    200,
                    {
                        "ok": True,
                        "function": {
                            "name": item["name"],
                            "module": item["module"],
                            "group": item["group"],
                            "summary": item["summary"],
                            "docstring": item["docstring"],
                        },
                    },
                )
                return
        raise NotFoundError(f"osint function not found: {name}")

    def api_catalog_sources(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        status = _catalog_choice(
            query, "status", ("ligada", "mapeada", "todas")
        ) or "ligada"
        area = _query_text(query, "area", "").strip()
        search = _query_text(query, "q", "")
        items = [
            {
                "name": item["name"],
                "area": item["area"],
                "url": item["url"],
                "needs_key": item["needs_key"],
                "status": item["status"],
            }
            for item in _catalog_sources_all()
            if (status == "todas" or item["status"] == status)
            and (not area or item["area"].casefold() == area.casefold())
            and _catalog_match(search, item["name"], item["area"], item["summary"])
        ]
        page, _, _ = _catalog_page(items, query, default_limit=None)
        self._json(200, {"ok": True, "total": len(items), "items": page})

    def api_catalog_source_get(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        name = unquote(match.group(1)).strip()
        wanted = name.casefold()
        for item in _catalog_sources_all():
            if item["name"].casefold() == wanted or (
                item["source_key"] and item["source_key"].casefold() == wanted
            ):
                self._json(
                    200,
                    {
                        "ok": True,
                        "source": {
                            "name": item["name"],
                            "area": item["area"],
                            "url": item["url"],
                            "needs_key": item["needs_key"],
                            "status": item["status"],
                            "summary": item["summary"],
                        },
                    },
                )
                return
        raise NotFoundError(f"source not found: {name}")

    def api_catalog_phone(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        # POST so the number never appears in the request log line.
        from .modules.osint_phone2_aggregator import phone2_full_hints

        if not isinstance(payload, dict):
            raise ValidationError("o corpo precisa ser um objeto JSON")
        _reject_unknown_fields(payload, {"number"}, "phone fields")
        number = payload.get("number")
        if not isinstance(number, str) or not number.strip():
            raise ValidationError("informe o número no campo number")
        self._json(200, {"ok": True, "phone": phone2_full_hints(number.strip())})

    def api_intel_phone_mentions(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        # POST so the number never appears in the request log line.
        from .modules.phone_mentions import phone_mentions

        if not isinstance(payload, dict):
            raise ValidationError("o corpo precisa ser um objeto JSON")
        _reject_unknown_fields(payload, {"number"}, "phone fields")
        number = payload.get("number")
        if not isinstance(number, str) or not number.strip():
            raise ValidationError("informe o número no campo number")
        result = phone_mentions(number.strip(), database=self.database_path)
        self._json(200, {"ok": True, **result})

    def api_osint_detect(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        # POST so the value never appears in the request log line.
        self._module("osint-investigation")
        _reject_unknown_fields(payload, {"value", "type"}, "detect fields")
        self._json(200, osint_detect_target(payload.get("value"), payload.get("type") or None))

    def api_osint_list(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("osint-investigation")
        self._json(200, osint.list_investigations(self.database_path, limit=_query_int(query, "limit", 50)))

    def api_osint_create(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("osint-investigation")
        _reject_unknown_fields(payload, {"target", "type", "purpose", "legal_basis", "title", "tags",
                                         "investigation_id", "options", "async"}, "OSINT fields")
        background = payload.get("async", True)
        if not isinstance(background, bool):
            raise ValidationError("async must be a boolean")
        result = osint.create(
            self.database_path, target=payload.get("target"), target_type=payload.get("type") or None,
            purpose=payload.get("purpose"), legal_basis=payload.get("legal_basis", ""), title=payload.get("title", ""),
            tags=payload.get("tags"), investigation_id=payload.get("investigation_id"), options=payload.get("options"),
            wait=not background,
        )
        self._json(202 if background else 201, result)

    def api_osint_get(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("osint-investigation")
        self._json(200, osint.get(self.database_path, match.group(1)))

    def api_osint_delete(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("osint-investigation")
        self._json(200, osint.delete(self.database_path, match.group(1)))

    def api_osint_run(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("osint-investigation")
        _reject_unknown_fields(payload, {"use_cache", "async"}, "run fields")
        use_cache = payload.get("use_cache", True)
        background = payload.get("async", True)
        if not isinstance(use_cache, bool) or not isinstance(background, bool):
            raise ValidationError("use_cache and async must be booleans")
        self._json(202 if background else 200,
                   osint.start_run(self.database_path, match.group(1), wait=not background, use_cache=use_cache))

    def api_osint_cancel(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("osint-investigation")
        self._json(200, osint.cancel(self.database_path, match.group(1)))

    def api_osint_note(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("osint-investigation")
        _reject_unknown_fields(payload, {"body"}, "note fields")
        self._json(201, osint.add_note(self.database_path, match.group(1), payload.get("body")))

    def api_osint_tags(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("osint-investigation")
        _reject_unknown_fields(payload, {"tags"}, "tag fields")
        self._json(200, osint.set_tags(self.database_path, match.group(1), payload.get("tags")))

    def api_osint_relation(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("osint-investigation")
        _reject_unknown_fields(payload, {"key", "decision", "note"}, "relation fields")
        self._json(200, osint.review_relation(self.database_path, match.group(1), payload.get("key"),
                                              payload.get("decision"), payload.get("note", "")))

    def api_osint_file(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("osint-investigation")
        _reject_unknown_fields(payload, {"filename", "content_base64", "lookup"}, "file fields")
        content = payload.get("content_base64")
        if not isinstance(content, str) or not content:
            raise ValidationError("content_base64 is required")
        try:
            data = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValidationError("content_base64 must be valid base64") from exc
        self._json(201, osint.attach_file(self.database_path, match.group(1), filename=payload.get("filename", ""), data=data,
                                          lookup=payload.get("lookup", False)))

    def api_osint_export(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("osint-investigation")
        file_format = _query_text(query, "format", "json")
        if file_format not in ("json", "csv", "html"):
            raise ValidationError("format must be one of: json, csv, html")
        content_type, body = osint.export(self.database_path, match.group(1), file_format)
        self._send(200, content_type, body,
                   {"Content-Disposition": _attachment_disposition(f"osint-{match.group(1)[:8]}.{file_format}")})

    # --- Authorized people registry ---------------------------------------------
    # Every route but status, setup and unlock checks the session token in
    # the API itself, not only in the interface. Personal data travels only in
    # bodies, never in URLs, so the request log never holds it.

    def _registry_token(self) -> str:
        return self.headers.get("X-Garbage-Registry-Token", "") or ""

    def api_registry_status(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("person-registry")
        self._json(200, registry.status(self.database_path, self._registry_token()))

    def api_registry_setup(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("person-registry")
        _reject_unknown_fields(payload, {"passphrase"}, "setup fields")
        self._json(201, registry.setup(self.database_path, payload.get("passphrase")))

    def api_registry_unlock(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("person-registry")
        _reject_unknown_fields(payload, {"passphrase"}, "unlock fields")
        self._json(200, registry.unlock(self.database_path, payload.get("passphrase")))

    def api_registry_lock(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("person-registry")
        self._json(200, registry.lock(self._registry_token()))

    def api_registry_list(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("person-registry")
        self._json(200, registry.list_people(self.database_path, self._registry_token()))

    def api_registry_search(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("person-registry")
        _reject_unknown_fields(payload, {"query"}, "search fields")
        text = payload.get("query", "")
        if not isinstance(text, str):
            raise ValidationError("query must be a string")
        self._json(200, registry.list_people(self.database_path, self._registry_token(), query=text))

    def api_registry_create(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("person-registry")
        self._json(201, registry.create(self.database_path, self._registry_token(), payload))

    def api_registry_get(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("person-registry")
        self._json(200, registry.get_person(self.database_path, self._registry_token(), match.group(1)))

    def api_registry_update(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("person-registry")
        self._json(200, registry.update(self.database_path, self._registry_token(), match.group(1), payload))

    def api_registry_delete(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("person-registry")
        self._json(200, registry.delete(self.database_path, self._registry_token(), match.group(1)))

    def api_registry_revoke(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("person-registry")
        _reject_unknown_fields(payload, {"note"}, "revoke fields")
        self._json(200, registry.revoke(self.database_path, self._registry_token(), match.group(1), payload.get("note", "")))

    def api_registry_export(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("person-registry")
        data = registry.export_person(self.database_path, self._registry_token(), match.group(1))
        self._send(200, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"),
                   {"Content-Disposition": _attachment_disposition(f"registro-{match.group(1)[:8]}.json")})

    def api_analytics(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("analytics")
        self._json(
            200,
            workspace_analytics(
                self.database_path,
                investigation_id=_query_text(query, "investigation_id", "") or None,
                days=_query_int(query, "days", 30),
            ),
        )

    # --- MISP and OpenCTI -------------------------------------------------------

    def api_monitor_webhook(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("monitoring")
        self._json(200, monitoring.webhook(self.database_path))

    def api_monitor_webhook_put(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("monitoring")
        self._json(200, monitoring.set_webhook(self.database_path, url=payload.get("url"), kind=payload.get("format", "json")))

    def api_monitor_webhook_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("monitoring")
        self._json(200, monitoring.delete_webhook(self.database_path))

    def api_monitor_webhook_test(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("monitoring")
        self._json(200, monitoring.test_webhook(self.database_path))

    def api_cti_platforms(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("cti-exchange")
        self._json(200, cti_platforms.status(self.database_path))

    def api_cti_platform_put(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("cti-exchange")
        _reject_unknown_fields(payload, {"url", "private", "key"}, "fields")
        self._json(200, cti_platforms.configure(self.database_path, match.group(1), url=payload.get("url"), private=payload.get("private", False), key=payload.get("key")))

    def api_cti_platform_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("cti-exchange")
        self._json(200, cti_platforms.remove(self.database_path, match.group(1)))

    def api_cti_platform_check(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("cti-exchange")
        try:
            self._json(200, cti_platforms.check(self.database_path, match.group(1)))
        except NetworkError as exc:
            self._error(502, str(exc))

    def api_case_push(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("cti-exchange")
        try:
            self._json(201, cti_platforms.push_case(self.database_path, match.group(2), match.group(1), tlp=payload.get("tlp", "amber")))
        except NetworkError as exc:
            self._error(502, str(exc))

    def api_case_pushes(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("cti-exchange")
        self._json(
            200,
            _page_items(
                cti_platforms.pushes(self.database_path, match.group(1)), query
            ),
        )

    # --- AI assistant -----------------------------------------------------------

    def api_assistant_status(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("ai-assistant")
        self._json(200, assistant.status(self.database_path))

    def api_assistant_config(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("ai-assistant")
        _reject_unknown_fields(payload, {"model"}, "fields")
        self._json(200, assistant.set_model(self.database_path, payload.get("model")))

    def api_assistant_models(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("ai-assistant")
        try:
            self._json(200, assistant.list_models())
        except (assistant.AssistantError, NetworkError) as exc:
            self._error(502, str(exc))

    def api_assistant_start(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("ai-assistant")
        self._json(201, assistant.start_conversation(self.database_path, payload.get("content"), payload.get("context")))

    def api_assistant_conversation(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("ai-assistant")
        self._json(200, assistant.get_conversation(self.database_path, match.group(1)))

    def api_assistant_conversation_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("ai-assistant")
        self._json(200, assistant.delete_conversation(self.database_path, match.group(1)))

    def api_assistant_message(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("ai-assistant")
        self._json(200, assistant.send_message(self.database_path, match.group(1), payload.get("content"), payload.get("context")))

    def api_assistant_confirm(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("ai-assistant")
        self._json(200, assistant.confirm(self.database_path, match.group(1), payload.get("message_id"), payload.get("approve")))

    def api_assistant_stop(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("ai-assistant")
        self._json(200, assistant.stop(self.database_path, match.group(1)))

    def api_assistant_files(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("ai-assistant")
        self._json(
            200, _page_items(assistant.list_files(self.database_path), query)
        )

    def api_assistant_file_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("ai-assistant")
        name = unquote(match.group(1))
        text = assistant.read_file(self.database_path, name)
        # Always a download: the model wrote it, so it is never rendered here.
        self._send(200, "application/octet-stream", text.encode("utf-8"), {"Content-Disposition": _attachment_disposition(name)})

    def api_assistant_file_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("ai-assistant")
        self._json(200, assistant.delete_file(self.database_path, unquote(match.group(1))))

    def api_intel_keys(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("intel-orchestrator")
        self._json(200, _page_items(list_keys(self.database_path), query))

    def api_intel_key_put(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("intel-orchestrator")
        _reject_unknown_fields(payload, {"key"}, "key fields")
        self._json(200, set_key(self.database_path, match.group(1), payload.get("key")))

    def api_intel_key_delete(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("intel-orchestrator")
        self._json(200, delete_key(self.database_path, match.group(1)))

    def api_intel_detect(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("intel-orchestrator")
        value = _query_text(query, "value", "").strip()
        if not value:
            raise ValidationError("value is required")
        self._json(200, detect_artifact(value))

    def api_intel_runs_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("intel-orchestrator")
        self._json(200, list_runs(self.database_path, limit=_query_int(query, "limit", 25)))

    def api_intel_run_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("intel-orchestrator")
        self._json(200, get_run(self.database_path, match.group(1)))

    def api_intel_runs_post(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("intel-orchestrator")
        allowed = {"value", "type", "connectors", "investigation_id", "use_cache", "async"}
        _reject_unknown_fields(payload, allowed, "intel run fields")
        use_cache = payload.get("use_cache", True)
        if not isinstance(use_cache, bool):
            raise ValidationError("use_cache must be a boolean")
        background = payload.get("async", False)
        if not isinstance(background, bool):
            raise ValidationError("async must be a boolean")
        self._json(
            202 if background else 201,
            run_query(
                self.database_path,
                value=payload.get("value"),
                query_type=payload.get("type"),
                connector_ids=payload.get("connectors"),
                investigation_id=payload.get("investigation_id"),
                use_cache=use_cache,
                wait=not background,
            ),
        )

    def api_intel_run_record(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("intel-orchestrator")
        self._module("investigations")
        _reject_unknown_fields(payload, {"investigation_id", "connectors"}, "record fields")
        self._json(
            201,
            record_run_observation(
                self.database_path,
                match.group(1),
                investigation_id=payload.get("investigation_id"),
                connector_ids=payload.get("connectors"),
            ),
        )

    def api_intel_run_promote(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("intel-orchestrator")
        self._module("entities")
        _reject_unknown_fields(payload, {"source_entity_id", "items", "investigation_id"}, "promote fields")
        self._json(
            201,
            promote_results(
                self.database_path,
                match.group(1),
                source_entity_id=payload.get("source_entity_id"),
                items=payload.get("items"),
                investigation_id=payload.get("investigation_id"),
            ),
        )

    # --- Transforms and entity resolution -------------------------------------

    def api_transforms_get(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("transforms")
        self._json(
            200,
            list_transforms(self.database_path, entity_id=_query_text(query, "entity_id", "") or None),
        )

    def api_transforms_run(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("transforms")
        self._module("intel-orchestrator")
        self._module("entities")
        _reject_unknown_fields(payload, {"entity_id", "transforms", "investigation_id", "parameters"}, "transform fields")
        self._json(
            201,
            run_transforms(
                self.database_path,
                entity_id=payload.get("entity_id"),
                transform_ids=payload.get("transforms"),
                investigation_id=payload.get("investigation_id"),
                parameters=payload.get("parameters"),
            ),
        )

    def api_entity_transforms(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("transforms")
        self._json(
            200,
            entity_history(self.database_path, match.group(1), limit=_query_int(query, "limit", 50)),
        )

    # --- TAXII and Sigma ------------------------------------------------------

    def api_taxii_servers(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, _page_items(taxii.list_servers(self.database_path), query))

    def api_taxii_server_add(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        _reject_unknown_fields(payload, {"name", "discovery_url", "username", "password"}, "TAXII fields")
        self._json(201, taxii.add_server(self.database_path, name=payload.get("name"), discovery_url=payload.get("discovery_url"),
                                         username=payload.get("username", ""), password=payload.get("password", "")))

    def api_taxii_server_delete(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, taxii.delete_server(self.database_path, match.group(1)))

    def api_taxii_discover(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        try:
            self._json(200, taxii.discover(self.database_path, match.group(1)))
        except NetworkError as exc:
            self._error(502, str(exc))

    def api_taxii_collections(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        try:
            self._json(200, taxii.collections(self.database_path, match.group(1), _query_text(query, "api_root", "")))
        except NetworkError as exc:
            self._error(502, str(exc))

    def api_taxii_pull(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        _reject_unknown_fields(payload, {"api_root", "collection_id", "added_after", "object_types", "max_objects"}, "pull fields")
        try:
            self._json(201, taxii.pull(self.database_path, match.group(1), api_root=payload.get("api_root"),
                                       collection_id=payload.get("collection_id"), added_after=payload.get("added_after"),
                                       object_types=payload.get("object_types"), max_objects=payload.get("max_objects", 5000)))
        except NetworkError as exc:
            self._error(502, str(exc))

    def api_taxii_objects(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, taxii.list_objects(
            self.database_path,
            server_id=_query_text(query, "server_id", "") or None,
            collection_id=_query_text(query, "collection_id", "") or None,
            object_type=_query_text(query, "type", "") or None,
            search=_query_text(query, "q", ""),
            limit=_query_int(query, "limit", 100),
            offset=_query_int(query, "offset", 0),
        ))

    def api_taxii_object(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, taxii.get_object(self.database_path, _query_text(query, "server_id", ""), _query_text(query, "collection_id", ""), _query_text(query, "object_id", "")))

    def api_taxii_to_case(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("investigations")
        _reject_unknown_fields(payload, {"investigation_id", "server_id", "collection_id", "object_ids"}, "fields")
        self._json(201, taxii.indicators_to_case(self.database_path, investigation_id=payload.get("investigation_id"),
                                                 server_id=payload.get("server_id"), collection_id=payload.get("collection_id"),
                                                 object_ids=payload.get("object_ids")))

    def api_sigma_status(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, sigma.status(self.database_path))

    def api_sigma_refresh(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        try:
            self._json(200, sigma.refresh(self.database_path))
        except sigma.SigmaError as exc:
            self._error(502, str(exc))

    def api_sigma_rules(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, sigma.search(
            self.database_path,
            technique=_query_text(query, "technique", "") or None,
            query=_query_text(query, "q", ""),
            level=_query_text(query, "level", "") or None,
            product=_query_text(query, "product", "") or None,
            limit=_query_int(query, "limit", 50),
        ))

    def api_sigma_rule(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, sigma.get_rule(self.database_path, match.group(1)))

    def api_case_archive(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("investigations")
        archived = payload.get("archived", True)
        if not isinstance(archived, bool) or set(payload) - {"archived"}:
            raise ValidationError("send {\"archived\": true or false}")
        self._json(200, cases.set_archived(self.database_path, match.group(1), archived))

    def api_case_duplicate(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("investigations")
        if set(payload) - {"name"}:
            raise ValidationError("only name may be given")
        self._json(201, cases.duplicate(self.database_path, match.group(1), name=payload.get("name")))

    def api_case_package(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("investigations")
        include = _query_text(query, "files", "1") != "0"
        package = cases.export_package(self.database_path, match.group(1), include_files=include)
        name = package["content"]["case"]["name"]
        body = json.dumps(package, ensure_ascii=False, indent=1).encode("utf-8")
        self._send(200, "application/json; charset=utf-8", body,
                   {"Content-Disposition": _attachment_disposition(_report_filename(name, "case.json").replace("-report.", "-"))})

    def api_case_import(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("investigations")
        if set(payload) - {"package", "commit", "name"}:
            raise ValidationError("send package, commit and optionally name")
        commit = payload.get("commit", False)
        if not isinstance(commit, bool):
            raise ValidationError("commit must be a boolean")
        self._json(201 if commit else 200, cases.import_package(self.database_path, payload.get("package"), commit=commit, name=payload.get("name")))

    def api_evidence_custody(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("evidence")
        self._json(200, custody.chain(self.database_path, match.group(1)))

    def api_evidence_notes(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("evidence")
        self._json(
            200,
            _page_items(
                custody.list_notes(self.database_path, match.group(1)), query
            ),
        )

    def api_evidence_note_add(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("evidence")
        if set(payload) - {"body"}:
            raise ValidationError("send body")
        self._json(201, custody.add_note(self.database_path, match.group(1), payload.get("body")))

    def api_monitors(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(
            200, _page_items(monitoring.list_monitors(self.database_path), query)
        )

    def api_monitor_create(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._module("intel-orchestrator")
        _reject_unknown_fields(payload, {"name", "value", "connectors", "interval_minutes", "investigation_id"}, "monitor fields")
        self._json(201, monitoring.create_monitor(
            self.database_path, name=payload.get("name"), value=payload.get("value"), connector_ids=payload.get("connectors"),
            interval_minutes=payload.get("interval_minutes", 1440), investigation_id=payload.get("investigation_id"),
        ))

    def api_monitor_patch(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        self._json(200, monitoring.update_monitor(self.database_path, match.group(1), payload))

    def api_monitor_delete(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, monitoring.delete_monitor(self.database_path, match.group(1)))

    def api_monitor_run(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("intel-orchestrator")
        self._json(201, monitoring.run_monitor(self.database_path, match.group(1), trigger="manual"))

    def api_monitor_runs(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, monitoring.monitor_runs(self.database_path, match.group(1), limit=_query_int(query, "limit", 30)))

    def api_notifications(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, monitoring.notifications(self.database_path, unread_only=_query_text(query, "unread", "") == "1", limit=_query_int(query, "limit", 50)))

    def api_notifications_read(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        if set(payload) - {"ids"}:
            raise ValidationError("send ids")
        self._json(200, monitoring.mark_read(self.database_path, payload.get("ids")))

    def api_plugins(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, _page_items(plugins.list_plugins(self.database_path), query))

    def api_plugins_rescan(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("plugins")
        plugins.load_approved(self.database_path)
        self._json(200, _page_items(plugins.list_plugins(self.database_path), query))

    def api_plugin_enable(self, match: re.Match[str], query: dict[str, list[str]], payload: Any) -> None:
        _reject_unknown_fields(payload, {"sha256"}, "fields")
        self._json(200, plugins.enable(self.database_path, match.group(1), sha256=payload.get("sha256")))

    def api_plugin_disable(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._json(200, plugins.disable(self.database_path, match.group(1)))

    def api_geoint(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("geoint")
        self._json(200, geo_points(self.database_path, investigation_id=_query_text(query, "investigation_id", "") or None))

    def api_graph_add(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("relationship-graph")
        _reject_unknown_fields(payload, {"run_id", "item", "investigation_id"}, "fields")
        self._json(201, add_to_graph(self.database_path, run_id=payload.get("run_id"), item=payload.get("item"), investigation_id=payload.get("investigation_id")))

    def api_graph_pivot(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("relationship-graph")
        _reject_unknown_fields(payload, {"entity_id", "depth", "investigation_id"}, "fields")
        self._json(201, auto_pivot(self.database_path, entity_id=payload.get("entity_id"), depth=payload.get("depth", 1), investigation_id=payload.get("investigation_id")))

    def api_graph_import(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("relationship-graph")
        _reject_unknown_fields(payload, {"content", "format", "file_name", "investigation_id", "commit"}, "import fields")
        commit = payload.get("commit", False)
        if not isinstance(commit, bool):
            raise ValidationError("commit must be a boolean")
        self._json(
            201 if commit else 200,
            import_graph(
                self.database_path,
                content=payload.get("content"),
                file_format=payload.get("format"),
                file_name=payload.get("file_name", ""),
                investigation_id=payload.get("investigation_id"),
                commit=commit,
            ),
        )

    def api_entity_aliases(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("entities")
        self._json(200, entity_aliases(self.database_path, match.group(1)))

    def api_resolution_candidates(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("entity-resolution")
        self._json(
            200,
            find_candidates(
                self.database_path,
                investigation_id=_query_text(query, "investigation_id", "") or None,
                level=_query_text(query, "level", "") or None,
            ),
        )

    def api_resolution_dismiss(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("entity-resolution")
        _reject_unknown_fields(payload, {"first", "second", "note", "level", "rule"}, "resolution fields")
        self._json(
            200,
            dismiss_pair(
                self.database_path,
                payload.get("first"),
                payload.get("second"),
                note=payload.get("note", ""),
                level=payload.get("level", ""),
                rule=payload.get("rule", ""),
            ),
        )

    def api_resolution_merge(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module("entity-resolution")
        self._module("entities")
        _reject_unknown_fields(payload, {"keep_id", "merge_id", "note", "level"}, "merge fields")
        self._json(
            200,
            merge_entities(
                self.database_path,
                keep_id=payload.get("keep_id"),
                merge_id=payload.get("merge_id"),
                note=payload.get("note", ""),
                level=payload.get("level", ""),
            ),
        )

    def api_print_report(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        self._module("report-center")
        sections = parse_sections(_query_text(query, "sections", "")) if _query_text(query, "sections", "") else None
        report = build_report(self.database_path, match.group(1), sections)
        self._send(
            200,
            "text/html; charset=utf-8",
            render_html_report(report).encode("utf-8"),
        )


    # --- Git read-only routes (ETAPA 002/T008) -------------------------------
    # Cada rota começa pelo mesmo guarda de módulo usado pelo resto da API e
    # só devolve o resultado das funções puras dos módulos Git. Nenhuma rota
    # escreve no banco, abre caminhos, agenda trabalho ou acessa a rede.

    @_git_endpoint
    def api_git_inventory(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(payload, {"source", "classify"}, "git inventory fields")
        report = inventory_git(_git_source(payload.get("source")))
        if _git_bool(payload, "classify"):
            result = dict(report)
            result["classification"] = classify_git(report)
        else:
            result = report
        self._json(200, result)

    @_git_endpoint
    def api_git_validate(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(payload, {"source"}, "git validate fields")
        self._json(200, validate_git(_git_source(payload.get("source"))).as_dict())

    @_git_endpoint
    def api_git_compare(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(
            payload, {"before", "after", "mode", "max_entries"}, "git compare fields"
        )
        mode = _git_choice(payload.get("mode", "diff"), "mode", _GIT_COMPARE_MODES)
        limit = _git_int(payload, "max_entries", 1000, 1, 1000)
        before = _git_source(payload.get("before"), "before")
        if mode == "correlate":
            if "after" in payload:
                raise ValidationError("after is not allowed when mode is correlate")
            result = correlate_git_records(before, max_links=limit)
        else:
            after = _git_source(payload.get("after"), "after")
            verb = compare_git_sources if mode == "diff" else detect_git_changes
            result = verb(before, after, max_entries=limit)
        self._json(200, result.as_dict())

    @_git_endpoint
    def api_git_integrity(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(
            payload, {"source", "declared_hashes", "algorithm"}, "git integrity fields"
        )
        declared = payload.get("declared_hashes")
        if declared is not None:
            if not isinstance(declared, dict) or len(declared) > 2000:
                raise ValidationError("declared_hashes must be a JSON object of at most 2000 entries")
            declared = {
                _git_text(key, "declared_hashes key", 64): _git_text(
                    value, f"declared_hashes[{key}]", 128
                )
                for key, value in declared.items()
            }
        algorithm = payload.get("algorithm")
        if algorithm is not None:
            algorithm = _git_choice(algorithm, "algorithm", _GIT_ALGORITHMS)
        result = verify_git_integrity(
            _git_source(payload.get("source")), declared, algorithm=algorithm
        )
        self._json(200, result.as_dict())

    @_git_endpoint
    def api_git_explain(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(
            payload, {"source", "max_statements"}, "git explain fields"
        )
        limit = _git_int(payload, "max_statements", 200, 1, 200)
        self._json(
            200,
            explain_git(_git_source(payload.get("source")), max_statements=limit),
        )

    @_git_endpoint
    def api_git_export(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {"source", "records", "format", "columns", "max_rows", "max_columns"},
            "git export fields",
        )
        field = _git_one_of(payload, ("source", "records"))
        if field == "source":
            records: object = _git_source(payload["source"])
        else:
            records = payload["records"]
            if not isinstance(records, (list, dict)) or len(records) > 500:
                raise ValidationError("records must be a JSON object or a list of at most 500 objects")
            if isinstance(records, list) and not all(
                isinstance(item, dict) for item in records
            ):
                raise ValidationError("records must contain JSON objects")
        fmt = _git_choice(payload.get("format", "json"), "format", _GIT_EXPORT_FORMATS)
        columns = payload.get("columns")
        if columns is not None:
            columns = _git_string_list(columns, "columns", 64)
        self._json(
            200,
            export_git(
                records,
                format=fmt,
                columns=columns,
                max_rows=_git_int(payload, "max_rows", 500, 1, 500),
                max_columns=_git_int(payload, "max_columns", 64, 1, 64),
            ),
        )

    @_git_endpoint
    def api_git_report(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(
            payload, {"source", "sections", "max_items"}, "git report fields"
        )
        sections = payload.get("sections")
        if sections is not None:
            sections = _git_string_list(sections, "sections", 8)
        self._json(
            200,
            git_report_sections(
                sections,
                snapshot=_git_source(payload.get("source")),
                max_items=_git_int(payload, "max_items", 100, 1, 100),
            ),
        )

    @_git_endpoint
    def api_git_index(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(payload, {"source", "query"}, "git index fields")
        report = index_git(_git_source(payload.get("source")))
        filters = payload.get("query")
        if filters is None:
            result: object = report
        else:
            if not isinstance(filters, dict):
                raise ValidationError("query must be a JSON object")
            _reject_unknown_fields(filters, _GIT_INDEX_QUERY_FIELDS, "git index query fields")
            result = dict(report)
            result["query"] = query_git_index(
                report,
                **{
                    name: _git_text(value, f"query.{name}")
                    for name, value in filters.items()
                },
            )
        self._json(200, result)

    @_git_endpoint
    def api_git_track(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_GIT_MODULE_ID)
        _reject_unknown_fields(
            payload, {"snapshots", "max_changes", "notes"}, "git track fields"
        )
        snapshots = payload.get("snapshots")
        if not isinstance(snapshots, list) or not 1 <= len(snapshots) <= _GIT_MAX_SNAPSHOTS:
            raise ValidationError(
                f"snapshots must be a list of 1 to {_GIT_MAX_SNAPSHOTS} sources"
            )
        notes = payload.get("notes")
        if notes is not None:
            notes = _git_string_list(notes, "notes", _GIT_MAX_NOTES)
        self._json(
            200,
            track_git(
                [
                    _git_source(item, f"snapshots[{index}]")
                    for index, item in enumerate(snapshots)
                ],
                max_changes=_git_int(payload, "max_changes", 500, 1, 500),
                notes=notes,
            ),
        )

    # --- Series read-only routes (ETAPA 003/T011) ---------------------------
    # Cada rota começa pelo guarda de módulo "analytics" e devolve apenas o
    # resultado das funções puras das séries. Nenhuma rota escreve no banco,
    # aceita caminhos, agenda trabalho ou acessa a rede.

    @_series_endpoint
    def api_series_inventory(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(payload, {"events", "source"}, "series inventory fields")
        self._json(200, _series_jsonable(inventory_series(_series_source(payload))))

    @_series_endpoint
    def api_series_validate(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {"events", "source", "provenance", "schema", "max_issues"},
            "series validate fields",
        )
        kwargs: dict[str, object] = {}
        if "provenance" in payload:
            kwargs["source"] = _series_text(
                payload["provenance"], "provenance", _SERIES_MAX_FIELD_CHARS
            )
        if "schema" in payload:
            schema = payload["schema"]
            if not isinstance(schema, dict) or len(schema) > len(_SERIES_SCHEMA_FIELDS):
                raise ValidationError("schema must be a JSON object of known schema fields")
            _reject_unknown_fields(schema, _SERIES_SCHEMA_FIELDS, "series schema fields")
            kwargs["schema"] = {
                name: _series_string_list(value, f"schema.{name}", 64)
                for name, value in schema.items()
            }
        if "max_issues" in payload:
            kwargs["max_issues"] = _series_int(payload, "max_issues", 500, 1, 500)
        self._json(
            200,
            _series_jsonable(validate_series(_series_source(payload), **kwargs)),
        )

    @_series_endpoint
    def api_series_classify(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {
                "events", "source", "bucket_seconds", "window", "threshold",
                "min_count", "min_samples", "gap_factor", "series_id_value",
            },
            "series classify fields",
        )
        kwargs: dict[str, object] = {}
        for name, default, low, high in (
            ("bucket_seconds", 3600, 1, 604_800),
            ("window", 3, 1, 30),
            ("min_count", 1, 1, 1000),
            ("min_samples", 4, 1, 20_000),
        ):
            if name in payload:
                kwargs[name] = _series_int(payload, name, default, low, high)
        for name, default, low, high in (
            ("threshold", 2.0, 1.0, 1000.0),
            ("gap_factor", 3.0, 1.0, 1000.0),
        ):
            if name in payload:
                kwargs[name] = _series_number(payload, name, default, low, high)
        if "series_id_value" in payload:
            kwargs["series_id_value"] = _series_text(
                payload["series_id_value"], "series_id_value", 200
            )
        result = classify_series(_series_source(payload), **kwargs)
        self._json(200, _series_jsonable(result))

    @_series_endpoint
    def api_series_explain(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {
                "events", "source", "provenance", "annotations", "annotated_at",
                "bucket_seconds", "window", "threshold", "max_statements",
                "max_evidence_refs",
            },
            "series explain fields",
        )
        kwargs: dict[str, object] = {}
        if "provenance" in payload:
            kwargs["source"] = _series_text(
                payload["provenance"], "provenance", _SERIES_MAX_FIELD_CHARS
            )
        if "annotations" in payload:
            annotations = payload["annotations"]
            if not isinstance(annotations, (list, dict)) or len(annotations) > _SERIES_MAX_ITEMS:
                raise ValidationError(
                    "annotations must be a JSON object or a list of at most "
                    f"{_SERIES_MAX_ITEMS} annotations"
                )
            kwargs["annotations"] = annotations
        if "annotated_at" in payload:
            kwargs["annotated_at"] = _series_text(
                payload["annotated_at"], "annotated_at", 128
            )
        if "bucket_seconds" in payload:
            kwargs["bucket_seconds"] = _series_int(payload, "bucket_seconds", 3600, 1, 604_800)
        if "window" in payload:
            kwargs["window"] = _series_int(payload, "window", 3, 1, 30)
        if "threshold" in payload:
            kwargs["threshold"] = _series_number(payload, "threshold", 2.0, 1.0, 1000.0)
        if "max_statements" in payload:
            kwargs["max_statements"] = _series_int(payload, "max_statements", 300, 1, 300)
        if "max_evidence_refs" in payload:
            kwargs["max_evidence_refs"] = _series_int(
                payload, "max_evidence_refs", 500, 1, 500
            )
        self._json(
            200,
            _series_jsonable(explain_series(_series_source(payload), **kwargs)),
        )

    @_series_endpoint
    def api_series_export(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {
                "events", "source", "format", "columns", "max_records",
                "max_columns", "max_bytes", "max_text", "strict",
            },
            "series export fields",
        )
        file_format = _series_choice(
            payload.get("format", "json"), "format", _SERIES_EXPORT_FORMATS
        )
        kwargs: dict[str, object] = {
            "max_records": _series_int(payload, "max_records", 2000, 1, 2000),
            "max_columns": _series_int(payload, "max_columns", 64, 1, 64),
            "max_bytes": _series_int(payload, "max_bytes", 4 * 1024 * 1024, 1, 4 * 1024 * 1024),
            "max_text": _series_int(payload, "max_text", 100_000, 1, 100_000),
            "strict": _series_bool(payload, "strict"),
        }
        if "columns" in payload:
            kwargs["columns"] = _series_string_list(
                payload["columns"], "columns", _SERIES_MAX_COLUMNS
            )
        result = exportar_result(_series_source(payload), format=file_format, **kwargs)
        data = dict(result.as_dict())
        data["content"] = _series_content(data.get("content", ""))
        self._json(200, data)

    @_series_endpoint
    def api_series_report(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {"events", "source", "sections", "format", "max_items"},
            "series report fields",
        )
        sections = payload.get("sections")
        if sections is not None:
            if isinstance(sections, str):
                sections = _series_text(sections, "sections", 4096)
            else:
                sections = _series_string_list(sections, "sections", 8)
        file_format = _series_choice(
            payload.get("format", "json"), "format", _SERIES_REPORT_FORMATS
        )
        max_items = _series_int(payload, "max_items", 100, 1, 100)
        events = _series_source(payload)
        report = series_report_sections(events, sections=sections, max_items=max_items)
        content = render_series_report(
            events, sections=sections, format=file_format, report=report,
            max_items=max_items,
        )
        self._json(
            200,
            {
                "format": file_format,
                "content": _series_content(content),
                "report": _series_jsonable(report),
            },
        )

    @_series_endpoint
    def api_series_integrity(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {"events", "source", "seal", "declared_digest", "algorithm", "mode"},
            "series integrity fields",
        )
        events = _series_source(payload)
        mode = _series_choice(
            payload.get("mode", "verify" if ("seal" in payload or "declared_digest" in payload) else "seal"),
            "mode",
            _SERIES_INTEGRITY_MODES,
        )
        if mode == "verify":
            if "seal" not in payload and "declared_digest" not in payload:
                raise ValidationError("seal or declared_digest is required when mode is verify")
            # The core reader accepts only a digest string or a mapping: any
            # other shape raises TypeError, which the generic dispatcher does
            # not turn into an HTTP response. Validate the declaration here so
            # malformed input keeps the standard 400 envelope.
            declared_digest: str | None = None
            if "declared_digest" in payload:
                declared_digest = _series_text(
                    payload["declared_digest"], "declared_digest", 200
                )
            if "seal" in payload:
                declared_seal = payload["seal"]
                if not isinstance(declared_seal, (str, dict)):
                    raise ValidationError("seal must be a digest string or a JSON object")
                seal_value: object = declared_seal
            else:
                # A declared digest alone is a documented verify mode. Present
                # it as the declared head: the core fails closed on a headless
                # mapping, so an empty object could never verify a series.
                seal_value = {"head": declared_digest} if declared_digest is not None else {}
            kwargs: dict[str, object] = {}
            if declared_digest is not None:
                kwargs["declared_digest"] = declared_digest
            self._json(
                200,
                _series_jsonable(verify_series_seal(events, seal_value, **kwargs)),
            )
            return
        algorithm = payload.get("algorithm", "sha256")
        if not isinstance(algorithm, str) or algorithm.strip().casefold() != "sha256":
            raise ValidationError("algorithm must be sha256")
        digest = series_digest(events, algorithm="sha256")
        if mode == "digest":
            self._json(200, {"format": "series-digest", "digest": digest})
            return
        self._json(200, _series_jsonable(seal_series(events, algorithm="sha256")))

    @_series_endpoint
    def api_series_index(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(payload, {"events", "source", "query"}, "series index fields")
        index = build_series_index(_series_source(payload))
        result: dict[str, object] = {"index": _series_jsonable(index)}
        if "query" in payload:
            filters = payload["query"]
            if not isinstance(filters, dict):
                raise ValidationError("query must be a JSON object")
            _reject_unknown_fields(filters, _SERIES_INDEX_QUERY_FIELDS, "series index query fields")
            kwargs: dict[str, object] = {}
            if "signature" in filters:
                kwargs["signature"] = _series_text(filters["signature"], "query.signature", 256)
            if "provenance" in filters:
                value = filters["provenance"]
                kwargs["provenance"] = (
                    _series_text(value, "query.provenance", 256)
                    if isinstance(value, str)
                    else _series_string_list(value, "query.provenance", 64)
                )
            if "since" in filters:
                kwargs["since"] = _series_text(filters["since"], "query.since", 128)
            if "until" in filters:
                kwargs["until"] = _series_text(filters["until"], "query.until", 128)
            if "limit" in filters:
                kwargs["limit"] = _series_int(filters, "limit", 50, 1, 1000)
            result["query"] = _series_jsonable(query_series_index(index, **kwargs))
        self._json(200, result)

    @_series_endpoint
    def api_series_watch(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        """Compare an in-memory watch state with the supplied series.

        The offline watch module persists to an explicit operator path. HTTP
        callers are never allowed to name a path, so this route performs only
        the read-only baseline/change computation and returns no state file.
        """
        self._module(_SERIES_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {
                "events", "source", "state", "baseline", "name", "max_diff", "notes",
            },
            "series watch fields",
        )
        if "state" in payload and "baseline" in payload:
            raise ValidationError("exactly one of state or baseline is allowed")
        max_diff = _series_int(payload, "max_diff", 500, 1, 500)
        if "name" in payload:
            _series_text(payload["name"], "name", 200)
        if "notes" in payload:
            _series_string_list(payload["notes"], "notes", 50)
        events = _series_source(payload)
        records = coerce_events(events)
        inventory = _series_jsonable(inventory_series(records))
        raw_series = inventory.get("series", []) if isinstance(inventory, dict) else []
        current: list[str] = sorted(
            {
                entry["series_id"]
                for entry in raw_series
                if isinstance(entry, dict)
                and isinstance(entry.get("series_id"), str)
                and entry["series_id"]
            }
        )
        previous: list[str] = []
        state = payload.get("state")
        if state is not None:
            if not isinstance(state, dict):
                raise ValidationError("state must be a JSON object")
            _reject_unknown_fields(state, _SERIES_WATCH_STATE_FIELDS, "series watch state fields")
            if "series" in state:
                previous = _series_string_list(state["series"], "state.series", max_diff)
            if "head" in state:
                _series_text(state["head"], "state.head", 200)
            if "name" in state:
                _series_text(state["name"], "state.name", 200)
        elif "baseline" in payload:
            # A baseline may be supplied as previously observed events instead
            # of a state object; it is read only and never persisted.
            baseline = payload["baseline"]
            if not isinstance(baseline, (list, dict, str)):
                raise ValidationError("baseline must be an event list, object or JSON text")
            if isinstance(baseline, str):
                baseline = _series_text(baseline, "baseline", _SERIES_MAX_TEXT_CHARS)
            baseline_inventory = _series_jsonable(
                inventory_series(coerce_events(baseline))
            )
            raw_baseline = (
                baseline_inventory.get("series", [])
                if isinstance(baseline_inventory, dict)
                else []
            )
            previous = sorted(
                {
                    entry["series_id"]
                    for entry in raw_baseline
                    if isinstance(entry, dict)
                    and isinstance(entry.get("series_id"), str)
                    and entry["series_id"]
                }
            )
        before, after = set(previous), set(current)
        added = sorted(after - before)[:max_diff]
        removed = sorted(before - after)[:max_diff]
        has_previous = state is not None or "baseline" in payload
        status = (
            "baseline" if not has_previous else "changed" if added or removed else "unchanged"
        )
        self._json(
            200,
            {
                "format": "series-watch",
                "status": status,
                "series_id": series_id(records),
                "head": series_digest(records),
                "baseline": previous[:max_diff],
                "current": current[:max_diff],
                "added": added,
                "removed": removed,
                "valid": True,
                "issues": [],
                "notes": [
                    "Offline comparison only: no watch state file was written.",
                    "A classification is a lead for review, not an attribution.",
                ],
                "totals": {
                    "series": len(current),
                    "added": len(added),
                    "removed": len(removed),
                    "truncated": len(current) > max_diff,
                },
            },
        )

    # --- CTI bundle read-only routes (ETAPA 004/T007) ----------------------
    # Cada rota começa pelo guarda de módulo "cti-exchange" e devolve apenas o
    # resultado das funções puras dos módulos CTI. Nenhuma rota escreve no
    # banco, aceita caminhos, agenda trabalho ou acessa a rede.

    @_cti_endpoint
    def api_cti_bundle_inventory(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload, {"bundle", "source", "objects", "max_items"}, "cti inventory fields"
        )
        (inventory_cti,) = _cti_core("cti_bundle_inventory", "inventory_cti")
        result = _cti_call(
            inventory_cti,
            _cti_bundle(payload),
            max_items=_cti_int(payload, "max_items", 100, 1, 1000),
        )
        self._json(200, _cti_jsonable(result))

    @_cti_endpoint
    def api_cti_bundle_validate(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {"bundle", "source", "objects", "max_issues", "provenance"},
            "cti validate fields",
        )
        kwargs: dict[str, object] = {}
        if "max_issues" in payload:
            kwargs["max_issues"] = _cti_int(payload, "max_issues", 500, 1, 500)
        if "provenance" in payload:
            kwargs["source"] = _cti_text(payload["provenance"], "provenance")
        (validate_cti,) = _cti_core("cti_bundle_integrity", "validate_cti")
        self._json(200, _cti_jsonable(_cti_call(validate_cti, _cti_bundle(payload), **kwargs)))

    @_cti_endpoint
    def api_cti_bundle_compare(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload, {"before", "after", "mode", "max_entries"}, "cti compare fields"
        )
        mode = _cti_choice(payload.get("mode", "diff"), "mode", _CTI_COMPARE_MODES)
        before = _cti_bundle_value(payload.get("before"), "before")
        after = _cti_bundle_value(payload.get("after"), "after")
        (compare_cti_bundles,) = _cti_core("cti_bundle_compare", "compare_cti_bundles")
        result = _cti_call(
            compare_cti_bundles,
            before,
            after,
            mode=mode,
            max_entries=_cti_int(payload, "max_entries", 1000, 1, 1000),
        )
        self._json(200, _cti_jsonable(result))

    @_cti_endpoint
    def api_cti_bundle_integrity(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {"bundle", "source", "objects", "declared_digests", "algorithm"},
            "cti integrity fields",
        )
        declared = payload.get("declared_digests")
        if declared is not None:
            if not isinstance(declared, dict) or len(declared) > 2000:
                raise ValidationError(
                    "declared_digests must be a JSON object of at most 2000 entries"
                )
            declared = {
                _cti_text(key, "declared_digests key", 200): _cti_text(
                    value, f"declared_digests[{key}]", 200
                )
                for key, value in declared.items()
            }
        algorithm = payload.get("algorithm", "sha256")
        if not isinstance(algorithm, str) or algorithm.strip().casefold() != "sha256":
            raise ValidationError("algorithm must be sha256")
        (verify_cti_integrity,) = _cti_core(
            "cti_bundle_integrity", "verify_cti_integrity"
        )
        result = _cti_call(
            verify_cti_integrity,
            _cti_bundle(payload),
            declared_digests=declared,
            declared_hashes=declared,
            algorithm="sha256",
        )
        self._json(200, _cti_jsonable(result))

    @_cti_endpoint
    def api_cti_bundle_explain(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload, {"bundle", "source", "objects", "max_statements"}, "cti explain fields"
        )
        (explain_cti,) = _cti_core("cti_bundle_reporting", "explain_cti")
        result = _cti_call(
            explain_cti,
            _cti_bundle(payload),
            max_statements=_cti_int(payload, "max_statements", 200, 1, 200),
        )
        self._json(200, _cti_jsonable(result))

    @_cti_endpoint
    def api_cti_bundle_export(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload,
            {
                "bundle", "source", "objects", "format", "columns",
                "max_rows", "max_bytes",
            },
            "cti export fields",
        )
        file_format = _cti_choice(
            payload.get("format", "json"), "format", _CTI_EXPORT_FORMATS
        )
        columns = payload.get("columns")
        if columns is not None:
            columns = _cti_string_list(columns, "columns", 64)
        (export_cti,) = _cti_core("cti_bundle_reporting", "export_cti")
        result = _cti_call(
            export_cti,
            _cti_bundle(payload),
            format=file_format,
            columns=columns,
            max_rows=_cti_int(payload, "max_rows", 500, 1, 500),
            max_bytes=_cti_int(payload, "max_bytes", 4 * 1024 * 1024, 1, 4 * 1024 * 1024),
        )
        if isinstance(result, dict) and "content" in result:
            data = dict(result)
            data["content"] = _cti_content(data["content"])
        else:
            data = {"format": file_format, "content": _cti_content(result)}
        self._json(200, data)

    @_cti_endpoint
    def api_cti_bundle_report(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload, {"bundle", "source", "objects", "sections", "max_items"},
            "cti report fields",
        )
        sections = payload.get("sections")
        if sections is not None:
            if isinstance(sections, str):
                sections = _cti_text(sections, "sections", 4096)
                chosen = [part.strip().casefold() for part in sections.split(",") if part.strip()]
            else:
                sections = _cti_string_list(sections, "sections", 10)
                chosen = [part.strip().casefold() for part in sections if part.strip()]
            for name in chosen:
                if name not in _CTI_REPORT_SECTIONS and name != "all":
                    raise ValidationError(
                        "sections must be one of: "
                        + ", ".join(sorted(_CTI_REPORT_SECTIONS))
                    )
        (cti_report_sections,) = _cti_core(
            "cti_bundle_reporting", "cti_report_sections"
        )
        result = _cti_report_call(
            cti_report_sections,
            _cti_bundle(payload),
            sections,
            _cti_int(payload, "max_items", 100, 1, 100),
        )
        self._json(200, _cti_jsonable(result))

    @_cti_endpoint
    def api_cti_bundle_index(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload, {"bundle", "source", "objects", "query"}, "cti index fields"
        )
        (index_cti, query_cti_index) = _cti_core(
            "cti_bundle_inventory", "index_cti", "query_cti_index"
        )
        result = _cti_call(index_cti, _cti_bundle(payload))
        data: dict[str, object] = {"index": _cti_jsonable(result)}
        if "query" in payload:
            filters = payload["query"]
            if not isinstance(filters, dict):
                raise ValidationError("query must be a JSON object")
            _reject_unknown_fields(filters, _CTI_INDEX_QUERY_FIELDS, "cti index query fields")
            checked: dict[str, object] = {}
            for name, value in filters.items():
                if name == "limit":
                    checked[name] = _cti_int(filters, name, 50, 1, 1000)
                else:
                    checked[name] = _cti_text(value, f"query.{name}", 256)
            data["query"] = _cti_jsonable(
                _cti_call(query_cti_index, result, **checked)
            ) if query_cti_index is not None else checked
        self._json(200, data)

    @_cti_endpoint
    def api_cti_bundle_track(
        self, match: re.Match[str], query: dict[str, list[str]], payload: Any
    ) -> None:
        self._module(_CTI_MODULE_ID)
        _reject_unknown_fields(
            payload, {"snapshots", "max_changes", "notes"}, "cti track fields"
        )
        snapshots = payload.get("snapshots")
        if not isinstance(snapshots, list) or not 1 <= len(snapshots) <= _CTI_MAX_SNAPSHOTS:
            raise ValidationError(
                f"snapshots must be a list of 1 to {_CTI_MAX_SNAPSHOTS} bundles"
            )
        notes = payload.get("notes")
        if notes is not None:
            notes = _cti_string_list(notes, "notes", _CTI_MAX_NOTES)
        (track_cti,) = _cti_core("cti_bundle_reporting", "track_cti")
        result = _cti_call(
            track_cti,
            [
                _cti_bundle_value(item, f"snapshots[{index}]")
                for index, item in enumerate(snapshots)
            ],
            max_changes=_cti_int(payload, "max_changes", 500, 1, 500),
            notes=notes,
        )
        self._json(200, _cti_jsonable(result))

    # Offline Nmap read-only surface (ETAPA 005/T005). No active scanning,
    # no network; the analyst supplies the XML export in the request body.
    @staticmethod
    def _nmap_source(payload: object, *names: str) -> object:
        _reject_unknown_fields(payload, set(names) | {"format", "sections", "declared_digest"}, "nmap fields")
        if not isinstance(payload, dict):
            raise ValidationError("nmap payload must be an object")
        from . import nmap_offline as nmap_mod
        def body_xml(name: str) -> bytes:
            value = payload.get(name)
            if not isinstance(value, str):
                raise ValidationError(f"{name} must be XML text")
            # Always bytes: coerce_source treats a str without "<" as a
            # filesystem path, and an HTTP caller must never name a path.
            return nmap_mod.coerce_source(value.encode("utf-8"))

        try:
            if len(names) == 1:
                return body_xml(names[0])
            return tuple(body_xml(n) for n in names)
        except (nmap_mod.NmapError, TypeError) as exc:
            raise ValidationError(str(exc)) from exc

    def _nmap_emit(self, handler: object, *args: object, **kwargs: object) -> None:
        _reject_unknown_fields({}, set(), "nmap empty fields")
        self._json(200, _cti_jsonable(handler(*args, **kwargs)))

    def api_nmap_inventory(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        self._nmap_emit(nmap_mod.inventory_nmap, self._nmap_source(payload, "xml"))

    def api_nmap_validate(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        self._nmap_emit(nmap_mod.validate_nmap, self._nmap_source(payload, "xml"))

    def api_nmap_classify(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        self._nmap_emit(nmap_mod.classify_nmap, self._nmap_source(payload, "xml"))

    def api_nmap_correlate(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        self._nmap_emit(nmap_mod.correlate_nmap, self._nmap_source(payload, "xml"))

    def api_nmap_explain(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        self._nmap_emit(nmap_mod.explain_nmap, self._nmap_source(payload, "xml"))

    def api_nmap_index(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        self._nmap_emit(nmap_mod.index_nmap, self._nmap_source(payload, "xml"))

    def api_nmap_integrity(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        source = self._nmap_source(payload, "xml")
        digest = payload.get("declared_digest")
        if digest is not None and not isinstance(digest, str) and not (
            isinstance(digest, list) and len(digest) <= nmap_mod.MAX_HOSTS
            and all(isinstance(item, str) for item in digest)
        ):
            raise ValidationError("declared_digest must be a string or a list of strings")
        self._nmap_emit(nmap_mod.verify_nmap_integrity, source, digest)

    def api_nmap_export(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        fmt = payload.get("format", "json")
        if fmt not in nmap_mod.FORMATS:
            raise ValidationError(f"INVALID_FORMAT: {fmt}")
        self._json(200, {"content": nmap_mod.export_nmap(self._nmap_source(payload, "xml"), fmt)})

    def api_nmap_report(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        sections = payload.get("sections")
        if sections is not None and not isinstance(sections, list):
            raise ValidationError("sections must be a list")
        self._nmap_emit(nmap_mod.report_nmap, self._nmap_source(payload, "xml"), sections)

    def api_nmap_compare(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        left, right = self._nmap_source(payload, "left", "right")
        self._nmap_emit(nmap_mod.compare_nmap, left, right)

    def api_nmap_detect_changes(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        left, right = self._nmap_source(payload, "left", "right")
        self._nmap_emit(nmap_mod.detect_nmap_changes, left, right)

    def api_nmap_track(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._module("file-intelligence")
        from . import nmap_offline as nmap_mod
        left, right = self._nmap_source(payload, "left", "right")
        self._nmap_emit(nmap_mod.track_nmap, left, right)

    # Offline backlog domains (stages 006+). The analyst pastes an export
    # (osquery/Fleet hosts, database catalog, ...); nothing is contacted and
    # the server never opens a caller-named path. Each domain module exposes
    # the same twelve verbs; this table maps a route verb to its function.
    _OFFLINE_DOMAINS = {
        "endpoint": ("endpoint_offline", "EndpointError", "MAX_HOSTS", {
            "inventory": "inventory_endpoint", "validate": "validate_endpoint",
            "classify": "classify_endpoint", "correlate": "correlate_endpoint",
            "explain": "explain_endpoint", "index": "index_endpoint", "export": "export_endpoint",
            "report": "report_endpoint", "integrity": "verify_endpoint_integrity",
            "compare": "compare_endpoint", "detect-changes": "detect_endpoint_changes",
            "track": "track_endpoint"}),
        "db-audit": ("db_audit_offline", "DbAuditError", "MAX_ROWS", {
            "inventory": "inventory_db", "validate": "validate_db", "classify": "classify_db",
            "correlate": "correlate_db", "explain": "explain_db", "index": "index_db",
            "export": "export_db", "report": "report_db", "integrity": "verify_db_integrity",
            "compare": "compare_db", "detect-changes": "detect_db_changes", "track": "track_db"}),
        "firmware": ("firmware_offline", "FirmwareError", "MAX_SIGNATURES", {
            "inventory": "inventory_firmware", "validate": "validate_firmware",
            "classify": "classify_firmware", "correlate": "correlate_firmware",
            "explain": "explain_firmware", "index": "index_firmware", "export": "export_firmware",
            "report": "report_firmware", "integrity": "verify_firmware_integrity",
            "compare": "compare_firmware", "detect-changes": "detect_firmware_changes",
            "track": "track_firmware"}),
    }
    # Domains whose input is a binary image, sent as base64 in *_b64 fields.
    _OFFLINE_BINARY = frozenset({"firmware"})

    @classmethod
    def _offline_call(cls, domain: str, payload: object, verb: str) -> object:
        import importlib

        module_name, error_name, limit_name, verbs = cls._OFFLINE_DOMAINS[domain]
        mod = importlib.import_module(f".{module_name}", __package__)
        error = getattr(mod, error_name)
        pair = verb in ("compare", "detect-changes", "track")
        binary = domain in cls._OFFLINE_BINARY
        names = ("left", "right") if pair else ("image",) if binary else ("export",)
        if binary:
            names = tuple(name + "_b64" for name in names)
        extra = {"export": {"format"}, "report": {"sections"}, "integrity": {"declared_digest"}}.get(verb, set())
        if not isinstance(payload, dict):
            raise ValidationError(f"{domain} payload must be an object")
        _reject_unknown_fields(payload, set(names) | extra, f"{domain} fields")
        sources: list[object] = []
        for name in names:
            value = payload.get(name)
            if not isinstance(value, str) or not value.strip():
                raise ValidationError(f"{name} must be {'base64 image bytes' if binary else 'the export text'}")
            if binary:
                try:
                    value = base64.b64decode(value, validate=True)
                except (ValueError, binascii.Error) as exc:
                    raise ValidationError(f"{name} is not valid base64") from exc
            sources.append(value)
        function = getattr(mod, verbs[verb])
        try:
            if pair:
                return function(*sources)
            if verb == "export":
                fmt = payload.get("format", "json")
                if fmt not in mod.FORMATS:
                    raise ValidationError(f"INVALID_FORMAT: {fmt}")
                return {"content": function(sources[0], fmt)}
            if verb == "report":
                sections = payload.get("sections")
                if sections is not None and not (
                    isinstance(sections, list) and all(isinstance(item, str) for item in sections)
                ):
                    raise ValidationError("sections must be a list of names")
                return function(sources[0], sections)
            if verb == "integrity":
                digest = payload.get("declared_digest")
                if digest is not None and not isinstance(digest, str) and not (
                    isinstance(digest, list) and len(digest) <= getattr(mod, limit_name)
                    and all(isinstance(item, str) for item in digest)
                ):
                    raise ValidationError("declared_digest must be a string or a list of strings")
                return function(sources[0], digest)
            return function(sources[0])
        except (error, TypeError) as exc:
            raise ValidationError(str(exc)) from exc

    def _offline_route(self, domain: str, payload: object, verb: str) -> None:
        self._module("file-intelligence")
        self._json(200, _cti_jsonable(self._offline_call(domain, payload, verb)))

    def api_endpoint_inventory(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "inventory")

    def api_endpoint_validate(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "validate")

    def api_endpoint_classify(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "classify")

    def api_endpoint_correlate(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "correlate")

    def api_endpoint_explain(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "explain")

    def api_endpoint_export(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "export")

    def api_endpoint_report(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "report")

    def api_endpoint_index(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "index")

    def api_endpoint_integrity(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "integrity")

    def api_endpoint_compare(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "compare")

    def api_endpoint_detect_changes(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "detect-changes")

    def api_endpoint_track(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("endpoint", payload, "track")

    def api_db_audit_inventory(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "inventory")

    def api_db_audit_validate(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "validate")

    def api_db_audit_classify(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "classify")

    def api_db_audit_correlate(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "correlate")

    def api_db_audit_explain(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "explain")

    def api_db_audit_export(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "export")

    def api_db_audit_report(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "report")

    def api_db_audit_index(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "index")

    def api_db_audit_integrity(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "integrity")

    def api_db_audit_compare(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "compare")

    def api_db_audit_detect_changes(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "detect-changes")

    def api_db_audit_track(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("db-audit", payload, "track")

    def api_firmware_inventory(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "inventory")

    def api_firmware_validate(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "validate")

    def api_firmware_classify(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "classify")

    def api_firmware_correlate(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "correlate")

    def api_firmware_explain(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "explain")

    def api_firmware_export(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "export")

    def api_firmware_report(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "report")

    def api_firmware_index(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "index")

    def api_firmware_integrity(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "integrity")

    def api_firmware_compare(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "compare")

    def api_firmware_detect_changes(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "detect-changes")

    def api_firmware_track(self, match: re.Match[str], query: dict[str, list[str]], payload: object) -> None:
        self._offline_route("firmware", payload, "track")

    # 107 aliases estáticos; nenhum handler é escolhido por nome do cliente.
    def _w3_route_handler(
        self, match: re.Match[str], query: dict[str, list[str]], payload: object
    ) -> None:
        _w3_route(self, match, query, payload)  # type: ignore[arg-type]

    api_w3_acquisition_catalog = _w3_route_handler
    api_w3_acquisition_preflight = _w3_route_handler
    api_w3_acquisition_inspect = _w3_route_handler
    api_w3_acquisition_plan = _w3_route_handler
    api_w3_acquisition_verify = _w3_route_handler
    api_w3_acquisition_custody = _w3_route_handler
    api_w3_partitions_catalog = _w3_route_handler
    api_w3_partitions_inspect = _w3_route_handler
    api_w3_windows_catalog = _w3_route_handler
    api_w3_windows_events = _w3_route_handler
    api_w3_windows_artifacts = _w3_route_handler
    api_w3_windows_registry = _w3_route_handler
    api_w3_windows_system = _w3_route_handler
    api_w3_windows_coverage = _w3_route_handler
    api_w3_unix_catalog = _w3_route_handler
    api_w3_unix_auth = _w3_route_handler
    api_w3_unix_packages = _w3_route_handler
    api_w3_unix_services = _w3_route_handler
    api_w3_unix_network = _w3_route_handler
    api_w3_unix_kernel = _w3_route_handler
    api_w3_macos_catalog = _w3_route_handler
    api_w3_macos_parse = _w3_route_handler
    api_w3_macos_compare = _w3_route_handler
    api_w3_macos_inspect_copy = _w3_route_handler
    api_w3_browser_catalog = _w3_route_handler
    api_w3_browser_parse = _w3_route_handler
    api_w3_browser_compare = _w3_route_handler
    api_w3_browser_inspect_copy = _w3_route_handler
    api_w3_browser_bundle = _w3_route_handler
    api_w3_mobile_catalog = _w3_route_handler
    api_w3_mobile_parse = _w3_route_handler
    api_w3_mobile_compare = _w3_route_handler
    api_w3_mobile_inspect_copy = _w3_route_handler
    api_w3_mobile_mask = _w3_route_handler
    api_w3_documents_classify = _w3_route_handler
    api_w3_documents_pdf = _w3_route_handler
    api_w3_documents_ooxml = _w3_route_handler
    api_w3_documents_odf = _w3_route_handler
    api_w3_checks_catalog = _w3_route_handler
    api_w3_cloud_analyze = _w3_route_handler
    api_w3_containers_analyze = _w3_route_handler
    api_w3_network_analyze = _w3_route_handler
    api_w3_protocols_analyze = _w3_route_handler
    api_vuln_context_status = _w3_route_handler
    api_vuln_context_identifiers = _w3_route_handler
    api_vuln_context_scoring = _w3_route_handler
    api_vuln_context_decisions = _w3_route_handler
    api_vuln_lifecycle_status = _w3_route_handler
    api_vuln_lifecycle_imports = _w3_route_handler
    api_vuln_lifecycle_matching = _w3_route_handler
    api_vuln_lifecycle_remediation = _w3_route_handler
    api_vuln_lifecycle_review = _w3_route_handler
    api_sbom_analysis_status = _w3_route_handler
    api_sbom_analysis_inventory = _w3_route_handler
    api_sbom_analysis_licenses = _w3_route_handler
    api_sbom_analysis_trust = _w3_route_handler
    api_supply_chain_status = _w3_route_handler
    api_supply_chain_workflows = _w3_route_handler
    api_supply_chain_manifests = _w3_route_handler
    api_supply_chain_dependencies = _w3_route_handler
    api_supply_chain_notices = _w3_route_handler
    api_supply_chain_origins = _w3_route_handler
    api_supply_chain_inventories = _w3_route_handler
    api_code_audit_status = _w3_route_handler
    api_code_audit_import = _w3_route_handler
    api_code_audit_baseline = _w3_route_handler
    api_code_audit_terraform = _w3_route_handler
    api_code_audit_cloud = _w3_route_handler
    api_iac_audit_status = _w3_route_handler
    api_iac_audit_manifests = _w3_route_handler
    api_iac_audit_dependencies = _w3_route_handler
    api_iac_audit_secrets = _w3_route_handler
    api_iac_audit_review = _w3_route_handler
    api_reverse_static_status = _w3_route_handler
    api_reverse_static_annotations = _w3_route_handler
    api_reverse_static_functions = _w3_route_handler
    api_reverse_static_binaries = _w3_route_handler
    api_w3_malware_catalog = _w3_route_handler
    api_w3_malware_strings = _w3_route_handler
    api_w3_malware_structure = _w3_route_handler
    api_w3_malware_metadata = _w3_route_handler
    api_w3_malware_signals = _w3_route_handler
    api_w3_detection_catalog = _w3_route_handler
    api_w3_detection_tests = _w3_route_handler
    api_w3_detection_convert = _w3_route_handler
    api_w3_detection_state = _w3_route_handler
    api_w3_detection_content = _w3_route_handler
    api_w3_hunt_catalog = _w3_route_handler
    api_w3_hunt_timeline = _w3_route_handler
    api_w3_hunt_coverage = _w3_route_handler
    api_w3_hunt_temporal = _w3_route_handler
    api_w3_hunt_bench = _w3_route_handler
    api_w3_incident_catalog = _w3_route_handler
    api_w3_incident_dossier = _w3_route_handler
    api_w3_incident_checks = _w3_route_handler
    api_w3_incident_ops = _w3_route_handler
    api_w3_incident_closure = _w3_route_handler
    api_w3_privacy_sharing_policy = _w3_route_handler
    api_w3_privacy_jurisdictions = _w3_route_handler
    api_w3_privacy_telemetry = _w3_route_handler
    api_w3_privacy_plugin_assess = _w3_route_handler
    api_w3_privacy_demo_dataset = _w3_route_handler
    api_w3_governance_retention_check = _w3_route_handler
    api_w3_governance_secret_preview = _w3_route_handler
    api_w3_governance_vault_status = _w3_route_handler
    api_w3_reliability_diagnostic = _w3_route_handler
    api_w3_reliability_integrity = _w3_route_handler


ROUTES: tuple[tuple[str, re.Pattern[str], str, int], ...] = (
    ("GET", re.compile(r"^/api/health$"), "api_health", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/overview$"), "api_overview", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/search$"), "api_search", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/system$"), "api_system", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/system/egress$"), "api_system_egress", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/activities$"), "api_activities", MAX_BODY_BYTES),
    (
        "GET",
        re.compile(r"^/api/investigations$"),
        "api_investigations_get",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/investigations$"),
        "api_investigations_post",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}$"),
        "api_investigation_get",
        MAX_BODY_BYTES,
    ),
    (
        "PATCH",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}$"),
        "api_investigation_patch",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}$"),
        "api_investigation_delete",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/report$"),
        "api_investigation_report",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/timeline$"),
        "api_investigation_timeline",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/export$"),
        "api_investigation_export",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/observations$"),
        "api_investigation_observations",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/board$"),
        "api_board_get",
        MAX_BODY_BYTES,
    ),
    (
        "PUT",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/board$"),
        "api_board_put",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/graph$"),
        "api_investigation_graph",
        MAX_BODY_BYTES,
    ),
    ("GET", re.compile(r"^/api/graph$"), "api_graph", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/graph/import$"), "api_graph_import", 10 * 1024 * 1024),
    ("POST", re.compile(r"^/api/graph/add$"), "api_graph_add", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/graph/pivot$"), "api_graph_pivot", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/geoint$"), "api_geoint", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/plugins$"), "api_plugins", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/monitors/webhook$"), "api_monitor_webhook", MAX_BODY_BYTES),
    ("PUT", re.compile(r"^/api/monitors/webhook$"), "api_monitor_webhook_put", MAX_BODY_BYTES),
    ("DELETE", re.compile(r"^/api/monitors/webhook$"), "api_monitor_webhook_delete", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/monitors/webhook/test$"), "api_monitor_webhook_test", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/monitors$"), "api_monitors", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/monitors$"), "api_monitor_create", MAX_BODY_BYTES),
    ("PATCH", re.compile(rf"^/api/monitors/{_ID_PATTERN}$"), "api_monitor_patch", MAX_BODY_BYTES),
    ("DELETE", re.compile(rf"^/api/monitors/{_ID_PATTERN}$"), "api_monitor_delete", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/monitors/{_ID_PATTERN}/run$"), "api_monitor_run", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/monitors/{_ID_PATTERN}/runs$"), "api_monitor_runs", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/notifications$"), "api_notifications", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/notifications/read$"), "api_notifications_read", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/investigations/{_ID_PATTERN}/archive$"), "api_case_archive", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/investigations/{_ID_PATTERN}/duplicate$"), "api_case_duplicate", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/investigations/{_ID_PATTERN}/package$"), "api_case_package", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cases/import$"), "api_case_import", 72 * 1024 * 1024),
    ("GET", re.compile(rf"^/api/evidence/{_ID_PATTERN}/custody$"), "api_evidence_custody", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/evidence/{_ID_PATTERN}/notes$"), "api_evidence_notes", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/evidence/{_ID_PATTERN}/notes$"), "api_evidence_note_add", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/plugins/rescan$"), "api_plugins_rescan", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/plugins/([a-z0-9][a-z0-9-]{1,40})/enable$"), "api_plugin_enable", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/plugins/([a-z0-9][a-z0-9-]{1,40})/disable$"), "api_plugin_disable", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/taxii/servers$"), "api_taxii_servers", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/taxii/servers$"), "api_taxii_server_add", MAX_BODY_BYTES),
    ("DELETE", re.compile(rf"^/api/taxii/servers/{_ID_PATTERN}$"), "api_taxii_server_delete", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/taxii/servers/{_ID_PATTERN}/discover$"), "api_taxii_discover", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/taxii/servers/{_ID_PATTERN}/collections$"), "api_taxii_collections", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/taxii/servers/{_ID_PATTERN}/pull$"), "api_taxii_pull", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/taxii/objects$"), "api_taxii_objects", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/taxii/object$"), "api_taxii_object", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/taxii/objects/to-case$"), "api_taxii_to_case", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/sigma$"), "api_sigma_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/sigma/refresh$"), "api_sigma_refresh", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/sigma/rules$"), "api_sigma_rules", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/sigma/rules/([0-9a-fA-F-]{8,64})$"), "api_sigma_rule", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/transforms$"), "api_transforms_get", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/transforms/run$"), "api_transforms_run", MAX_BODY_BYTES),
    (
        "GET",
        re.compile(rf"^/api/entities/{_ID_PATTERN}/transforms$"),
        "api_entity_transforms",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/entities/{_ID_PATTERN}/aliases$"),
        "api_entity_aliases",
        MAX_BODY_BYTES,
    ),
    ("GET", re.compile(r"^/api/resolution/candidates$"), "api_resolution_candidates", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/resolution/dismiss$"), "api_resolution_dismiss", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/resolution/merge$"), "api_resolution_merge", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/entities$"), "api_entities_get", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/entities$"), "api_entity_post", MAX_BODY_BYTES),
    (
        "GET",
        re.compile(rf"^/api/entities/{_ID_PATTERN}$"),
        "api_entity_get",
        MAX_BODY_BYTES,
    ),
    (
        "PATCH",
        re.compile(rf"^/api/entities/{_ID_PATTERN}$"),
        "api_entity_patch",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/entities/{_ID_PATTERN}$"),
        "api_entity_delete",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/entities/{_ID_PATTERN}/sources$"),
        "api_entity_source_link",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/entities/{_ID_PATTERN}/sources/{_ID_PATTERN}$"),
        "api_entity_source_unlink",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/relationships$"),
        "api_relationships_get",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/relationships$"),
        "api_relationship_post",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/relationships/types$"),
        "api_relationship_types",
        MAX_BODY_BYTES,
    ),
    (
        "PATCH",
        re.compile(rf"^/api/relationships/{_ID_PATTERN}$"),
        "api_relationship_patch",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/relationships/{_ID_PATTERN}$"),
        "api_relationship_delete",
        MAX_BODY_BYTES,
    ),
    ("GET", re.compile(r"^/api/sources$"), "api_sources_get", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/sources$"), "api_source_post", MAX_BODY_BYTES),
    (
        "GET",
        re.compile(rf"^/api/sources/{_ID_PATTERN}$"),
        "api_source_get",
        MAX_BODY_BYTES,
    ),
    (
        "PATCH",
        re.compile(rf"^/api/sources/{_ID_PATTERN}$"),
        "api_source_patch",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/sources/{_ID_PATTERN}$"),
        "api_source_delete",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/evidence$"),
        "api_evidence_get",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/evidence$"),
        "api_investigation_evidence_post",
        MAX_EVIDENCE_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/evidence/{_ID_PATTERN}$"),
        "api_evidence_get_one",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/evidence/{_ID_PATTERN}$"),
        "api_evidence_delete",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/evidence/{_ID_PATTERN}/verify$"),
        "api_evidence_verify",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/evidence/{_ID_PATTERN}/download$"),
        "api_evidence_download",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/evidence/{_ID_PATTERN}/preview$"),
        "api_evidence_preview",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/entities$"),
        "api_investigation_entity_link",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/entities/{_ID_PATTERN}$"),
        "api_investigation_entity_unlink",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/sources$"),
        "api_investigation_source_link",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/sources/{_ID_PATTERN}$"),
        "api_investigation_source_unlink",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/intelligence/files$"),
        "api_file_analyses_get",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/intelligence/files$"),
        "api_file_analysis_post",
        MAX_FILE_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/intelligence/files/{_ID_PATTERN}$"),
        "api_file_analysis_get",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/intelligence/yara$"),
        "api_yara_list",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/intelligence/yara$"),
        "api_yara_create",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/intelligence/yara/test$"),
        "api_yara_test",
        MAX_FILE_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/intelligence/yara/{_ID_PATTERN}$"),
        "api_yara_get",
        MAX_BODY_BYTES,
    ),
    (
        "PATCH",
        re.compile(rf"^/api/intelligence/yara/{_ID_PATTERN}$"),
        "api_yara_patch",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/intelligence/yara/{_ID_PATTERN}$"),
        "api_yara_delete",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/intelligence/files/{_ID_PATTERN}/similar$"),
        "api_file_similar_get",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/intelligence/text$"),
        "api_triage_post",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/intelligence/inspect$"),
        "api_indicator_inspect",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/coverage$"),
        "api_investigation_coverage",
        MAX_BODY_BYTES,
    ),
    ("GET", re.compile(r"^/api/indicators$"), "api_indicators_get", MAX_BODY_BYTES),
    (
        "POST",
        re.compile(r"^/api/indicators/assessment$"),
        "api_indicator_assessment",
        MAX_BODY_BYTES,
    ),
    ("GET", re.compile(r"^/api/settings$"), "api_settings_get", MAX_BODY_BYTES),
    ("PATCH", re.compile(r"^/api/settings$"), "api_settings_patch", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/modules$"), "api_modules_get", MAX_BODY_BYTES),
    (
        "PATCH",
        re.compile(r"^/api/modules/([A-Za-z0-9-]{1,64})$"),
        "api_module_patch",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/utilities/schema-audit$"),
        "api_utilities_schema_audit",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/utilities/schema-audit/migrations$"),
        "api_utilities_schema_migrations",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/utilities/schema-audit/wal$"),
        "api_utilities_schema_wal",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/utilities/deletion-audit/verify$"),
        "api_utilities_deletion_verify",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/utilities/deletion-audit$"),
        "api_utilities_deletion_report",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/utilities/parser-cache$"),
        "api_utilities_parser_cache_get",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(r"^/api/utilities/parser-cache$"),
        "api_utilities_parser_cache_delete",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/intel/connectors$"),
        "api_intel_connectors",
        MAX_BODY_BYTES,
    ),
    ("PUT", re.compile(r"^/api/intel/connectors/([a-z0-9][a-z0-9-]{1,62})$"), "api_intel_connector_put", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/intel/runs/{_ID_PATTERN}/cancel$"), "api_intel_run_cancel", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/osint/catalog$"), "api_osint_catalog", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/catalog/stats$"), "api_catalog_stats", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/catalog/candidates$"), "api_catalog_candidates", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/catalog/candidates/([a-z0-9_]+)$"), "api_catalog_candidate_get", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/catalog/osint$"), "api_catalog_osint", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/catalog/osint/([a-z0-9_]+)$"), "api_catalog_osint_get", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/catalog/sources$"), "api_catalog_sources", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/catalog/sources/(.+)$"), "api_catalog_source_get", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/catalog/phone$"), "api_catalog_phone", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/intel/phone-mentions$"), "api_intel_phone_mentions", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/osint/detect$"), "api_osint_detect", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/osint/investigations$"), "api_osint_list", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/osint/investigations$"), "api_osint_create", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}$"), "api_osint_get", MAX_BODY_BYTES),
    ("DELETE", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}$"), "api_osint_delete", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}/run$"), "api_osint_run", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}/cancel$"), "api_osint_cancel", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}/notes$"), "api_osint_note", MAX_BODY_BYTES),
    ("PUT", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}/tags$"), "api_osint_tags", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}/relations$"), "api_osint_relation", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}/files$"), "api_osint_file", MAX_FILE_BODY_BYTES),
    ("GET", re.compile(rf"^/api/osint/investigations/{_ID_PATTERN}/export$"), "api_osint_export", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/registry/status$"), "api_registry_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/registry/setup$"), "api_registry_setup", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/registry/unlock$"), "api_registry_unlock", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/registry/lock$"), "api_registry_lock", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/registry/people$"), "api_registry_list", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/registry/people$"), "api_registry_create", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/registry/search$"), "api_registry_search", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/registry/people/{_ID_PATTERN}$"), "api_registry_get", MAX_BODY_BYTES),
    ("PATCH", re.compile(rf"^/api/registry/people/{_ID_PATTERN}$"), "api_registry_update", MAX_BODY_BYTES),
    ("DELETE", re.compile(rf"^/api/registry/people/{_ID_PATTERN}$"), "api_registry_delete", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/registry/people/{_ID_PATTERN}/revoke$"), "api_registry_revoke", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/registry/people/{_ID_PATTERN}/export$"), "api_registry_export", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/sniper/catalog$"), "api_sniper_catalog", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/sniper/searches$"), "api_sniper_searches", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/sniper/searches$"), "api_sniper_search_post", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/sniper/searches/{_ID_PATTERN}$"), "api_sniper_search_get", MAX_BODY_BYTES),
    ("DELETE", re.compile(rf"^/api/sniper/searches/{_ID_PATTERN}$"), "api_sniper_search_delete", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/sniper/searches/{_ID_PATTERN}/cancel$"), "api_sniper_search_cancel", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/sniper/searches/{_ID_PATTERN}/promote$"), "api_sniper_search_promote", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/sniper/searches/{_ID_PATTERN}/export$"), "api_sniper_search_export", MAX_BODY_BYTES),
    (
        "GET",
        re.compile(r"^/api/attack$"),
        "api_attack_status",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/attack/refresh$"),
        "api_attack_refresh",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/attack/matrix$"),
        "api_attack_matrix",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/attack/search$"),
        "api_attack_search",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/attack/techniques/(T\d{4}(?:\.\d{3})?)$"),
        "api_attack_technique",
        MAX_BODY_BYTES,
    ),
    ("GET", re.compile(r"^/api/attack/groups$"), "api_attack_groups", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/attack/groups/(G\d{4})$"), "api_attack_group", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/investigations/{_ID_PATTERN}/actors$"), "api_case_actors", MAX_BODY_BYTES),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/techniques$"),
        "api_case_techniques",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/techniques$"),
        "api_case_technique_link",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/techniques/suggestions$"),
        "api_case_technique_suggestions",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(rf"^/api/investigations/{_ID_PATTERN}/techniques/(T\d{{4}}(?:\.\d{{3}})?)$"),
        "api_case_technique_unlink",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/analytics$"),
        "api_analytics",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(r"^/api/intel/keys$"),
        "api_intel_keys",
        MAX_BODY_BYTES,
    ),
    (
        "PUT",
        re.compile(r"^/api/intel/keys/([a-z0-9-]{2,40})$"),
        "api_intel_key_put",
        MAX_BODY_BYTES,
    ),
    (
        "DELETE",
        re.compile(r"^/api/intel/keys/([a-z0-9-]{2,40})$"),
        "api_intel_key_delete",
        MAX_BODY_BYTES,
    ),
    ("POST", re.compile(r"^/api/intelligence/email$"), "api_email_analysis", 4 * 1024 * 1024),
    ("POST", re.compile(r"^/api/intelligence/live-checks$"), "api_live_check_post", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/intelligence/live-checks$"), "api_live_checks", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/intelligence/live-checks/{_ID_PATTERN}$"), "api_live_check_get", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/intelligence/live-checks/{_ID_PATTERN}/screenshot$"), "api_live_check_screenshot", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/cti-platforms$"), "api_cti_platforms", MAX_BODY_BYTES),
    ("PUT", re.compile(r"^/api/cti-platforms/(misp|opencti)$"), "api_cti_platform_put", MAX_BODY_BYTES),
    ("DELETE", re.compile(r"^/api/cti-platforms/(misp|opencti)$"), "api_cti_platform_delete", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-platforms/(misp|opencti)/check$"), "api_cti_platform_check", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/investigations/{_ID_PATTERN}/push/(misp|opencti)$"), "api_case_push", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/investigations/{_ID_PATTERN}/pushes$"), "api_case_pushes", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/assistant$"), "api_assistant_status", MAX_BODY_BYTES),
    ("PUT", re.compile(r"^/api/assistant/config$"), "api_assistant_config", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/assistant/models$"), "api_assistant_models", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/assistant/conversations$"), "api_assistant_start", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/assistant/conversations/{_ID_PATTERN}$"), "api_assistant_conversation", MAX_BODY_BYTES),
    ("DELETE", re.compile(rf"^/api/assistant/conversations/{_ID_PATTERN}$"), "api_assistant_conversation_delete", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/assistant/conversations/{_ID_PATTERN}/messages$"), "api_assistant_message", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/assistant/conversations/{_ID_PATTERN}/confirm$"), "api_assistant_confirm", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/assistant/conversations/{_ID_PATTERN}/stop$"), "api_assistant_stop", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/assistant/files$"), "api_assistant_files", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/assistant/files/([A-Za-z0-9%._-]{1,300})$"), "api_assistant_file_get", MAX_BODY_BYTES),
    ("DELETE", re.compile(r"^/api/assistant/files/([A-Za-z0-9%._-]{1,300})$"), "api_assistant_file_delete", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/intel/detect$"), "api_intel_detect", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/investigations/{_ID_PATTERN}/capture$"), "api_evidence_capture", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/investigations/{_ID_PATTERN}/evidence-package$"), "api_evidence_package", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/evidence/verify-all$"), "api_evidence_verify_all", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/intel/compare$"), "api_intel_compare", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/ai/sessions$"), "api_ai_sessions_get", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/ai/sessions$"), "api_ai_sessions_post", MAX_BODY_BYTES),
    ("GET", re.compile(rf"^/api/ai/sessions/{_ID_PATTERN}$"), "api_ai_session_get", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/ai/test$"), "api_ai_test", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/geoint/export$"), "api_geo_export", MAX_BODY_BYTES),
    ("POST", re.compile(rf"^/api/investigations/{_ID_PATTERN}/geo-points$"), "api_geo_point_post", MAX_BODY_BYTES),
    ("DELETE", re.compile(rf"^/api/geo-points/{_ID_PATTERN}$"), "api_geo_point_delete", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/intel/runs$"), "api_intel_runs_get", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/intel/runs$"), "api_intel_runs_post", MAX_BODY_BYTES),
    (
        "GET",
        re.compile(rf"^/api/intel/runs/{_ID_PATTERN}$"),
        "api_intel_run_get",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/intel/runs/{_ID_PATTERN}/record$"),
        "api_intel_run_record",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(rf"^/api/intel/runs/{_ID_PATTERN}/promote$"),
        "api_intel_run_promote",
        MAX_BODY_BYTES,
    ),
    ("GET", re.compile(r"^/api/graph/path$"), "api_graph_path", MAX_BODY_BYTES),
    (
        "GET",
        re.compile(r"^/api/intel/cisa-kev$"),
        "api_cisa_kev_get",
        MAX_BODY_BYTES,
    ),
    (
        "POST",
        re.compile(r"^/api/intel/cisa-kev/refresh$"),
        "api_cisa_kev_refresh",
        MAX_BODY_BYTES,
    ),
    (
        "GET",
        re.compile(rf"^/reports/{_ID_PATTERN}$"),
        "api_print_report",
        MAX_BODY_BYTES,
    ),
    # Git read-only surface (ETAPA 002/T008). All verbs are POST because the
    # analyst-supplied snapshot travels in the JSON body; none of them mutate
    # workspace state and all keep the ordinary 1 MiB body cap.
    ("POST", re.compile(r"^/api/git/inventory$"), "api_git_inventory", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/git/validate$"), "api_git_validate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/git/compare$"), "api_git_compare", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/git/integrity$"), "api_git_integrity", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/git/explain$"), "api_git_explain", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/git/export$"), "api_git_export", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/git/report$"), "api_git_report", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/git/index$"), "api_git_index", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/git/track$"), "api_git_track", MAX_BODY_BYTES),
    # Series read-only surface (ETAPA 003/T011). All nine verbs take the
    # event snapshot in the JSON body, keep the ordinary 1 MiB body cap and
    # gate on the analytics module; none of them mutates case or schema state.
    ("POST", re.compile(r"^/api/series/inventory$"), "api_series_inventory", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/series/validate$"), "api_series_validate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/series/classify$"), "api_series_classify", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/series/explain$"), "api_series_explain", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/series/export$"), "api_series_export", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/series/report$"), "api_series_report", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/series/integrity$"), "api_series_integrity", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/series/index$"), "api_series_index", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/series/watch$"), "api_series_watch", MAX_BODY_BYTES),
    # CTI bundle read-only surface (ETAPA 004/T007). All nine verbs take the
    # analyst-supplied bundle in the JSON body, keep the ordinary 1 MiB body
    # cap and gate on cti-exchange; none mutates case or schema state.
    ("POST", re.compile(r"^/api/cti-bundle/inventory$"), "api_cti_bundle_inventory", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-bundle/validate$"), "api_cti_bundle_validate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-bundle/compare$"), "api_cti_bundle_compare", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-bundle/integrity$"), "api_cti_bundle_integrity", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-bundle/explain$"), "api_cti_bundle_explain", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-bundle/export$"), "api_cti_bundle_export", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-bundle/report$"), "api_cti_bundle_report", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-bundle/index$"), "api_cti_bundle_index", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/cti-bundle/track$"), "api_cti_bundle_track", MAX_BODY_BYTES),
    # Nmap offline read-only surface (ETAPA 005). Twelve verbs, no active scan.
    ("POST", re.compile(r"^/api/nmap/inventory$"), "api_nmap_inventory", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/validate$"), "api_nmap_validate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/classify$"), "api_nmap_classify", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/correlate$"), "api_nmap_correlate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/explain$"), "api_nmap_explain", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/export$"), "api_nmap_export", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/report$"), "api_nmap_report", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/index$"), "api_nmap_index", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/integrity$"), "api_nmap_integrity", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/compare$"), "api_nmap_compare", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/detect-changes$"), "api_nmap_detect_changes", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/nmap/track$"), "api_nmap_track", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/inventory$"), "api_endpoint_inventory", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/validate$"), "api_endpoint_validate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/classify$"), "api_endpoint_classify", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/correlate$"), "api_endpoint_correlate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/explain$"), "api_endpoint_explain", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/export$"), "api_endpoint_export", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/report$"), "api_endpoint_report", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/index$"), "api_endpoint_index", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/integrity$"), "api_endpoint_integrity", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/compare$"), "api_endpoint_compare", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/detect-changes$"), "api_endpoint_detect_changes", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/endpoint/track$"), "api_endpoint_track", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/inventory$"), "api_db_audit_inventory", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/validate$"), "api_db_audit_validate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/classify$"), "api_db_audit_classify", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/correlate$"), "api_db_audit_correlate", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/explain$"), "api_db_audit_explain", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/export$"), "api_db_audit_export", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/report$"), "api_db_audit_report", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/index$"), "api_db_audit_index", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/integrity$"), "api_db_audit_integrity", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/compare$"), "api_db_audit_compare", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/detect-changes$"), "api_db_audit_detect_changes", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/db-audit/track$"), "api_db_audit_track", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/inventory$"), "api_firmware_inventory", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/validate$"), "api_firmware_validate", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/classify$"), "api_firmware_classify", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/correlate$"), "api_firmware_correlate", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/explain$"), "api_firmware_explain", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/export$"), "api_firmware_export", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/report$"), "api_firmware_report", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/index$"), "api_firmware_index", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/integrity$"), "api_firmware_integrity", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/compare$"), "api_firmware_compare", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/detect-changes$"), "api_firmware_detect_changes", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/firmware/track$"), "api_firmware_track", MAX_FILE_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/acquisition/catalog$"), "api_w3_acquisition_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/acquisition/preflight$"), "api_w3_acquisition_preflight", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/acquisition/inspect$"), "api_w3_acquisition_inspect", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/acquisition/plan$"), "api_w3_acquisition_plan", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/acquisition/verify$"), "api_w3_acquisition_verify", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/acquisition/custody$"), "api_w3_acquisition_custody", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/partitions/catalog$"), "api_w3_partitions_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/partitions/inspect$"), "api_w3_partitions_inspect", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/windows/catalog$"), "api_w3_windows_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/windows/events$"), "api_w3_windows_events", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/windows/artifacts$"), "api_w3_windows_artifacts", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/windows/registry$"), "api_w3_windows_registry", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/windows/system$"), "api_w3_windows_system", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/windows/coverage$"), "api_w3_windows_coverage", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/unix/catalog$"), "api_w3_unix_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/unix/auth$"), "api_w3_unix_auth", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/unix/packages$"), "api_w3_unix_packages", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/unix/services$"), "api_w3_unix_services", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/unix/network$"), "api_w3_unix_network", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/unix/kernel$"), "api_w3_unix_kernel", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/macos/catalog$"), "api_w3_macos_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/macos/parse$"), "api_w3_macos_parse", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/macos/compare$"), "api_w3_macos_compare", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/macos/inspect-copy$"), "api_w3_macos_inspect_copy", MAX_FILE_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/browser/catalog$"), "api_w3_browser_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/browser/parse$"), "api_w3_browser_parse", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/browser/compare$"), "api_w3_browser_compare", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/browser/inspect-copy$"), "api_w3_browser_inspect_copy", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/browser/bundle$"), "api_w3_browser_bundle", MAX_FILE_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/mobile/catalog$"), "api_w3_mobile_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/mobile/parse$"), "api_w3_mobile_parse", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/mobile/compare$"), "api_w3_mobile_compare", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/mobile/inspect-copy$"), "api_w3_mobile_inspect_copy", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/mobile/mask$"), "api_w3_mobile_mask", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/documents/classify$"), "api_w3_documents_classify", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/documents/pdf$"), "api_w3_documents_pdf", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/documents/ooxml$"), "api_w3_documents_ooxml", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/documents/odf$"), "api_w3_documents_odf", MAX_FILE_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/checks/catalog$"), "api_w3_checks_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/cloud/analyze$"), "api_w3_cloud_analyze", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/containers/analyze$"), "api_w3_containers_analyze", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/network/analyze$"), "api_w3_network_analyze", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/protocols/analyze$"), "api_w3_protocols_analyze", MAX_FILE_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/vuln-context/status$"), "api_vuln_context_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/vuln-context/identifiers$"), "api_vuln_context_identifiers", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/vuln-context/scoring$"), "api_vuln_context_scoring", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/vuln-context/decisions$"), "api_vuln_context_decisions", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/vuln-lifecycle/status$"), "api_vuln_lifecycle_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/vuln-lifecycle/imports$"), "api_vuln_lifecycle_imports", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/vuln-lifecycle/matching$"), "api_vuln_lifecycle_matching", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/vuln-lifecycle/remediation$"), "api_vuln_lifecycle_remediation", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/vuln-lifecycle/review$"), "api_vuln_lifecycle_review", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/sbom/status$"), "api_sbom_analysis_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/sbom/inventory$"), "api_sbom_analysis_inventory", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/sbom/licenses$"), "api_sbom_analysis_licenses", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/sbom/trust$"), "api_sbom_analysis_trust", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/supply-chain/status$"), "api_supply_chain_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/supply-chain/workflows$"), "api_supply_chain_workflows", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/supply-chain/manifests$"), "api_supply_chain_manifests", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/supply-chain/dependencies$"), "api_supply_chain_dependencies", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/supply-chain/notices$"), "api_supply_chain_notices", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/supply-chain/origins$"), "api_supply_chain_origins", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/supply-chain/inventories$"), "api_supply_chain_inventories", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/code-audit/status$"), "api_code_audit_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/code-audit/import$"), "api_code_audit_import", MAX_FILE_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/code-audit/baseline$"), "api_code_audit_baseline", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/code-audit/terraform$"), "api_code_audit_terraform", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/code-audit/cloud$"), "api_code_audit_cloud", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/iac-audit/status$"), "api_iac_audit_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/iac-audit/manifests$"), "api_iac_audit_manifests", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/iac-audit/dependencies$"), "api_iac_audit_dependencies", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/iac-audit/secrets$"), "api_iac_audit_secrets", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/iac-audit/review$"), "api_iac_audit_review", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/reverse-static/status$"), "api_reverse_static_status", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/reverse-static/annotations$"), "api_reverse_static_annotations", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/reverse-static/functions$"), "api_reverse_static_functions", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/reverse-static/binaries$"), "api_reverse_static_binaries", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/malware/catalog$"), "api_w3_malware_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/malware/strings$"), "api_w3_malware_strings", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/malware/structure$"), "api_w3_malware_structure", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/malware/metadata$"), "api_w3_malware_metadata", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/malware/signals$"), "api_w3_malware_signals", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/detection/catalog$"), "api_w3_detection_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/detection/tests$"), "api_w3_detection_tests", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/detection/convert$"), "api_w3_detection_convert", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/detection/state$"), "api_w3_detection_state", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/detection/content$"), "api_w3_detection_content", MAX_FILE_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/hunt/catalog$"), "api_w3_hunt_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/hunt/timeline$"), "api_w3_hunt_timeline", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/hunt/coverage$"), "api_w3_hunt_coverage", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/hunt/temporal$"), "api_w3_hunt_temporal", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/hunt/bench$"), "api_w3_hunt_bench", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/incident/catalog$"), "api_w3_incident_catalog", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/incident/dossier$"), "api_w3_incident_dossier", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/incident/checks$"), "api_w3_incident_checks", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/incident/ops$"), "api_w3_incident_ops", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/incident/closure$"), "api_w3_incident_closure", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/privacy/sharing-policy$"), "api_w3_privacy_sharing_policy", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/privacy/jurisdictions$"), "api_w3_privacy_jurisdictions", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/privacy/telemetry$"), "api_w3_privacy_telemetry", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/privacy/plugin-assess$"), "api_w3_privacy_plugin_assess", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/privacy/demo-dataset$"), "api_w3_privacy_demo_dataset", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/governance/retention-check$"), "api_w3_governance_retention_check", MAX_BODY_BYTES),
    ("POST", re.compile(r"^/api/w3/governance/secret-preview$"), "api_w3_governance_secret_preview", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/governance/vault-status$"), "api_w3_governance_vault_status", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/reliability/diagnostic$"), "api_w3_reliability_diagnostic", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/w3/reliability/integrity$"), "api_w3_reliability_integrity", MAX_BODY_BYTES),
)


def create_server(database: str | Path, port: int = 8000) -> ThreadingHTTPServer:
    cache = _create_parser_cache(database)

    class BoundRequestHandler(RequestHandler):
        database_path = database
        parser_cache = cache

    server = ThreadingHTTPServer(("127.0.0.1", port), BoundRequestHandler)
    server.daemon_threads = True
    return server


def prepare_runtime(database: str | Path) -> None:
    """What a running workstation needs besides the HTTP server: interrupted
    runs closed, approved plugins loaded and the monitor scheduler started."""
    recover_interrupted_runs(str(database))
    sniper.recover_interrupted(str(database))
    sniper.purge_expired(str(database))
    assistant.recover(str(database))
    loaded = plugins.load_approved(str(database))
    if loaded:
        print(f"Plugins loaded: {', '.join(loaded)}")
    monitoring.SCHEDULER.start(str(database))


def serve(database: str | Path, port: int = 8000) -> None:
    server = create_server(database, port)
    prepare_runtime(database)
    print(f"GARBAGE local interface: http://127.0.0.1:{server.server_port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
