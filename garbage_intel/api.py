"""Loopback-only HTTP API and web interface for the GARBAGE workspace."""

from __future__ import annotations

import base64
import binascii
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
from . import assistant, cases, cti_platforms, custody, monitoring, plugins
from .report_sections import parse_sections
from .validation import parse_integer, require_string
from .graph_io import import_graph
from .graph_add import add_to_graph
from .auto_pivot import expand as auto_pivot
from .resolution import dismiss_pair, entity_aliases, find_candidates, merge_entities
from .transforms import entity_history, list_transforms, run_transforms
from .intel_keys import delete_key, list_keys, set_key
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
    "world.json": "application/json; charset=utf-8",
    "views-geoint.js": "text/javascript; charset=utf-8",
    "views-feeds.js": "text/javascript; charset=utf-8",
    "views-actors.js": "text/javascript; charset=utf-8",
    "views-monitors.js": "text/javascript; charset=utf-8",
    "views-sniper.js": "text/javascript; charset=utf-8",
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


ROUTES: tuple[tuple[str, re.Pattern[str], str, int], ...] = (
    ("GET", re.compile(r"^/api/health$"), "api_health", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/overview$"), "api_overview", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/search$"), "api_search", MAX_BODY_BYTES),
    ("GET", re.compile(r"^/api/system$"), "api_system", MAX_BODY_BYTES),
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
