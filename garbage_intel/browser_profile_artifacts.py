"""Privacy-preserving inventory of browser profiles and local VPN artifacts.

This module implements the G-0268..G-0284 proposals from the area 06 catalog.
It works exclusively on files, directories and copies that the operator points
at explicitly: there is no implicit home-directory scan, no process execution,
no network access, no decryption of credential material and no correlation of
records to people. Every reader is stdlib-only and, for SQLite sources, uses
``mode=ro&immutable=1`` plus ``PRAGMA query_only`` so the source is never
modified and no ``-wal``/``-shm``/``-journal`` sidecar is created beside it.

The outputs are deliberately *structural*: table names, column names, row
counts, file metadata, status words and technical identifiers (origins,
schemes, hosts). Stored values such as autofill contents, password hashes,
session URLs, cookies and VPN private keys are never returned. When a piece of
information would require reading them, the report says so explicitly instead
of guessing.

Nothing here is wired into ``api.py``, ``web/``, ``db.py`` or other modules'
public APIs. The caller decides what, if anything, to persist.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .errors import ValidationError

__all__ = [
    "MAX_SCAN_FILES",
    "MAX_TEXT_BYTES",
    "autofill_presence",
    "password_entries",
    "encrypted_credential_stores",
    "portable_profiles",
    "session_files",
    "synced_session_metadata",
    "web_data_schema",
    "import_browser_diagnostics",
    "favicon_origins",
    "compare_favicon_inventories",
    "profile_integrity",
    "schema_migrations",
    "wal_shm_state",
    "browser_update_history",
    "protocol_handlers",
    "vpn_config_profile",
    "vpn_connection_logs",
]

MAX_SCAN_FILES = 5_000
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_LOG_EVENTS = 1_000
MAX_ORIGINS = 1_000
MAX_FAVICON_ROWS = 50_000
MAX_SQL_ROWS = 50_000

_CHROMIUM_AUTOFILL_TABLES = (
    "autofill",
    "autofill_profiles",
    "autofill_profile_names",
    "autofill_profile_emails",
    "autofill_profile_phones",
    "autofill_profile_addresses",
    "credit_cards",
    "masked_credit_cards",
)
_FIREFOX_AUTOFILL_TABLES = ("moz_formhistory",)
_WEB_DATA_TABLES = _CHROMIUM_AUTOFILL_TABLES + ("keywords",)

_PORTABLE_MARKERS = {
    "portable": "unknown",
    "portable.txt": "unknown",
    "portable.ini": "unknown",
    "firefoxportable.ini": "firefox",
    "chromeportable.ini": "chromium",
    "chromiumportable.ini": "chromium",
    "braveportable.ini": "brave",
    "librewolfportable.ini": "librewolf",
    "opera portable.ini": "opera",
}
_BROWSER_BINARIES = {
    "chrome.exe": "chromium",
    "chrome": "chromium",
    "google-chrome": "chromium",
    "chromium": "chromium",
    "chromium.exe": "chromium",
    "firefox.exe": "firefox",
    "firefox": "firefox",
    "msedge.exe": "edge",
    "microsoftedge.exe": "edge",
    "brave.exe": "brave",
    "opera.exe": "opera",
}
_PROFILE_DIR_NAMES = {
    "user data",
    "default",
    "profile",
    "profiles",
    "profile.default",
}
_SESSION_PREFIXES = ("session_", "tabs_", "session-", "tabs-")
_SESSION_EXACT = {
    "session",
    "tabs",
    "current session",
    "current tabs",
    "last session",
    "last tabs",
}
_SYNC_TOKENS = (
    "sync data",
    "account data",
    "syncedsession",
    "sessionstore-synced",
    "sync_sessions",
    "sync-sessions",
    "synced sessions",
    "syncmetadata",
    "sync.db",
)
_REPORT_FIELDS = {
    "version",
    "build id",
    "build_id",
    "buildid",
    "revision",
    "os type",
    "os_type",
    "update channel",
    "update_channel",
}
_TIMESTAMP_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b"
)
_VERSION_RE = re.compile(r"(?<![\d.])\d+\.\d+(?:\.\d+){1,3}(?![\d.])")

# Status words only: no dynamic line content is retained from VPN logs.
_VPN_LOG_STATES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b(?:auth(?:entication)? failed|tls error|verify error|"
            r"handshake failed|connection failed|fatal error|update failed)\b"
        ),
        "failed",
    ),
    (
        re.compile(
            r"(?i)\b(?:connection reset|disconnected|session terminated|sigterm|"
            r"connection closed)\b"
        ),
        "terminated",
    ),
    (
        re.compile(
            r"(?i)\b(?:initialization sequence completed|connection established|"
            r"udp connection established|tcp connection established|"
            r"peer connection initiated|handshake completed|tunnel established)\b"
        ),
        "established",
    ),
    (
        re.compile(
            r"(?i)\b(?:connection initiated|connection attempted|reconnecting|"
            r"handshake initiation|sending handshake|checking for updates|"
            r"downloading update|installing update|update available)\b"
        ),
        "attempted",
    ),
)
_SECRET_BLOCKS = {
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "tls-crypt-v1",
    "secret",
    "auth-user-pass",
    "crl-verify",
    "pkcs12",
}
_SECRET_KEYS = {
    "key",
    "privatekey",
    "tlsauth",
    "tlscrypt",
    "tlscryptv2",
    "secret",
    "password",
    "pass",
    "auth_token",
    "authtoken",
    "presharedkey",
    "sharedsecret",
    "user",
    "username",
    "auth_user_pass",
    "http_proxy_user",
    "http_proxy_pass",
    "remote_cert_tls",
    "cert",
    "ca",
}
# The parser normalises separators away, so compare against a pre-canonicalised
# set. Otherwise underscored entries such as ``auth_user_pass`` can never match
# a directive written as ``auth-user-pass`` and its value would be published.
_SECRET_DIRECTIVES = {
    key.replace("_", "").replace("-", "").replace(" ", "").casefold()
    for key in _SECRET_KEYS | _SECRET_BLOCKS
}
_DIAGNOSTIC_FIELD_RE = re.compile(
    r"(?im)^\s*(version|browser version|application version|build id|build_id|"
    r"revision|os type|os_type|update channel|update_channel)\s*[:=]\s*(.+?)\s*$"
)
_REG_COMMAND_RE = re.compile(
    r"^\s*\[HKEY_CLASSES_ROOT\\([^\\\]]+)\\shell\\open\\command\]\s*$",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Shared helpers


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(f"{name} must be a positive integer")
    return value


def _as_path(value: Any, label: str) -> Path:
    if isinstance(value, bytes) or not isinstance(value, (str, Path)):
        raise ValidationError(f"{label} must be a string or Path")
    return Path(value)


def _require_file(value: Any, label: str) -> Path:
    path = _as_path(value, label)
    if not path.is_file():
        raise ValidationError(f"{label} must be an existing regular file")
    return path


def _require_directory(value: Any, label: str) -> Path:
    path = _as_path(value, label)
    if not path.is_dir():
        raise ValidationError(f"{label} must be an existing directory")
    return path


def _paths(values: Any, label: str) -> list[Path]:
    if isinstance(values, (str, bytes, Path)) or not isinstance(values, Iterable):
        raise ValidationError(f"{label} must be an iterable of paths")
    result = [path for value in values for path in [_require_file(value, label)]]
    if not result:
        raise ValidationError(f"{label} must contain at least one file")
    return result


def _read_bytes(path: Path, *, max_bytes: int = MAX_TEXT_BYTES) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValidationError(f"file exceeds the {max_bytes}-byte read limit: {path.name}")
    return data


def _read_text(path: Path, *, max_bytes: int = MAX_TEXT_BYTES) -> str:
    return _read_bytes(path, max_bytes=max_bytes).decode("utf-8", "replace")


def _iso_time(timestamp: float) -> str:
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return ""


def _file_info(path: Path, root: Path | None = None) -> dict[str, Any]:
    stat = path.stat()
    try:
        relative = str(path.relative_to(root)) if root is not None else path.name
    except ValueError:
        relative = path.name
    return {
        "name": path.name,
        "path": str(path),
        "relative": relative,
        "size": stat.st_size,
        "modified": _iso_time(stat.st_mtime),
    }


def _walk_files(root: Path, limit: int) -> tuple[list[Path], bool]:
    found: list[Path] = []
    truncated = False
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name for name in dirnames if not (Path(directory) / name).is_symlink()
        )
        for name in sorted(filenames):
            candidate = Path(directory) / name
            if candidate.is_symlink() or not candidate.is_file():
                continue
            if len(found) >= limit:
                truncated = True
                break
            found.append(candidate)
        if truncated:
            break
    return found, truncated


def _connect_read_only(path: Path) -> sqlite3.Connection:
    uri = f"{path.absolute().as_uri()}?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        return connection
    except BaseException:
        connection.close()
        raise


def _identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _table_map(connection: sqlite3.Connection) -> dict[str, str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    ).fetchall()
    return {str(row[0]).casefold(): str(row[0]) for row in rows}


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    rows = connection.execute(f"PRAGMA table_info({_identifier(table)})").fetchall()
    return {str(row[1]).casefold() for row in rows}


def _row_count(connection: sqlite3.Connection, table: str) -> int:
    value = connection.execute(
        f"SELECT count(*) FROM {_identifier(table)}"
    ).fetchone()[0]
    return int(value or 0)


def _safe_error(error: BaseException) -> str:
    text = " ".join(str(error).split())
    return text[:200]


def _origin(value: Any) -> str:
    """Reduce a URL to scheme://host[:port], discarding userinfo and everything else.

    ``netloc`` may carry ``user:password@`` credentials; they must never reach
    an inventory. Only the scheme, host and explicit port of a well-formed URL
    are kept.
    """
    if value is None:
        return ""
    parts = urlsplit(str(value))
    if not parts.scheme or not parts.netloc:
        return ""
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    origin = f"{parts.scheme.lower()}://{host.lower()}"
    if port is not None:
        origin += f":{port}"
    return origin


def _session_role(name: str) -> str:
    value = name.casefold()
    if value in _SESSION_EXACT or value.startswith(_SESSION_PREFIXES) or value.startswith("sessionstore"):
        return "active"
    if "recovery" in value:
        return "recovery"
    if "previous" in value or "last" in value:
        return "previous"
    if "upgrade" in value:
        return "upgrade"
    if "backup" in value or ".bak" in value:
        return "backup"
    return "unknown"


def _session_format(head: bytes) -> str:
    if head.startswith(b"mozLz40\x00"):
        return "jsonlz4"
    if head.startswith(b"\xec\xbe\xfa"):
        return "snss"
    if head.lstrip()[:1] == b"{":
        return "json"
    return "binary"


def _store_kind(path: Path, root: Path) -> str | None:
    name = path.name.casefold()
    parent = path.parent.name.casefold()
    exact = {
        "login data": "chromium_login_database",
        "login data for account": "chromium_account_login_database",
        "key4.db": "firefox_nss_key_database",
        "key3.db": "firefox_nss_key_database_legacy",
        "logins.json": "firefox_encrypted_logins",
        "signons.sqlite": "firefox_legacy_logins",
    }
    if name in exact:
        return exact[name]
    if name.startswith("keyring_") and name.endswith(".key"):
        return "gnome_keyring"
    if parent in {"keyrings", ".local/share/keyrings"} and name.endswith(".key"):
        return "gnome_keyring"
    if name.endswith(".kwl"):
        return "kde_wallet"
    if name.endswith(".keychain-db") or name in {"keychain-2.db", "keychain.plist"}:
        return "macos_keychain"
    return None


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def _timestamp(line: str) -> str:
    match = _TIMESTAMP_RE.search(line)
    if not match:
        return ""
    text = match.group(1).replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return ""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _redact(value: str) -> str:
    """Keep a field name for the report but never its stored value."""
    return value.strip()[:120] or "[empty]"


def _normalise_field(key: str) -> str:
    return key.strip().casefold().replace("_", " ").replace("-", " ")


# ---------------------------------------------------------------------------
# G-0268 / G-0269 / G-0270: credentials, structure only


def autofill_presence(database: str | Path) -> dict[str, Any]:
    """G-0268: report autofill table presence, columns and row counts only.

    Accepts a copied Chromium ``Web Data`` database or a Firefox
    ``formhistory.sqlite``. No cell value is selected: the report cannot
    disclose names, addresses, card numbers or typed form values.
    """
    path = _require_file(database, "database")
    wanted = _CHROMIUM_AUTOFILL_TABLES + _FIREFOX_AUTOFILL_TABLES
    result: dict[str, Any] = {
        "path": str(path),
        "source": "unknown",
        "tables": [],
        "missing": [],
        "records_total": 0,
        "values_read": False,
        "notes": ["column names and row counts only; no stored values were read"],
    }
    try:
        connection = _connect_read_only(path)
    except sqlite3.DatabaseError as error:
        result["error"] = _safe_error(error)
        return result
    with closing(connection):
        tables = _table_map(connection)
        present_names = {
            name.casefold() for name in wanted if name.casefold() in tables
        }
        if any(name in present_names for name in _CHROMIUM_AUTOFILL_TABLES):
            result["source"] = "chromium"
        elif any(name in present_names for name in _FIREFOX_AUTOFILL_TABLES):
            result["source"] = "firefox"
        for expected in dict.fromkeys(wanted):
            actual = tables.get(expected.casefold())
            if actual is None:
                result["missing"].append(expected)
                continue
            try:
                rows = _row_count(connection, actual)
                columns = sorted(_columns(connection, actual))
            except sqlite3.DatabaseError as error:
                result["tables"].append(
                    {
                        "name": actual,
                        "columns": [],
                        "rows": None,
                        "accessible": False,
                        "error": _safe_error(error),
                    }
                )
                continue
            result["tables"].append(
                {
                    "name": actual,
                    "columns": columns,
                    "rows": rows,
                    "accessible": True,
                    "error": None,
                }
            )
            result["records_total"] += rows
    if not result["tables"]:
        result["notes"].append("no known autofill table found in this database")
    return result


def password_entries(
    *,
    login_database: str | Path | None = None,
    logins_json: str | Path | None = None,
) -> dict[str, Any]:
    """G-0269: count local password-manager entries without reading secrets.

    ``login_database`` is a copied Chromium ``Login Data`` SQLite file;
    ``logins_json`` is a copied Firefox ``logins.json``. Only the number of
    entries is returned. Encrypted blobs are neither decrypted nor decoded,
    and usernames, passwords and origins are not read.
    """
    if login_database is None and logins_json is None:
        raise ValidationError("provide login_database and/or logins_json")
    result: dict[str, Any] = {
        "chromium_count": None,
        "firefox_count": None,
        "sources": [],
        "secrets_read": False,
        "notes": ["entry counts only; secrets are never decrypted or displayed"],
    }
    if login_database is not None:
        path = _require_file(login_database, "login_database")
        with closing(_connect_read_only(path)) as connection:
            tables = _table_map(connection)
            if "logins" not in tables:
                raise ValidationError("Chromium Login Data is missing table 'logins'")
            count = _row_count(connection, tables["logins"])
            columns = sorted(_columns(connection, tables["logins"]))
        result["chromium_count"] = count
        result["sources"].append(
            {
                "kind": "chromium",
                "path": str(path),
                "table": "logins",
                "columns": columns,
            }
        )
    if logins_json is not None:
        path = _require_file(logins_json, "logins_json")
        try:
            data = json.loads(_read_text(path))
        except json.JSONDecodeError as error:
            raise ValidationError(f"invalid logins.json: {_safe_error(error)}") from error
        entries = data.get("logins") if isinstance(data, Mapping) else None
        if not isinstance(entries, list):
            raise ValidationError("logins.json must contain a 'logins' list")
        result["firefox_count"] = len(entries)
        result["sources"].append(
            {"kind": "firefox", "path": str(path), "entries": len(entries)}
        )
    return result


def encrypted_credential_stores(
    root: str | Path, *, max_files: int = MAX_SCAN_FILES
) -> dict[str, Any]:
    """G-0270: list encrypted credential stores and state that they were not opened.

    ``root`` is a profile/collection directory chosen by the operator. File
    metadata only: no credential store is opened, parsed or decrypted.
    """
    directory = _require_directory(root, "root")
    limit = _positive_int(max_files, "max_files")
    files, truncated = _walk_files(directory, limit)
    stores: list[dict[str, Any]] = []
    for path in files:
        kind = _store_kind(path, directory)
        if kind is None:
            continue
        info = _file_info(path, directory)
        info.update(
            {
                "kind": kind,
                "encrypted": True,
                "opened": False,
                "note": "credential material not opened",
            }
        )
        stores.append(info)
    stores.sort(key=lambda item: item["relative"])
    return {
        "root": str(directory),
        "stores": stores,
        "scanned_files": len(files),
        "truncated": truncated,
        "opened_count": 0,
        "notes": ["presence and metadata only; no store was opened or decrypted"],
    }


# ---------------------------------------------------------------------------
# G-0271 / G-0272 / G-0273: profile layout and sessions


def portable_profiles(
    root: str | Path,
    *,
    default_roots: Iterable[str | Path] = (),
    max_files: int = MAX_SCAN_FILES,
) -> dict[str, Any]:
    """G-0271: find browser installs/profiles outside directories declared as default.

    Detection uses marker and binary file *names* under the supplied ``root``.
    It never scans a home directory implicitly and never reads file contents.
    ``default_roots`` are operator-supplied installation roots used only to
    compute ``outside_default``; without them the field is ``None``.
    """
    directory = _require_directory(root, "root")
    limit = _positive_int(max_files, "max_files")
    if isinstance(default_roots, (str, bytes, Path)) or not isinstance(default_roots, Iterable):
        raise ValidationError("default_roots must be an iterable of paths")
    roots = [_as_path(value, "default_roots") for value in default_roots]
    files, truncated = _walk_files(directory, limit)

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for path in files:
        name = path.name.casefold()
        browser = _PORTABLE_MARKERS.get(name)
        portable = browser is not None
        if browser is None:
            browser = _BROWSER_BINARIES.get(name)
        if browser is None:
            continue
        parent = path.parent
        profile = parent if parent.name.casefold() in _PROFILE_DIR_NAMES else parent
        install = profile.parent if profile != directory else profile
        key = (browser, str(install), str(profile))
        record = grouped.setdefault(
            key,
            {
                "browser": browser,
                "install_path": str(install),
                "profile_path": str(profile),
                "portable": False,
                "portable_markers": [],
                "evidence": [],
                "content_read": False,
            },
        )
        relative = str(path.relative_to(directory))
        if portable:
            record["portable"] = True
            record["portable_markers"].append(path.name)
        record["evidence"].append(relative)

    profiles = []
    for record in grouped.values():
        item = dict(record)
        for field in ("portable_markers", "evidence"):
            item[field] = sorted(set(item[field]))
        if roots:
            item["outside_default"] = all(
                not _is_relative_to(Path(item["profile_path"]), candidate)
                and not _is_relative_to(Path(item["install_path"]), candidate)
                for candidate in roots
            )
        else:
            item["outside_default"] = None
        profiles.append(item)
    profiles.sort(key=lambda item: (item["install_path"], item["browser"]))
    return {
        "root": str(directory),
        "profiles": profiles,
        "scanned_files": len(files),
        "truncated": truncated,
        "notes": [
            "names only under the supplied root; no implicit home scan and no content read",
            "outside_default is null when no default roots were supplied",
        ],
    }


def session_files(root: str | Path, *, max_files: int = MAX_SCAN_FILES) -> dict[str, Any]:
    """G-0272: catalog session/tab files without opening their content.

    Only eight leading bytes are read to label the container format. Tab
    titles, URLs and restore payloads are deliberately not extracted.
    """
    directory = _require_directory(root, "root")
    limit = _positive_int(max_files, "max_files")
    files, truncated = _walk_files(directory, limit)
    records: list[dict[str, Any]] = []
    for path in files:
        name = path.name.casefold()
        looks_session = (
            name in _SESSION_EXACT
            or name.startswith(_SESSION_PREFIXES)
            or "sessionstore" in name
            or name.endswith(".jsonlz4")
            or name.endswith(".baklz4")
            or "session" in path.parent.name.casefold()
        )
        if not looks_session:
            continue
        try:
            with path.open("rb") as handle:
                head = handle.read(8)
        except OSError:
            head = b""
        info = _file_info(path, directory)
        info.update(
            {
                "role": _session_role(path.name),
                "format": _session_format(head),
                "tabs": None,
                "external_content_opened": False,
                "bytes_read": len(head),
            }
        )
        records.append(info)
    records.sort(key=lambda item: item["relative"])
    return {
        "root": str(directory),
        "files": records,
        "scanned_files": len(files),
        "truncated": truncated,
        "notes": [
            "no tab URL, title or restore payload was opened; tabs is always null"
        ],
    }


def synced_session_metadata(
    root: str | Path, *, max_files: int = MAX_SCAN_FILES
) -> dict[str, Any]:
    """G-0273: separate synced-session metadata from local session files.

    Classification is based on artifact names and directory names. No session
    content is opened, so a synced store is never presented as local data (or
    vice versa) on the basis of guessed contents.
    """
    directory = _require_directory(root, "root")
    limit = _positive_int(max_files, "max_files")
    files, truncated = _walk_files(directory, limit)
    local: list[dict[str, Any]] = []
    synced: list[dict[str, Any]] = []
    for path in files:
        try:
            value = str(path.relative_to(directory)).casefold()
        except ValueError:
            value = path.name.casefold()
        name = path.name.casefold()
        if any(token in value for token in _SYNC_TOKENS):
            kind = "synced_session" if "session" in value else "sync_store"
        elif _session_role(name) != "unknown" or "sessionstore" in name:
            kind = "local_session"
        else:
            continue
        info = _file_info(path, directory)
        info["kind"] = kind
        info["content_read"] = False
        (local if kind == "local_session" else synced).append(info)
    for item in synced:
        item["differentiated_from_local"] = True
        item["local_counterpart"] = local[0]["relative"] if local else None
        item["note"] = "synced metadata; not treated as a local acquisition"
    for item in local:
        item["differentiated_from_local"] = True
        item["local_counterpart"] = item["relative"]
        item["note"] = "local session artifact"
    local.sort(key=lambda item: item["relative"])
    synced.sort(key=lambda item: item["relative"])
    return {
        "root": str(directory),
        "synced": synced,
        "local": local,
        "scanned_files": len(files),
        "truncated": truncated,
        "content_read": False,
        "notes": ["classification by artifact name only; content never opened"],
    }


# ---------------------------------------------------------------------------
# G-0274 / G-0275 / G-0278 / G-0279 / G-0280: database metadata and reports


def web_data_schema(database: str | Path) -> dict[str, Any]:
    """G-0274: report Chromium Web Data structure and schema versions.

    Returns ``PRAGMA user_version``/``schema_version`` plus table names, column
    names and row counts. Cell values are never selected.
    """
    path = _require_file(database, "database")
    result: dict[str, Any] = {
        "path": str(path),
        "source": "unknown",
        "user_version": None,
        "schema_version": None,
        "tables": {},
        "known_tables": [],
        "missing_known_tables": [],
        "values_read": False,
        "error": None,
    }
    try:
        connection = _connect_read_only(path)
    except sqlite3.DatabaseError as error:
        result["error"] = _safe_error(error)
        return result
    with closing(connection):
        for field in ("user_version", "schema_version"):
            try:
                result[field] = int(connection.execute(f"PRAGMA {field}").fetchone()[0])
            except (sqlite3.DatabaseError, TypeError, ValueError) as error:
                result[field] = None
                result["error"] = _safe_error(error)
        tables = _table_map(connection)
        present = []
        for actual in sorted(tables.values(), key=str.casefold):
            if actual.casefold().startswith("sqlite_"):
                continue
            try:
                columns = sorted(_columns(connection, actual))
                rows = _row_count(connection, actual)
                accessible = True
                error = None
            except sqlite3.DatabaseError as exc:
                columns, rows, accessible, error = [], None, False, _safe_error(exc)
            result["tables"][actual] = {
                "columns": columns,
                "rows": rows,
                "accessible": accessible,
                "error": error,
            }
            if actual.casefold() in {name.casefold() for name in _WEB_DATA_TABLES}:
                present.append(actual)
    result["known_tables"] = sorted(present, key=str.casefold)
    result["missing_known_tables"] = [
        name
        for name in dict.fromkeys(_WEB_DATA_TABLES)
        if name.casefold() not in {item.casefold() for item in present}
    ]
    if result["known_tables"]:
        result["source"] = "chromium"
    return result


def import_browser_diagnostics(*paths: str | Path) -> list[dict[str, Any]]:
    """G-0275: import native browser diagnostic dumps shown to the operator.

    Recognizes ``about:support`` (Firefox), ``chrome://version``,
    ``chrome://gpu`` and JSON dumps. Only a small whitelist of technical fields
    (version, build id, revision, OS type, update channel) is extracted; profile
    paths, command lines and extension lists are not published.
    """
    files = _paths(paths, "paths")
    reports: list[dict[str, Any]] = []
    for path in files:
        text = _read_text(path)
        lowered = text.casefold()
        report: dict[str, Any] = {
            "path": str(path),
            "name": path.name,
            "kind": "unrecognized",
            "fields": {},
            "values_beyond_whitelist_read": False,
        }
        if "graphics feature status" in lowered or "chrome://gpu" in lowered:
            report["kind"] = "chromium-gpu"
        elif "about:support" in lowered or "application basics" in lowered:
            report["kind"] = "firefox-about-support"
        elif "chrome://version" in lowered or "command line" in lowered:
            report["kind"] = "chromium-version"
        stripped = text.lstrip()
        if stripped[:1] in {"{", "["}:
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                data = None
            if isinstance(data, (Mapping, list)):
                report["kind"] = "json-diagnostic"
                report["top_level_keys"] = (
                    sorted(str(key) for key in data)
                    if isinstance(data, Mapping)
                    else []
                )
                for key, value in _json_fields(data):
                    report["fields"][key] = value
        else:
            for match in _DIAGNOSTIC_FIELD_RE.finditer(text):
                key = _normalise_field(match.group(1))
                value = _redact(match.group(2))
                # Keep the same whitelist discipline as the JSON branch: a
                # path, an account or an oversized blob is not a version/build
                # value and must not be published even under a whitelisted key.
                if (
                    "@" not in value
                    and "/" not in value
                    and "\\" not in value
                    and len(value) <= 120
                ):
                    report["fields"].setdefault(key, value)
        reports.append(report)
    return reports


def _json_fields(data: Any, depth: int = 0) -> Iterable[tuple[str, str]]:
    if depth > 4:
        return
    if isinstance(data, Mapping):
        for key, value in data.items():
            normalised = _normalise_field(str(key))
            if normalised in _REPORT_FIELDS and isinstance(value, (str, int, float)):
                text = _redact(str(value))
                if "@" not in text and "/" not in text and len(text) <= 120:
                    yield normalised.replace(" ", "_"), text
            elif isinstance(value, (Mapping, list)):
                yield from _json_fields(value, depth + 1)
    elif isinstance(data, list):
        for item in data[:100]:
            if isinstance(item, (Mapping, list)):
                yield from _json_fields(item, depth + 1)


def profile_integrity(database: str | Path) -> dict[str, Any]:
    """G-0278: report corrupted profiles and inaccessible tables.

    Executes ``PRAGMA quick_check`` and a row count on each table. Errors are
    summarized per table; no row value is read and no repair is attempted.
    """
    path = _require_file(database, "database")
    result: dict[str, Any] = {
        "path": str(path),
        "opened": False,
        "quick_check": "not run",
        "tables": [],
        "readable_tables": 0,
        "inaccessible_tables": [],
        "values_read": False,
        "error": None,
    }
    try:
        connection = _connect_read_only(path)
    except sqlite3.DatabaseError as error:
        result["error"] = _safe_error(error)
        return result
    with closing(connection):
        result["opened"] = True
        try:
            outcome = connection.execute("PRAGMA quick_check").fetchone()[0]
            result["quick_check"] = str(outcome)
        except sqlite3.DatabaseError as error:
            result["quick_check"] = "error"
            result["error"] = _safe_error(error)
        try:
            tables = _table_map(connection)
        except sqlite3.DatabaseError as error:
            result["error"] = result["error"] or _safe_error(error)
            return result
        for actual in sorted(tables.values(), key=str.casefold):
            if actual.casefold().startswith("sqlite_"):
                continue
            try:
                columns = sorted(_columns(connection, actual))
                rows = _row_count(connection, actual)
                result["tables"].append(
                    {
                        "name": actual,
                        "columns": columns,
                        "rows": rows,
                        "accessible": True,
                        "error": None,
                    }
                )
                result["readable_tables"] += 1
            except sqlite3.DatabaseError as error:
                result["tables"].append(
                    {
                        "name": actual,
                        "columns": [],
                        "rows": None,
                        "accessible": False,
                        "error": _safe_error(error),
                    }
                )
                result["inaccessible_tables"].append(actual)
    return result


def schema_migrations(
    first: str | Path | Mapping[str, Any],
    second: str | Path | Mapping[str, Any],
    *,
    known_versions: Mapping[Any, str] | None = None,
) -> dict[str, Any]:
    """G-0279: infer schema migrations from two database metadata snapshots.

    ``first``/``second`` may be database paths or reports from
    :func:`web_data_schema`. The caller may supply a ``known_versions`` mapping
    from ``user_version`` numbers to release labels; no release name is guessed
    when that mapping is absent.
    """
    before = web_data_schema(first) if isinstance(first, (str, Path)) else first
    after = web_data_schema(second) if isinstance(second, (str, Path)) else second
    if not isinstance(before, Mapping) or not isinstance(after, Mapping):
        raise ValidationError("first and second must be paths or schema reports")

    def version_change(field: str) -> dict[str, Any]:
        old = before.get(field)
        new = after.get(field)
        if old is None or new is None:
            direction = "unknown"
        elif old == new:
            direction = "unchanged"
        else:
            direction = "upgrade" if new > old else "downgrade"
        return {"before": old, "after": new, "change": direction}

    old_tables = before.get("tables", {})
    new_tables = after.get("tables", {})
    if not isinstance(old_tables, Mapping) or not isinstance(new_tables, Mapping):
        raise ValidationError("schema reports must contain a 'tables' mapping")
    old_names = {str(name) for name in old_tables}
    new_names = {str(name) for name in new_tables}
    added_columns = []
    removed_columns = []
    for name in sorted(old_names & new_names):
        old_columns = set((old_tables[name] or {}).get("columns", ()))
        new_columns = set((new_tables[name] or {}).get("columns", ()))
        added_columns.extend(
            {"table": name, "column": column} for column in sorted(new_columns - old_columns)
        )
        removed_columns.extend(
            {"table": name, "column": column} for column in sorted(old_columns - new_columns)
        )

    known_transition = None
    if known_versions is not None:
        if not isinstance(known_versions, Mapping):
            raise ValidationError("known_versions must be a mapping")
        old_label = known_versions.get(before.get("user_version"))
        new_label = known_versions.get(after.get("user_version"))
        if old_label is not None and new_label is not None:
            known_transition = {"from": str(old_label), "to": str(new_label)}

    result = {
        "user_version": version_change("user_version"),
        "schema_version": version_change("schema_version"),
        "new_tables": sorted(new_names - old_names),
        "removed_tables": sorted(old_names - new_names),
        "columns_added": added_columns,
        "columns_removed": removed_columns,
        "known_transition": known_transition,
        "inferred": known_transition is not None,
        "notes": [
            "version direction comes from SQLite metadata only",
            "no release name is guessed without known_versions",
        ],
    }
    return result


def wal_shm_state(database: str | Path) -> dict[str, Any]:
    """G-0280: record WAL/SHM sidecars present next to a browser database.

    Sidecars are inspected as filesystem entries only: they are never opened.
    ``journal_mode`` is read from the main database for context and may differ
    from what an uncheckpointed WAL would imply.
    """
    path = _require_file(database, "database")
    journal_mode = None
    try:
        with closing(_connect_read_only(path)) as connection:
            journal_mode = str(connection.execute("PRAGMA journal_mode").fetchone()[0])
    except sqlite3.DatabaseError:
        journal_mode = None

    def side(suffix: str) -> dict[str, Any]:
        candidate = Path(str(path) + suffix)
        if not candidate.is_file():
            return {"present": False, "path": None, "size": None, "modified": None}
        info = _file_info(candidate)
        return {
            "present": True,
            "path": info["path"],
            "size": info["size"],
            "modified": info["modified"],
        }

    return {
        "database": str(path),
        "wal": side("-wal"),
        "shm": side("-shm"),
        "journal": side("-journal"),
        "journal_mode": journal_mode,
        "sidecars_opened": False,
        "notes": [
            "immutable=1 ignores WAL sidecars; checkpoint a copy before reading it",
            "sidecar presence is a snapshot of the acquisition directory",
        ],
    }


# ---------------------------------------------------------------------------
# G-0276 / G-0277: favicon inventories


def favicon_origins(database: str | Path, *, max_origins: int = MAX_ORIGINS) -> dict[str, Any]:
    """G-0276: inventory registered favicons by web origin.

    Reads only the URL/origin and icon-id columns of favicon tables, reduces
    page URLs to ``scheme://netloc`` and discards everything else. No icon
    bitmap bytes and no page paths are returned.
    """
    path = _require_file(database, "database")
    limit = _positive_int(max_origins, "max_origins")
    result: dict[str, Any] = {
        "path": str(path),
        "source": "unknown",
        "origins": [],
        "sizes": [],
        "icon_count": 0,
        "mapping_count": 0,
        "truncated": False,
        "values_beyond_origin_read": False,
        "notes": ["only origins, icon ids and bitmap dimensions were read"],
    }
    with closing(_connect_read_only(path)) as connection:
        tables = _table_map(connection)
        chromium = "icon_mapping" in tables or "favicons" in tables
        firefox = "moz_pages_w_icons" in tables or "moz_icons" in tables
        if chromium and firefox:
            raise ValidationError("ambiguous favicon database: both browser schemas present")
        if not chromium and not firefox:
            raise ValidationError("no known favicon table found in this database")
        result["source"] = "chromium" if chromium else "firefox"

        if chromium:
            mapping_table = tables.get("icon_mapping") or tables["favicons"]
            columns = _columns(connection, mapping_table)
            url_column = next(
                (name for name in ("page_url", "url") if name in columns), None
            )
            icon_column = next(
                (name for name in ("icon_id", "id") if name in columns), None
            )
            if url_column is None or icon_column is None:
                raise ValidationError("favicon mapping table lacks url/icon columns")
            rows = connection.execute(
                f"SELECT {_identifier(url_column)} AS page, "
                f"{_identifier(icon_column)} AS icon "
                f"FROM {_identifier(mapping_table)} LIMIT ?",
                (MAX_FAVICON_ROWS,),
            ).fetchall()
            buckets: dict[str, dict[str, Any]] = {}
            for row in rows:
                origin = _origin(row["page"])
                if not origin:
                    continue
                result["mapping_count"] += 1
                bucket = buckets.setdefault(
                    origin, {"origin": origin, "mappings": 0, "icons": set()}
                )
                bucket["mappings"] += 1
                bucket["icons"].add(row["icon"])
            size_table = tables.get("favicon_bitmaps")
            size_columns = _columns(connection, size_table) if size_table else set()
            if "icon_id" in size_columns and {"width", "height"}.issubset(size_columns):
                dimensions = connection.execute(
                    "SELECT icon_id, width, height FROM "
                    f"{_identifier(size_table)} LIMIT ?",
                    (MAX_FAVICON_ROWS,),
                ).fetchall()
                # Dimensions are collected globally; icon ids stay out of the report.
                for row in dimensions:
                    key = (int(row["width"] or 0), int(row["height"] or 0))
                    entry = next((item for item in result["sizes"] if (item["width"], item["height"]) == key), None)
                    if entry is None:
                        entry = {"width": key[0], "height": key[1], "count": 0}
                        result["sizes"].append(entry)
                    entry["count"] += 1
        else:
            mapping_table = tables.get("moz_icon_origin") or tables.get("moz_pages_w_icons")
            columns = _columns(connection, mapping_table)
            if "origin" in columns and "icon_id" in columns:
                rows = connection.execute(
                    "SELECT origin, icon_id FROM "
                    f"{_identifier(mapping_table)} LIMIT ?",
                    (MAX_FAVICON_ROWS,),
                ).fetchall()
                buckets = {}
                for row in rows:
                    origin = _origin(row["origin"])
                    if not origin:
                        continue
                    result["mapping_count"] += 1
                    bucket = buckets.setdefault(
                        origin, {"origin": origin, "mappings": 0, "icons": set()}
                    )
                    bucket["mappings"] += 1
                    bucket["icons"].add(row["icon_id"])
            elif "page_url" in columns and "icon_id" in columns:
                rows = connection.execute(
                    "SELECT page_url, icon_id FROM "
                    f"{_identifier(mapping_table)} LIMIT ?",
                    (MAX_FAVICON_ROWS,),
                ).fetchall()
                buckets = {}
                for row in rows:
                    origin = _origin(row["page_url"])
                    if not origin:
                        continue
                    result["mapping_count"] += 1
                    bucket = buckets.setdefault(
                        origin, {"origin": origin, "mappings": 0, "icons": set()}
                    )
                    bucket["mappings"] += 1
                    bucket["icons"].add(row["icon_id"])
            else:
                raise ValidationError("favicon mapping table lacks origin/icon columns")
            size_table = tables.get("moz_icons")
            size_columns = _columns(connection, size_table) if size_table else set()
            if "id" in size_columns and {"width", "height"}.issubset(size_columns):
                dimensions = connection.execute(
                    "SELECT id, width, height FROM "
                    f"{_identifier(size_table)} LIMIT ?",
                    (MAX_FAVICON_ROWS,),
                ).fetchall()
                for row in dimensions:
                    key = (int(row["width"] or 0), int(row["height"] or 0))
                    entry = next((item for item in result["sizes"] if (item["width"], item["height"]) == key), None)
                    if entry is None:
                        entry = {"width": key[0], "height": key[1], "count": 0}
                        result["sizes"].append(entry)
                    entry["count"] += 1

    ordered = sorted(buckets.values(), key=lambda item: item["origin"])
    result["truncated"] = len(ordered) > limit or result["mapping_count"] >= MAX_FAVICON_ROWS
    for bucket in ordered[:limit]:
        result["origins"].append(
            {
                "origin": bucket["origin"],
                "mappings": bucket["mappings"],
                "icons": len(bucket["icons"]),
            }
        )
    result["icon_count"] = len(
        {icon for bucket in ordered[:limit] for icon in bucket["icons"]}
    )
    result["sizes"].sort(key=lambda item: (item["width"], item["height"]))
    return result


def compare_favicon_inventories(
    first: Mapping[str, Any] | Mapping[str, int],
    second: Mapping[str, Any] | Mapping[str, int],
) -> dict[str, Any]:
    """G-0277: compare two favicon inventories without classifying people.

    Inputs may be reports from :func:`favicon_origins` or simple
    ``{origin: count}`` mappings. Only origin-level counts are compared.
    """
    def normalise(report: Any, label: str) -> dict[str, dict[str, int]]:
        if not isinstance(report, Mapping):
            raise ValidationError(f"{label} must be a mapping")
        if "origins" in report:
            rows = report["origins"]
            if not isinstance(rows, Iterable) or isinstance(rows, (str, bytes)):
                raise ValidationError(f"{label}['origins'] must be an iterable")
            result = {}
            for row in rows:
                if not isinstance(row, Mapping) or not isinstance(row.get("origin"), str):
                    raise ValidationError(f"{label} has an invalid origin entry")
                result[row["origin"]] = {
                    "mappings": int(row.get("mappings") or 0),
                    "icons": int(row.get("icons") or 0),
                }
            return result
        return {
            str(origin): {"mappings": int(value or 0), "icons": 0}
            for origin, value in report.items()
        }

    before = normalise(first, "first")
    after = normalise(second, "second")
    common = sorted(before.keys() & after.keys())
    added = sorted(after.keys() - before.keys())
    removed = sorted(before.keys() - after.keys())
    changed = []
    for origin in common:
        for field in ("mappings", "icons"):
            old = before[origin][field]
            new = after[origin][field]
            if old != new:
                changed.append(
                    {
                        "origin": origin,
                        "field": field,
                        "before": old,
                        "after": new,
                        "delta": new - old,
                    }
                )
    return {
        "added": added,
        "removed": removed,
        "common": common,
        "changed": changed,
        "first_count": len(before),
        "second_count": len(after),
        "people_classified": False,
        "notes": ["origin-level counts only; no person or account attribution"],
    }


# ---------------------------------------------------------------------------
# G-0281 / G-0282 / G-0283 / G-0284: local logs, protocols and VPN settings


def browser_update_history(*paths: str | Path, max_events: int = MAX_LOG_EVENTS) -> dict[str, Any]:
    """G-0281: read local browser update logs and normalize their status words.

    Recognizes Chromium ``Updates/debug.log`` and Firefox ``updates.log`` style
    text files. Only a status, an optional timestamp, an optional version and
    the matched status phrase are returned; file paths and account names in the
    log are discarded.
    """
    limit = _positive_int(max_events, "max_events")
    events: list[dict[str, Any]] = []
    sources: list[str] = []
    truncated = False
    for path in _paths(paths, "paths"):
        sources.append(str(path))
        text = _read_text(path)
        for number, line in enumerate(text.splitlines(), 1):
            if len(events) >= limit:
                truncated = True
                break
            status = None
            for state, pattern in _UPDATE_STATES:
                match = pattern.search(line)
                if match:
                    status = (state, match.group(0)[:80])
                    break
            if status is None:
                continue
            version = _VERSION_RE.search(line)
            events.append(
                {
                    "source": path.name,
                    "line": number,
                    "time": _timestamp(line),
                    "state": status[0],
                    "version": version.group(0) if version else "",
                    "evidence": status[1],
                }
            )
        if truncated:
            break
    return {
        "events": events,
        "sources": sources,
        "truncated": truncated,
        "notes": ["status words only; no network check and no remote lookup"],
    }


_UPDATE_STATES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "failed",
        re.compile(
            r"(?i)\b(?:update (?:failed|not applied|unsuccessful)|"
            r"update error|installation failed|download failed)\b"
        ),
    ),
    (
        "terminated",
        re.compile(r"(?i)\b(?:update canceled|update cancelled|install aborted)\b"),
    ),
    (
        "established",
        re.compile(
            r"(?i)\b(?:update (?:successfully )?(?:installed|applied|completed|succeeded)|"
            r"installation (?:completed|succeeded)|update successful)\b"
        ),
    ),
    (
        "attempted",
        re.compile(
            r"(?i)\b(?:checking for (?:updates|update)|downloading (?:update|version)|"
            r"installing (?:update|version)|update available|update started)\b"
        ),
    ),
)


def _is_handler_file(path: Path) -> bool:
    name = path.name.casefold()
    return (
        name == "mimeapps.list"
        or name.endswith(".desktop")
        or name.endswith(".reg")
        or ("launchservices" in name and name.endswith(".plist"))
    )


def _command_basename(raw: str) -> str:
    quoted = re.search(r'"([^"]+)"', raw)
    token = re.match(r"\s*([^\s,]+)", raw)
    value = quoted.group(1) if quoted else (token.group(1) if token else "")
    value = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return value.strip()[:120]


def protocol_handlers(
    sources: Iterable[str | Path], *, max_files: int = MAX_SCAN_FILES
) -> list[dict[str, Any]]:
    """G-0282: inventory OS-registered external protocol handlers.

    Accepts explicit ``mimeapps.list``/``.desktop`` files, Windows ``.reg``
    exports and macOS Launch Services plists, or directories containing only
    those file types. No command is executed and no raw command line is kept:
    only the handler's application basename is reported.
    """
    if isinstance(sources, (str, bytes, Path)) or not isinstance(sources, Iterable):
        raise ValidationError("sources must be an iterable of files or directories")
    limit = _positive_int(max_files, "max_files")
    candidates: list[Path] = []
    for source in sources:
        path = _as_path(source, "sources")
        if path.is_dir():
            files, _ = _walk_files(path, limit)
            candidates.extend(item for item in files if _is_handler_file(item))
        elif path.is_file():
            candidates.append(path)
        else:
            raise ValidationError("sources entries must be existing files or directories")

    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(scheme: str, handler: str, path: Path, kind: str) -> None:
        scheme = scheme.strip().casefold()
        handler = handler.strip()[:120]
        if not scheme or not handler:
            return
        key = (scheme, handler, str(path))
        if key in seen:
            return
        seen.add(key)
        lowered = str(path).casefold()
        scope = "user" if ".config" in lowered or ".local" in lowered else "system"
        records.append(
            {
                "scheme": scheme,
                "handler": handler,
                "source": str(path),
                "source_kind": kind,
                "scope": scope,
                "raw_command_stored": False,
            }
        )

    for path in candidates:
        name = path.name.casefold()
        try:
            if name in {"mimeapps.list", "defaults.list"} or name.endswith(".desktop"):
                section = ""
                for line in _read_text(path).splitlines():
                    stripped = line.strip()
                    if stripped.startswith("[") and stripped.endswith("]"):
                        section = stripped[1:-1].casefold()
                        continue
                    if stripped.startswith("#") or "=" not in stripped:
                        continue
                    key, _, value = stripped.partition("=")
                    key = key.strip().casefold()
                    if name.endswith(".desktop"):
                        if key == "mimetype":
                            for mime in value.split(";"):
                                if mime.casefold().startswith("x-scheme-handler/"):
                                    add(mime.split("/", 1)[1], path.stem, path, "desktop")
                        continue
                    if section not in {"default applications", "added associations"}:
                        continue
                    if key.startswith("x-scheme-handler/"):
                        for handler in value.split(";"):
                            add(key.split("/", 1)[1], handler, path, "mimeapps")
            elif name.endswith(".reg"):
                current = ""
                for line in _read_text(path).splitlines():
                    match = _REG_COMMAND_RE.match(line.strip())
                    if match:
                        current = match.group(1)
                        continue
                    if current and re.match(r"^\s*(@|[^=]+)\s*=", line):
                        add(current, _command_basename(line.partition("=")[2]), path, "registry")
                        current = ""
            elif name.endswith(".plist"):
                with path.open("rb") as handle:
                    data = plistlib.load(handle, dict_type=dict)
                handlers = data.get("LSHandlers", []) if isinstance(data, Mapping) else []
                for entry in handlers:
                    if not isinstance(entry, Mapping):
                        continue
                    scheme = entry.get("LSHandlerURLScheme")
                    handler = (
                        entry.get("LSHandlerRoleAll")
                        or entry.get("LSHandlerRoleViewer")
                        or entry.get("LSHandlerRoleEditor")
                    )
                    if isinstance(scheme, str) and isinstance(handler, str):
                        add(scheme, handler, path, "launchservices")
        except (OSError, ValueError, plistlib.InvalidFileException, ValidationError):
            # A broken export is skipped; partial results stay useful.
            continue
    records.sort(key=lambda item: (item["scheme"], item["handler"], item["source"]))
    return records


def vpn_config_profile(path: str | Path) -> dict[str, Any]:
    """G-0283: describe a supplied VPN configuration while hiding secrets.

    Supports OpenVPN (``.ovpn``/``.conf``), WireGuard (``.conf``) and Cisco
    ``.pcf`` exports. Inline PEM blocks and secret/identity directives are
    replaced by their field names; no private key, token or password value is
    copied into the report.
    """
    source = _require_file(path, "path")
    text = _read_text(source)
    lowered = text.casefold()
    if "[interface]" in lowered and "[peer]" in lowered:
        kind = "wireguard"
    elif re.search(r"(?im)^\s*(?:remote|proto|dev|cipher|tls-auth|ca)\s+", text) or "<ca>" in lowered:
        kind = "openvpn"
    elif re.search(r"(?im)^\s*(?:host|groupname)\s*=", text):
        kind = "cisco-pcf"
    else:
        kind = "unknown"

    result: dict[str, Any] = {
        "path": str(source),
        "name": source.name,
        "kind": kind,
        "remotes": [],
        "dns": [],
        "routes": [],
        "peers": [],
        "allowed_ips": [],
        "public_keys_present": 0,
        "settings": {},
        "redacted_fields": [],
        "secrets_exposed": False,
        "notes": [
            "secret and identity values are replaced by field names only",
            "no configuration was applied and no connection was attempted",
        ],
    }
    redacted = result["redacted_fields"]

    def redact(name: str) -> None:
        field = _normalise_field(name).replace(" ", "_")
        if field not in redacted:
            redacted.append(field)

    section = ""
    active_block: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("</"):
            active_block = None
            continue
        if stripped.startswith("<") and stripped.endswith(">"):
            tag = stripped.strip("<> ").casefold()
            if tag in _SECRET_BLOCKS:
                active_block = tag
                redact(tag)
            else:
                active_block = None
            continue
        if active_block is not None:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip().casefold()
            continue
        if "=" in stripped:
            raw_key, _, raw_value = stripped.partition("=")
            key = _normalise_field(raw_key)
            value = raw_value.strip().strip('"')
            compact = key.replace(" ", "")
            if compact in _SECRET_DIRECTIVES:
                redact(raw_key)
                continue
            if kind == "wireguard":
                if key == "publickey" or compact == "publickey":
                    result["public_keys_present"] += 1
                elif key == "endpoint" or compact == "endpoint":
                    result["peers"].append(_redact(value))
                elif key == "allowedips" or compact == "allowedips":
                    result["allowed_ips"].extend(
                        item.strip() for item in value.split(",") if item.strip()
                    )
                elif key == "dns":
                    result["dns"].append(_redact(value))
                elif key == "address":
                    result["settings"]["address"] = _redact(value)
                elif section in {"interface", "peer"}:
                    result["settings"][f"{section}_{key}"] = _redact(value)
                continue
            if kind == "cisco-pcf":
                if key in {"host", "gateway"}:
                    result["remotes"].append({"host": _redact(value), "port": None, "protocol": ""})
                elif key == "groupname":
                    result["settings"]["group"] = _redact(value)
                elif key in {"protocols", "tunnelmethod"}:
                    result["settings"][key] = _redact(value)
                continue
            result["settings"][key] = _redact(value)
            continue

        parts = stripped.split()
        key = _normalise_field(parts[0])
        compact = key.replace(" ", "")
        value = " ".join(parts[1:])
        if compact in _SECRET_DIRECTIVES:
            redact(parts[0])
            continue
        if key == "remote" and len(parts) >= 2:
            port = None
            protocol = ""
            if len(parts) >= 3 and parts[2].isdigit():
                port = int(parts[2])
                protocol = parts[3] if len(parts) >= 4 else ""
            elif len(parts) >= 3:
                protocol = parts[2]
            result["remotes"].append(
                {"host": _redact(parts[1]), "port": port, "protocol": protocol}
            )
        elif key.replace(" ", "") == "dhcpoption" and value.casefold().startswith("dns "):
            result["dns"].append(_redact(value[4:]))
        elif key == "route" and len(parts) >= 2:
            result["routes"].append(_redact(parts[1]))
        elif kind == "openvpn":
            result["settings"][key] = _redact(value)
    return result


def vpn_connection_logs(
    *paths: str | Path, max_events: int = MAX_LOG_EVENTS
) -> dict[str, Any]:
    """G-0284: import VPN logs and separate attempted from established sessions.

    Only fixed status phrases, timestamps, line numbers and a coarse client
    label are returned. Usernames, tokens, keys and other dynamic line content
    are not copied into the result.
    """
    limit = _positive_int(max_events, "max_events")
    events: list[dict[str, Any]] = []
    sources: list[str] = []
    truncated = False
    for path in _paths(paths, "paths"):
        sources.append(str(path))
        text = _read_text(path)
        for number, line in enumerate(text.splitlines(), 1):
            if len(events) >= limit:
                truncated = True
                break
            lowered = line.casefold()
            if "openvpn" in lowered or "initialization sequence" in lowered:
                client = "openvpn"
            elif "wireguard" in lowered or "handshake" in lowered or "wg-" in path.name.casefold():
                client = "wireguard"
            elif "anyconnect" in lowered or "cisco" in lowered:
                client = "cisco-anyconnect"
            else:
                client = "generic"
            state = None
            for pattern, label in _VPN_LOG_STATES:
                match = pattern.search(line)
                if match:
                    state = (label, match.group(0)[:80])
                    break
            if state is None:
                continue
            events.append(
                {
                    "source": path.name,
                    "line": number,
                    "time": _timestamp(line),
                    "state": state[0],
                    "client": client,
                    "evidence": state[1],
                }
            )
        if truncated:
            break
    return {
        "events": events,
        "sources": sources,
        "truncated": truncated,
        "notes": [
            "attempted/established/terminated/failed are log-derived states, not live checks",
            "no credential or dynamic line content is retained",
        ],
    }
