"""Offline, read-only inventory of local browser configuration artifacts.

This module covers the profile-scoped ideas of area 06 that are *not* handled by
:mod:`garbage_intel.browser_artifacts` (History/places/downloads): visit
grouping by profile (G-0254), recorded redirect chains (G-0255), extensions
(G-0256, G-0257, G-0262), service workers (G-0258), Cache Storage (G-0259),
IndexedDB (G-0260), Web Storage metadata (G-0261), enterprise policies
(G-0263), granted origin permissions (G-0264), certificate/TLS settings
(G-0265), secure DNS (G-0266) and proxy settings (G-0267).

Operating rules:

* **Operator-supplied copies only.** Paths are passed explicitly; the only
  discovery helper (:func:`discover_profiles`) walks a directory the operator
  named. Nothing reads a live user's home directory implicitly.
* **Read only.** SQLite uses ``mode=ro&immutable=1`` plus
  ``PRAGMA query_only = ON``; every other file is opened for reading with a
  byte cap. No locks, journals, WAL files, caches or temporary files are
  created, and no value is written back.
* **Offline.** No DNS resolution, no HTTP, no system tool, no subprocess.
* **No people, no secrets.** Results contain technical identifiers (origins,
  extension IDs, preference names, counts). The module never extracts
  passwords, cookies, tokens, autofill values, form data or saved sessions;
  it never resolves a profile to a person and never reconstructs private
  browsing sessions. Labels are opaque, caller-supplied profile identifiers.
* **Stdlib only.** ``json``, ``sqlite3``, ``zipfile``, ``re``, ``os`` and
  friends. Unknown or partially parseable data is reported as ``None`` or as
  an empty list with a warning -- never invented.

The result of every public reader is a JSON-ready ``dict`` with an
``"artifact"`` discriminator, the collected data and a bounded ``"warnings"``
list. Callers decide whether to persist anything; this module has no link to
``api.py``, ``web/`` or the case database.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import zipfile
from collections import defaultdict
from collections.abc import Iterable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .errors import ValidationError

__all__ = [
    "CHROMIUM_SOURCE",
    "FIREFOX_SOURCE",
    "PERMISSION_TYPES",
    "discover_profiles",
    "profile_visits",
    "redirect_chains",
    "installed_extensions",
    "compare_extension_permissions",
    "extension_manifest_divergence",
    "service_workers",
    "cache_storage",
    "indexeddb_databases",
    "storage_metadata",
    "enterprise_policies",
    "origin_permissions",
    "certificate_preferences",
    "secure_dns",
    "proxy_configuration",
]

CHROMIUM_SOURCE = "chromium"
FIREFOX_SOURCE = "firefox"

MAX_JSON_BYTES = 8_000_000
MAX_TEXT_BYTES = 8_000_000
MAX_LEVELDB_BYTES = 16_000_000
MAX_SCAN_FILES = 1_000
MAX_SCAN_DEPTH = 5
MAX_WARNINGS = 20
MAX_CHAIN_HOPS = 12

#: Categories reported by :func:`origin_permissions`.
PERMISSION_TYPES = ("camera", "microphone", "location", "notifications")

# Firefox permissions.sqlite type -> reported category.
_FF_PERMISSION_TYPES = {
    "camera": "camera",
    "microphone": "microphone",
    "geo": "location",
    "desktop-notification": "notifications",
}
# Chromium content-settings type -> reported category.
_CR_PERMISSION_TYPES = {
    "media_stream_camera": "camera",
    "media_stream_mic": "microphone",
    "geolocation": "location",
    "notifications": "notifications",
}
_CR_SETTINGS = {0: "default", 1: "allow", 2: "block", 3: "ask", 4: "session_only"}
# moz_perms.capability: 1=ALLOW, 2=DENY, 3=PROMPT. PROMPT is a granted
# "ask" decision and must not be reported as an unknown capability (G-0264).
_FF_CAPABILITIES = {1: "allow", 2: "block", 3: "ask"}

_CHROMIUM_TRANSITIONS = {
    0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe",
    4: "manual_subframe", 5: "generated", 6: "auto_toplevel", 7: "form_submit",
    8: "reload", 9: "keyword", 10: "keyword_generated",
}
# Page-transition qualifiers recorded in Chromium's `visits.transition`.
_CHAIN_START = 0x00800000
_CHAIN_END = 0x01000000

# Subtrees that never contain the small config files we look for; pruning them
# keeps a scan bounded even on a large acquired profile.
_SKIP_DIRS = frozenset({
    "Cache", "Code Cache", "GPUCache", "ShaderCache", "CacheStorage",
    "Service Worker", "IndexedDB", "Local Storage", "Session Storage",
    "storage2", "cache2", "crashpad", "Crashpad", "GrShaderCache",
})

_ORIGIN_RE = re.compile(rb"https?://[A-Za-z0-9._~%-]+(?::[0-9]+)?")
_PREF_RE = re.compile(r'user_pref\(\s*"([^"]+)"\s*,\s*(.*?)\s*\)\s*;')
_ENV_PROXY_RE = re.compile(
    r'^\s*(?:export\s+)?(https?_proxy|all_proxy|no_proxy|auto_proxy)\s*=\s*'
    r'["\']?([^"\'\r\n]+?)["\']?\s*$',
    re.IGNORECASE | re.MULTILINE,
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


# ---------------------------------------------------------------------------
# Small, shared primitives
# ---------------------------------------------------------------------------

def _warn(warnings: list[str], message: str) -> None:
    if len(warnings) < MAX_WARNINGS:
        warnings.append(message)


def _identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _int(value: Any) -> int | None:
    if value is None or value == "" or isinstance(value, (list, dict)):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _leaf(value: Any) -> str:
    """Return only a final path component (never an absolute caller path)."""
    text = _text(value).replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1] if text else ""


def _relative(root: Path, path: Path) -> str:
    try:
        return path.absolute().relative_to(root.absolute()).as_posix()
    except ValueError:
        return path.name


def _require_dir(value: Any) -> Path:
    path = Path(value)
    if not path.is_dir():
        raise ValidationError("expected an existing directory")
    return path


def _require_file(value: Any) -> Path:
    path = Path(value)
    if not path.is_file():
        raise ValidationError("expected an existing regular file")
    return path


def _as_profiles(profiles: Any) -> list[tuple[str, Path]]:
    """Normalize a mapping, an iterable of pairs, or one path into (label, path)."""
    if isinstance(profiles, Mapping):
        items: list[Any] = list(profiles.items())
    elif isinstance(profiles, (str, bytes, os.PathLike)):
        path = Path(profiles)
        items = [(path.name or "profile", path)]
    elif isinstance(profiles, Iterable):
        items = list(profiles)
    else:
        raise ValidationError("profiles must be a mapping, an iterable of pairs or a path")

    result: list[tuple[str, Path]] = []
    for item in items:
        if isinstance(item, Mapping):
            label = item.get("profile", item.get("label"))
            path = item.get("path", item.get("directory"))
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            label, path = item
        else:
            raise ValidationError("each profile must be a (label, path) pair")
        if not isinstance(label, str) or not label.strip():
            raise ValidationError("profile labels must be non-empty strings")
        if not isinstance(path, (str, bytes, os.PathLike)):
            raise ValidationError("profile paths must be filesystem paths")
        result.append((label.strip(), Path(path)))
    return result


def _check_limit(limit: int | None) -> int | None:
    if limit is None:
        return None
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("limit must be a positive integer or None")
    return limit


def _check_hops(hops: int) -> int:
    if isinstance(hops, bool) or not isinstance(hops, int) or hops < 2:
        raise ValidationError("max_hops must be an integer of at least 2")
    return min(hops, MAX_CHAIN_HOPS)


def _read_bytes(path: Path, limit: int) -> bytes:
    if path.stat().st_size > limit:
        raise ValidationError("file exceeds the configured read limit")
    with path.open("rb") as handle:
        return handle.read(limit + 1)


def _read_json(path: Path, limit: int = MAX_JSON_BYTES) -> Any:
    raw = _read_bytes(path, limit)
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeError) as exc:
        raise ValidationError("file is not valid JSON") from exc


def _read_text(path: Path, limit: int = MAX_TEXT_BYTES) -> str:
    return _read_bytes(path, limit).decode("utf-8", "replace")


def _deep_merge(base: dict[str, Any], extra: Mapping[str, Any]) -> None:
    for key, value in extra.items():
        if isinstance(value, Mapping) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value


def _walk_files(root: Path, wanted: set[str], *, max_depth: int = MAX_SCAN_DEPTH) -> list[tuple[str, Path]]:
    """Find named files below ``root`` without following symlinks."""
    found: list[tuple[str, Path]] = []
    for current, dirs, files in os.walk(root, followlinks=False):
        rel = _relative(root, Path(current))
        depth = 0 if rel in (".", "") else rel.count("/") + 1
        if depth >= max_depth:
            dirs[:] = []
        dirs[:] = sorted(
            name for name in dirs
            if name not in _SKIP_DIRS and not (Path(current) / name).is_symlink()
        )
        for name in sorted(files):
            if name in wanted:
                found.append((_relative(root, Path(current) / name), Path(current) / name))
                if len(found) >= MAX_SCAN_FILES:
                    return found
    return found


def _directory_stats(root: Path) -> dict[str, Any]:
    """Count bytes/files without reading contents or following symlinks."""
    stats: dict[str, Any] = {"file_count": 0, "total_bytes": 0, "newest_mtime": ""}
    if not root.is_dir():
        return stats
    stack: list[Path] = [root]
    newest = 0.0
    while stack and stats["file_count"] < MAX_SCAN_FILES:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda entry: entry.name)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    info = entry.stat(follow_symlinks=False)
                    stats["file_count"] += 1
                    stats["total_bytes"] += info.st_size
                    newest = max(newest, info.st_mtime)
                    if stats["file_count"] >= MAX_SCAN_FILES:
                        break
            except OSError:
                continue
    if newest:
        from datetime import datetime, timezone
        stats["newest_mtime"] = datetime.fromtimestamp(newest, timezone.utc).isoformat().replace("+00:00", "Z")
    return stats


def _scan_leveldb_origins(root: Path, warnings: list[str]) -> list[str]:
    """Find URL-like origin indicators in LevelDB files (no DB reconstruction)."""
    origins: set[str] = set()
    if not root.is_dir():
        return []
    consumed = 0
    candidates = [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]
    for path in sorted(candidates)[:MAX_SCAN_FILES]:
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if consumed + size > MAX_LEVELDB_BYTES:
            _warn(warnings, f"LevelDB origin scan truncated at {root.name}")
            break
        consumed += size
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        for match in _ORIGIN_RE.findall(raw):
            origin = _origin_from_text(match.decode("ascii", "replace"))
            if origin:
                origins.add(origin)
    return sorted(origins)


def _origin_from_text(value: str) -> str:
    """Reduce a URL-like string to scheme://authority, dropping credentials."""
    try:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return ""
        return f"{parts.scheme}://{parts.hostname or ''}" + (
            f":{parts.port}" if parts.port else ""
        )
    except ValueError:
        return ""


def _origin_from_pattern(pattern: Any) -> str:
    """Normalize a Chromium content-setting pattern to an origin or wildcard."""
    text = _text(pattern).split(",", 1)[0].strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        return _origin_from_text(text)
    return text if re.fullmatch(r"\*?[A-Za-z0-9.*_-]+(?::\d+)?", text) else "[unparsed]"


def _sanitize(value: Any) -> Any:
    """Drop secrets and personal-looking strings from an emitted value."""
    if isinstance(value, dict):
        return {str(key): _sanitize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    if not isinstance(value, str):
        return value
    if "://" in value:
        # Keeps the technical endpoint but drops credentials/query/fragment.
        return _redact_url(value)
    if _EMAIL_RE.search(value):
        return "[redacted]"
    if value.startswith("/") and len(value.split("/")) > 3:
        return "[redacted-path]"
    return value


def _redact_url(value: str) -> str:
    try:
        parts = urlsplit(value)
    except ValueError:
        return "[redacted]"
    if not parts.scheme:
        return "[redacted]"
    host = parts.hostname or ""
    if parts.username:
        host = "[redacted]@" + host
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}{parts.path}"


def _sqlite_connect(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise ValidationError("database must be an existing regular file")
    uri = f"{path.absolute().as_uri()}?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        return connection
    except BaseException:
        connection.close()
        raise


def _tables(path: Path) -> set[str]:
    with closing(_sqlite_connect(path)) as connection:
        return {
            str(row[0]).casefold()
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }


def _columns(path: Path, table: str) -> set[str]:
    with closing(_sqlite_connect(path)) as connection:
        return {
            str(row[1]).casefold()
            for row in connection.execute(f"PRAGMA table_info({_identifier(table)})")
        }


def _sqlite_rows(path: Path, table: str, columns: Iterable[str]) -> list[dict[str, Any]]:
    names = [name for name in dict.fromkeys(columns) if name.casefold() in _columns(path, table)]
    if not names:
        return []
    selected = ", ".join(f"{_identifier(name)} AS {_identifier(name)}" for name in names)
    with closing(_sqlite_connect(path)) as connection:
        return [dict(row) for row in connection.execute(
            f"SELECT {selected} FROM {_identifier(table)}"
        ).fetchall()]


def _history_kind(path: Path) -> str | None:
    try:
        tables = _tables(path)
    except sqlite3.Error:
        return None
    chromium = "urls" in tables
    firefox = "moz_places" in tables
    if chromium and firefox:
        return None
    if chromium:
        return CHROMIUM_SOURCE
    if firefox:
        return FIREFOX_SOURCE
    return None


def _iso_us(value: Any, *, epoch: str) -> str:
    number = _int(value)
    if number is None or number <= 0:
        return ""
    from datetime import datetime, timedelta, timezone
    start = datetime(1970, 1, 1, tzinfo=timezone.utc)
    if epoch == "chromium":
        start = datetime(1601, 1, 1, tzinfo=timezone.utc)
    try:
        moment = start + timedelta(microseconds=number)
    except (OverflowError, ValueError):
        return ""
    return moment.isoformat().replace("+00:00", "Z")


def _load_preferences(directory: Path) -> tuple[dict[str, Any], list[str], list[str]]:
    """Return merged Chromium preferences, sources and warnings."""
    merged: dict[str, Any] = {}
    sources: list[str] = []
    warnings: list[str] = []
    for name in ("Preferences", "Secure Preferences"):
        candidate = directory / name
        if not candidate.is_file():
            continue
        try:
            parsed = _read_json(candidate)
        except (ValidationError, OSError):
            _warn(warnings, f"{name} could not be parsed")
            continue
        if isinstance(parsed, dict):
            _deep_merge(merged, parsed)
            sources.append(name)
    return merged, sources, warnings


def _prefs_file(directory: Path, warnings: list[str]) -> tuple[dict[str, Any], list[str]]:
    """Read Firefox ``prefs.js`` into a flat name -> raw-value mapping."""
    values: dict[str, Any] = {}
    found = _walk_files(directory, {"prefs.js"}, max_depth=2)
    if not found:
        return values, []
    raw = _read_text(found[0][1])
    for match in _PREF_RE.finditer(raw):
        name, expression = match.group(1), match.group(2).strip()
        values[name] = expression.rstrip(",")
    return values, [rel for rel, _ in found]


def _pref_value(expression: Any) -> Any:
    text = _text(expression).strip()
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if text in ("true", "false"):
        return text == "true"
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        return _sanitize(text[1:-1])
    return _sanitize(text)


def _version_key(value: str) -> tuple[Any, ...]:
    return tuple(
        (1, int(part)) if part.isdigit() else (0, part)
        for part in re.split(r"[.\-+_]", _text(value))
    )


# ---------------------------------------------------------------------------
# G-0254 / G-0255 -- visits and recorded redirect chains
# ---------------------------------------------------------------------------

def discover_profiles(root: str | os.PathLike[str], *, max_depth: int = 3) -> dict[str, Any]:
    """Find History/places databases under an explicitly supplied root.

    Labels are relative directory paths; absolute paths (which commonly embed
    an account name) are never returned. Known heavy cache subtrees are pruned.
    """
    directory = _require_dir(root)
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise ValidationError("max_depth must be a non-negative integer")
    profiles: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for current, dirs, files in os.walk(directory, followlinks=False):
        rel = _relative(directory, Path(current))
        depth = 0 if rel in (".", "") else rel.count("/") + 1
        if depth >= max_depth:
            dirs[:] = []
        dirs[:] = sorted(
            name for name in dirs
            if name not in _SKIP_DIRS and not (Path(current) / name).is_symlink()
        )
        label = directory.name if rel in (".", "") else rel
        browser = None
        history = ""
        if "History" in files:
            browser, history = CHROMIUM_SOURCE, "History"
        elif "places.sqlite" in files:
            browser, history = FIREFOX_SOURCE, "places.sqlite"
        if browser and rel not in seen:
            seen.add(rel)
            profiles.append({
                "profile": label,
                "browser": browser,
                "history": history,
                "has_preferences": (Path(current) / "Preferences").is_file()
                or (Path(current) / "prefs.js").is_file(),
            })
    profiles.sort(key=lambda item: item["profile"])
    return {
        "artifact": "profiles",
        "profile_count": len(profiles),
        "profiles": profiles,
        "warnings": warnings,
    }


def profile_visits(
    profiles: Any,
    *,
    include_titles: bool = False,
    limit: int | None = None,
) -> dict[str, Any]:
    """Group page-visit records by the caller's profile labels (G-0254).

    Browser origin is detected from the database schema by the existing
    readers, not from a file name. Titles are omitted unless explicitly
    requested; no record is attributed to a person.
    """
    from .browser_artifacts import chromium_history, firefox_places

    limit = _check_limit(limit)
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_file():
            _warn(warnings, f"{label}: history database is not a regular file")
            continue
        kind = _history_kind(path)
        if kind is None:
            _warn(warnings, f"{label}: no recognizable History/places schema")
            continue
        try:
            records = chromium_history(path, limit=limit) if kind == CHROMIUM_SOURCE else firefox_places(path, limit=limit)
        except (ValidationError, sqlite3.Error) as exc:
            _warn(warnings, f"{label}: {exc}")
            continue
        visits: list[dict[str, Any]] = []
        for record in records:
            item = {
                "profile": label,
                "source": record.get("source") or kind,
                "visit_id": record.get("visit_id"),
                "url": record.get("url") or "",
                "time": record.get("time") or "",
                "transition": record.get("transition") or "",
                "visit_type": record.get("visit_type") or "",
                "session_id": record.get("session_id"),
            }
            if include_titles:
                item["title"] = record.get("title") or ""
            visits.append(item)
        times = sorted(item["time"] for item in visits if item["time"])
        reports.append({
            "profile": label,
            "browser": kind,
            "visit_count": len(visits),
            "unique_urls": len({item["url"] for item in visits if item["url"]}),
            "first_time": times[0] if times else "",
            "last_time": times[-1] if times else "",
            "visits": visits,
        })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "profile_visits",
        "profile_count": len(reports),
        "visit_count": sum(item["visit_count"] for item in reports),
        "profiles": reports,
        "warnings": warnings,
    }


def _firefox_chains(path: Path, max_hops: int, warnings: list[str]) -> list[dict[str, Any]]:
    rows = _sqlite_rows(
        path, "moz_historyvisits", ("id", "place_id", "visit_date", "from_visit", "visit_type")
    )
    if not rows:
        return []
    urls = {
        _int(row.get("id")): _text(row.get("url"))
        for row in _sqlite_rows(path, "moz_places", ("id", "url"))
    }
    by_id = {_int(row.get("id")): row for row in rows if _int(row.get("id")) is not None}
    children: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        visit_id = _int(row.get("id"))
        parent = _int(row.get("from_visit"))
        if visit_id is not None and parent in by_id and parent != visit_id:
            children[parent].append(row)

    def node(row: dict[str, Any]) -> dict[str, Any]:
        visit_id = _int(row.get("id"))
        return {
            "visit_id": visit_id,
            "url": urls.get(_int(row.get("place_id")), ""),
            "time": _iso_us(row.get("visit_date"), epoch="unix"),
            "visit_type": _int(row.get("visit_type")),
        }

    chains: list[dict[str, Any]] = []
    for row in sorted(rows, key=lambda r: (_int(r.get("visit_date")) or 0, _int(r.get("id")) or 0)):
        parent = _int(row.get("from_visit"))
        if parent in by_id and parent != _int(row.get("id")):
            continue  # not a chain root
        nodes = [node(row)]
        used = {_int(row.get("id"))}
        while len(nodes) < max_hops:
            current = nodes[-1]["visit_id"]
            candidates = sorted(
                children.get(current, []),
                key=lambda r: (_int(r.get("visit_date")) or 0, _int(r.get("id")) or 0),
            )
            if not candidates:
                break
            fresh = [r for r in candidates if _int(r.get("id")) not in used]
            if not fresh:
                break
            if len(fresh) > 1:
                _warn(warnings, "multiple recorded children for one redirect; chose the earliest visit")
            next_row = fresh[0]
            used.add(_int(next_row.get("id")))
            nodes.append(node(next_row))
        if len(nodes) >= 2:
            chains.append({
                "nodes": nodes,
                "evidence": "moz_historyvisits.from_visit",
                "explicit_edges": len(nodes) - 1,
                "link_basis": "recorded_parent_link",
                "truncated": len(nodes) == max_hops,
            })
    return chains


def _chromium_chains(path: Path, max_hops: int, warnings: list[str]) -> list[dict[str, Any]]:
    rows = _sqlite_rows(
        path, "visits", ("id", "url", "visit_time", "transition")
    )
    if not rows:
        return []
    urls = {
        _int(row.get("id")): _text(row.get("url"))
        for row in _sqlite_rows(path, "urls", ("id", "url"))
    }
    ordered = sorted(rows, key=lambda r: (_int(r.get("visit_time")) or 0, _int(r.get("id")) or 0))
    chains: list[dict[str, Any]] = []
    index = 0
    flagged = False
    while index < len(ordered):
        transition = _int(ordered[index].get("transition")) or 0
        if not transition & _CHAIN_START:
            index += 1
            continue
        end = None
        cursor = index + 1
        while cursor < len(ordered) and cursor - index < max_hops:
            if (_int(ordered[cursor].get("transition")) or 0) & _CHAIN_END:
                end = cursor
                break
            cursor += 1
        if end is not None:
            nodes = []
            for row in ordered[index:end + 1]:
                code = _int(row.get("transition")) or 0
                nodes.append({
                    "visit_id": _int(row.get("id")),
                    "url": urls.get(_int(row.get("url")), ""),
                    "time": _iso_us(row.get("visit_time"), epoch="chromium"),
                    "transition": _CHROMIUM_TRANSITIONS.get(code & 0x0F, "unknown"),
                })
            chains.append({
                "nodes": nodes,
                "evidence": "chromium_transition_chain_flags",
                "explicit_edges": 0,
                "link_basis": "time_order_window_between_recorded_flags",
                "truncated": False,
                "partial": True,
            })
            flagged = True
            index = end + 1
        else:
            index += 1
    if flagged:
        _warn(
            warnings,
            "Chromium chains are flag-anchored windows: only the CHAIN_START/"
            "CHAIN_END markers are recorded links; intermediate hops are "
            "time-adjacent visits, not explicit edges",
        )
    return chains


def redirect_chains(
    profiles: Any, *, max_hops: int = MAX_CHAIN_HOPS
) -> dict[str, Any]:
    """Rebuild redirect chains only from signals recorded in local artifacts.

    Firefox uses ``moz_historyvisits.from_visit`` (explicit edges). Chromium
    uses the CHAIN_START/CHAIN_END transition qualifiers; the resulting chain
    is explicitly marked partial because the intermediate hops are only
    time-adjacent visits. No chain is inferred from URL similarity or from
    network data.
    """
    max_hops = _check_hops(max_hops)
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_file():
            _warn(warnings, f"{label}: history database is not a regular file")
            continue
        kind = _history_kind(path)
        if kind is None:
            _warn(warnings, f"{label}: no recognizable History/places schema")
            continue
        local: list[str] = []
        try:
            chains = (
                _firefox_chains(path, max_hops, local)
                if kind == FIREFOX_SOURCE
                else _chromium_chains(path, max_hops, local)
            )
        except (ValidationError, sqlite3.Error) as exc:
            _warn(warnings, f"{label}: {exc}")
            continue
        for message in local:
            _warn(warnings, f"{label}: {message}")
        reports.append({
            "profile": label,
            "browser": kind,
            "chain_count": len(chains),
            "chains": chains,
        })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "redirect_chains",
        "chain_count": sum(item["chain_count"] for item in reports),
        "profiles": reports,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0256 / G-0257 -- extensions and permission comparison
# ---------------------------------------------------------------------------

def _chromium_extensions(preferences: Mapping[str, Any], source: str) -> list[dict[str, Any]]:
    settings = preferences.get("extensions", {})
    settings = settings.get("settings", {}) if isinstance(settings, Mapping) else {}
    if not isinstance(settings, Mapping):
        return []
    result: list[dict[str, Any]] = []
    for ext_id, config in sorted(settings.items()):
        if not isinstance(config, Mapping):
            continue
        manifest = config.get("manifest")
        manifest = manifest if isinstance(manifest, Mapping) else {}
        state = _int(config.get("state"))
        result.append({
            "profile": "",
            "browser": CHROMIUM_SOURCE,
            "id": _text(ext_id),
            "version": _text(manifest.get("version") or config.get("version") or ""),
            "name": _text(manifest.get("name") or ""),
            "kind": _text(manifest.get("manifest_version") and "webextension" or "unknown"),
            "state": "enabled" if state == 1 else "disabled" if state == 0 else "unknown",
            "location": config.get("location"),
            "package": _leaf(config.get("path")),
            "permissions": list(manifest.get("permissions") or []),
            "optional_permissions": list(manifest.get("optional_permissions") or []),
            "host_permissions": list(manifest.get("host_permissions") or []),
            "source": source,
        })
    return result


def _firefox_extensions(directory: Path, warnings: list[str]) -> list[dict[str, Any]]:
    found = _walk_files(directory, {"extensions.json"}, max_depth=2)
    if not found:
        return []
    try:
        payload = _read_json(found[0][1])
    except (ValidationError, OSError):
        _warn(warnings, "extensions.json could not be parsed")
        return []
    addons = payload.get("addons", []) if isinstance(payload, Mapping) else payload
    if not isinstance(addons, list):
        return []
    result: list[dict[str, Any]] = []
    for entry in addons:
        if not isinstance(entry, Mapping):
            continue
        active = ""
        versions = entry.get("versions")
        if isinstance(versions, list):
            for version in versions:
                if isinstance(version, Mapping) and version.get("active"):
                    active = _text(version.get("version") or "")
                    break
        permissions = entry.get("permissions")
        result.append({
            "profile": "",
            "browser": FIREFOX_SOURCE,
            "id": _text(entry.get("id") or ""),
            "version": active or _text(entry.get("version") or ""),
            "name": "",
            "kind": _text(entry.get("type") or ""),
            "state": "disabled" if entry.get("userDisabled") else "enabled",
            "location": entry.get("location"),
            "package": "",
            "permissions": list(permissions) if isinstance(permissions, list) else [],
            "optional_permissions": [],
            "host_permissions": [],
            "source": _relative(directory, found[0][1]),
        })
    return result


def installed_extensions(
    profiles: Any, *, include_names: bool = False
) -> dict[str, Any]:
    """List installed extensions with ID, version and declared permissions.

    Chromium data comes from ``Preferences``/``Secure Preferences``; Firefox
    data comes from ``extensions.json``. Extension display names are omitted by
    default and never resolved to a person.
    """
    summaries: list[dict[str, Any]] = []
    extensions: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        local: list[str] = []
        prefs, sources, pref_warnings = _load_preferences(path)
        for message in pref_warnings:
            _warn(local, message)
        records = _chromium_extensions(prefs, ", ".join(sources))
        if not records:
            records = _firefox_extensions(path, local)
        for record in records:
            record["profile"] = label
            if not include_names:
                record["name"] = ""
            extensions.append(record)
        summaries.append({
            "profile": label,
            "browser": CHROMIUM_SOURCE if sources else FIREFOX_SOURCE,
            "extension_count": len(records),
            "sources": sources or ["extensions.json"],
            "warnings": local,
        })
        for message in local:
            _warn(warnings, f"{label}: {message}")
    summaries.sort(key=lambda item: item["profile"])
    extensions.sort(key=lambda item: (item["profile"], item["id"]))
    return {
        "artifact": "extensions",
        "extension_count": len(extensions),
        "profiles": summaries,
        "extensions": extensions,
        "warnings": warnings,
    }


def _flatten_extensions(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, Mapping):
        if isinstance(data.get("extensions"), list):
            return [item for item in data["extensions"] if isinstance(item, Mapping)]
        if isinstance(data.get("profiles"), list):
            result: list[dict[str, Any]] = []
            for profile in data["profiles"]:
                if isinstance(profile, Mapping) and isinstance(profile.get("extensions"), list):
                    result.extend(
                        item for item in profile["extensions"] if isinstance(item, Mapping)
                    )
            return result
        return []
    if isinstance(data, list):
        return [item for item in data if isinstance(item, Mapping)]
    raise ValidationError("expected an extension inventory or a list of extensions")


def _permission_sets(record: Mapping[str, Any]) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for key in ("permissions", "optional_permissions", "host_permissions"):
        value = record.get(key)
        result[key] = {
            _text(item) for item in value
        } if isinstance(value, (list, tuple, set)) else set()
    return result


def compare_extension_permissions(
    inventories: Any, *, include_unchanged: bool = False
) -> dict[str, Any]:
    """Compare declared extension permissions across distinct versions.

    Accepts the output of :func:`installed_extensions`, several such outputs,
    or a flat list of extension records. Each version is compared with the
    lowest recorded version (the baseline); added/removed permissions are
    listed per category. Single-version extensions are reported as skipped.
    """
    if isinstance(inventories, Mapping) and "extensions" in inventories:
        sources = [inventories]
    elif isinstance(inventories, list) and inventories and all(
        isinstance(item, Mapping) and "extensions" in item for item in inventories
    ):
        sources = inventories
    else:
        sources = [inventories]
    records: list[dict[str, Any]] = []
    for source in sources:
        records.extend(_flatten_extensions(source))

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        ext_id = _text(record.get("id"))
        if ext_id:
            grouped[ext_id].append(dict(record))

    comparisons: list[dict[str, Any]] = []
    skipped: list[str] = []
    for ext_id in sorted(grouped):
        by_version: dict[str, dict[str, Any]] = {}
        for record in grouped[ext_id]:
            version = _text(record.get("version")) or "(unversioned)"
            key = f"{version}@{record.get('profile', '')}"
            by_version[key] = record
        versions = sorted(by_version, key=lambda key: _version_key(by_version[key].get("version", "")))
        distinct = {_text(by_version[key].get("version")) for key in versions}
        if len(distinct) < 2:
            skipped.append(ext_id)
            continue
        baseline_key = versions[0]
        baseline = _permission_sets(by_version[baseline_key])
        for key in versions[1:]:
            current = _permission_sets(by_version[key])
            record = by_version[key]
            added = {name: sorted(current[name] - baseline[name]) for name in current}
            removed = {name: sorted(baseline[name] - current[name]) for name in current}
            changed = any(added[name] or removed[name] for name in current)
            entry = {
                "id": ext_id,
                "version": _text(record.get("version")),
                "profile": _text(record.get("profile")),
                "baseline_version": _text(by_version[baseline_key].get("version")),
                "baseline_profile": _text(by_version[baseline_key].get("profile")),
                "added": added,
                "removed": removed,
                "changed": changed,
            }
            if changed or include_unchanged:
                comparisons.append(entry)
    return {
        "artifact": "extension_permission_diff",
        "comparison_count": len(comparisons),
        "comparisons": comparisons,
        "skipped_single_version": sorted(skipped),
        "warnings": [],
    }


# ---------------------------------------------------------------------------
# G-0262 -- installed extension vs. local manifest
# ---------------------------------------------------------------------------

def _manifest_from_path(path: Path, warnings: list[str]) -> dict[str, Any] | None:
    try:
        if path.suffix.lower() == ".xpi" and path.is_file():
            if path.stat().st_size > MAX_JSON_BYTES:
                _warn(warnings, "extension package exceeds the read limit")
                return None
            with zipfile.ZipFile(path) as archive:
                info = archive.getinfo("manifest.json")
                if info.flag_bits & 0x1:
                    _warn(warnings, "encrypted manifest skipped")
                    return None
                if info.file_size > MAX_JSON_BYTES:
                    _warn(warnings, "manifest exceeds the read limit")
                    return None
                payload = json.loads(archive.read(info).decode("utf-8", "replace"))
        else:
            payload = _read_json(path)
    except (ValidationError, OSError, ValueError, KeyError, zipfile.BadZipFile):
        _warn(warnings, f"manifest could not be parsed: {path.name}")
        return None
    return payload if isinstance(payload, Mapping) else None


def extension_manifest_divergence(profiles: Any) -> dict[str, Any]:
    """Compare installed extension metadata with manifests found in the copy.

    Chromium looks for ``Extensions/<id>/<version>/manifest.json``; Firefox
    looks for ``extensions/<id>/manifest.json`` or ``extensions/<id>.xpi``
    (read with :mod:`zipfile`, without extracting to disk). Only version and
    declared permission fields are compared.
    """
    inventory = installed_extensions(profiles)
    records = inventory["extensions"]
    by_profile: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_profile[record["profile"]].append(record)

    reports: list[dict[str, Any]] = []
    warnings: list[str] = list(inventory["warnings"])
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            continue
        local: list[str] = []
        # G-0262: keep one manifest per (extension id, installed version).
        # Chromium stores them under Extensions/<id>/<version>/manifest.json;
        # picking the first directory would compare the installed version with
        # an unrelated older manifest and fabricate a divergence.
        manifests: dict[str, dict[str, Any]] = {}
        ext_root = path / "Extensions"
        if ext_root.is_dir():
            for rel, candidate in _walk_files(ext_root, {"manifest.json"}, max_depth=3):
                parts = Path(rel).parts
                if len(parts) < 2:
                    continue
                parsed = _manifest_from_path(candidate, local)
                if parsed is not None:
                    manifests.setdefault(parts[0], {})[parts[1]] = parsed
        ff_root = path / "extensions"
        if ff_root.is_dir():
            for candidate in sorted(ff_root.iterdir()):
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                if candidate.suffix.lower() not in (".xpi", ".json"):
                    continue
                ext_id = candidate.stem
                if ext_id in manifests:
                    continue
                parsed = _manifest_from_path(candidate, local)
                if parsed is not None:
                    manifests.setdefault(ext_id, {})[""] = parsed
            for candidate in sorted(ff_root.glob("*/manifest.json")):
                ext_id = candidate.parent.name
                if ext_id in manifests:
                    continue
                parsed = _manifest_from_path(candidate, local)
                if parsed is not None:
                    manifests.setdefault(ext_id, {})[""] = parsed
        for message in local:
            _warn(warnings, f"{label}: {message}")

        comparisons: list[dict[str, Any]] = []
        for record in by_profile.get(label, []):
            ext_id = record["id"]
            installed_version = _text(record.get("version"))
            candidates = manifests.get(ext_id, {})
            manifest = candidates.get(installed_version)
            if manifest is None and len(candidates) == 1:
                # A single manifest has no version ambiguity; use it even if
                # its directory name differs from the recorded version.
                manifest = next(iter(candidates.values()))
            elif manifest is None and candidates:
                _warn(warnings, f"{label}: no local manifest matches installed version for {ext_id}")
            if manifest is None:
                comparisons.append({
                    "id": ext_id,
                    "status": "manifest_unavailable",
                    "differences": [],
                })
                continue
            manifest_version = _text(manifest.get("version") or "")
            fields = {
                "version": (installed_version, manifest_version),
                "permissions": (
                    sorted(_permission_sets(record)["permissions"]),
                    sorted(_text(item) for item in manifest.get("permissions") or []),
                ),
                "optional_permissions": (
                    sorted(_permission_sets(record)["optional_permissions"]),
                    sorted(_text(item) for item in manifest.get("optional_permissions") or []),
                ),
                "host_permissions": (
                    sorted(_permission_sets(record)["host_permissions"]),
                    sorted(_text(item) for item in manifest.get("host_permissions") or []),
                ),
            }
            differences = [
                {"field": name, "installed": left, "manifest": right}
                for name, (left, right) in fields.items() if left != right
            ]
            comparisons.append({
                "id": ext_id,
                "status": "divergent" if differences else "match",
                "installed_version": installed_version,
                "manifest_version": manifest_version,
                "differences": differences,
            })
        reports.append({
            "profile": label,
            "comparison_count": len(comparisons),
            "divergent": sum(1 for item in comparisons if item["status"] == "divergent"),
            "comparisons": comparisons,
        })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "extension_manifest_divergence",
        "profiles": reports,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0258 / G-0259 -- service workers and Cache Storage
# ---------------------------------------------------------------------------

def service_workers(profiles: Any) -> dict[str, Any]:
    """Inventory service-worker registrations by web origin.

    Firefox's ``ServiceWorkerRegistrar`` is a plain-text registration file and
    is read line by line. Chromium stores registrations in LevelDB: no DB is
    opened or reconstructed; URL-like strings in the database files are
    reduced to origins and flagged as indicators. Directory sizes are
    reported as presence metadata only.
    """
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        local: list[str] = []
        registrations: list[dict[str, Any]] = []
        registrar = _walk_files(path, {"ServiceWorkerRegistrar"}, max_depth=2)
        if registrar:
            try:
                raw = _read_text(registrar[0][1])
            except (ValidationError, OSError):
                _warn(local, "ServiceWorkerRegistrar could not be read")
                raw = ""
            for line in raw.splitlines():
                tokens = line.split()
                url_tokens = [token for token in tokens if token.startswith(("http://", "https://"))]
                if not url_tokens:
                    continue
                origin = _origin_from_text(url_tokens[0])
                if not origin:
                    continue
                # Registrar fields are: origin, scope, script URL.
                scope = url_tokens[1] if len(url_tokens) > 1 else url_tokens[0]
                script = url_tokens[2] if len(url_tokens) > 2 else ""
                registrations.append({
                    "origin": origin,
                    "scope": _redact_url(scope),
                    "script": _redact_url(script),
                    "source": "ServiceWorkerRegistrar",
                })
        chromium_store = path / "Service Worker" / "Database"
        if chromium_store.is_dir():
            for origin in _scan_leveldb_origins(chromium_store, local):
                registrations.append({
                    "origin": origin,
                    "scope": "",
                    "script": "",
                    "source": "leveldb_string_indicator",
                })
        stores = []
        for rel, browser in (("Service Worker/Database", CHROMIUM_SOURCE), ("storage2", FIREFOX_SOURCE)):
            candidate = path.joinpath(*rel.split("/"))
            if candidate.is_dir():
                stores.append({"browser": browser, "location": rel, **_directory_stats(candidate)})
        deduped: dict[tuple[str, str, str], dict[str, Any]] = {}
        for item in registrations:
            key = (item["origin"], item["source"], item["script"])
            deduped.setdefault(key, item)
        registrations = sorted(deduped.values(), key=lambda item: (item["origin"], item["source"]))
        for message in local:
            _warn(warnings, f"{label}: {message}")
        reports.append({
            "profile": label,
            "registration_count": len(registrations),
            "registrations": registrations,
            "stores": stores,
        })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "service_workers",
        "registration_count": sum(item["registration_count"] for item in reports),
        "profiles": reports,
        "warnings": warnings,
    }


def cache_storage(profiles: Any) -> dict[str, Any]:
    """Inventory Cache Storage directories without rebuilding any session.

    Only presence, file counts, byte counts and newest timestamp are
    reported. Cached responses, headers, bodies and private-session contents
    are never opened, decoded or reassembled.
    """
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        stores: list[dict[str, Any]] = []
        for rel, browser in (
            ("CacheStorage", CHROMIUM_SOURCE),
            ("cache2", FIREFOX_SOURCE),
        ):
            candidate = path / rel
            if candidate.is_dir():
                stores.append({
                    "browser": browser,
                    "location": rel,
                    **_directory_stats(candidate),
                })
        if not stores:
            _warn(warnings, f"{label}: no Cache Storage directory found")
        reports.append({
            "profile": label,
            "stores": stores,
            "content_read": False,
            "private_session_reconstruction": False,
            "origins": [],
        })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "cache_storage",
        "profiles": reports,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0260 / G-0261 -- IndexedDB and Web Storage metadata
# ---------------------------------------------------------------------------

def _chromium_db_origin(name: str) -> str:
    match = re.match(
        r"^(https?|file|chrome-extension|moz-extension)_{1,2}(.+?)_(\d+)\.indexeddb\.leveldb$",
        name,
    )
    if not match:
        return ""
    scheme, host, port = match.groups()
    default = {"http": {"0", "80"}, "https": {"0", "443"}}.get(scheme, {"0"})
    suffix = "" if port in default else f":{port}"
    return f"{scheme}://{host}{suffix}"


def indexeddb_databases(profiles: Any) -> dict[str, Any]:
    """List IndexedDB stores with origin, size and schema version when known.

    Firefox stores each database in a SQLite file with a ``database`` table
    holding a real ``version``; that value is read read-only. Chromium stores
    the version inside LevelDB metadata that cannot be parsed with the
    standard library, so ``schema_version`` is ``None`` there -- never a
    guessed number.
    """
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        local: list[str] = []
        databases: list[dict[str, Any]] = []
        chromium_root = path / "IndexedDB"
        if chromium_root.is_dir():
            for entry in sorted(chromium_root.iterdir()):
                if not entry.is_dir() or entry.is_symlink():
                    continue
                origin = _chromium_db_origin(entry.name)
                if not origin:
                    _warn(local, f"unparsed Chromium IndexedDB origin: {entry.name}")
                databases.append({
                    "profile": label,
                    "browser": CHROMIUM_SOURCE,
                    "origin": origin,
                    "location": "IndexedDB/" + entry.name,
                    "schema_version": None,
                    "schema_version_source": "not_available_in_leveldb",
                    **_directory_stats(entry),
                })
        firefox_root = path / "storage2" / "permanent"
        if firefox_root.is_dir():
            for entry in sorted(firefox_root.iterdir()):
                if not entry.is_file() or entry.is_symlink() or entry.suffix.lower() != ".sqlite":
                    continue
                version = None
                source = "not_available"
                try:
                    tables = _tables(entry)
                    if "database" in tables:
                        rows = _sqlite_rows(entry, "database", ("name", "version"))
                        if rows:
                            version = _int(rows[0].get("version"))
                            source = "moz_indexeddb.database.version"
                except (ValidationError, sqlite3.Error):
                    _warn(local, f"Firefox IndexedDB file could not be read: {entry.name}")
                databases.append({
                    "profile": label,
                    "browser": FIREFOX_SOURCE,
                    "origin": "",
                    "location": _relative(path, entry),
                    "schema_version": version,
                    "schema_version_source": source,
                    "file_count": 1,
                    "total_bytes": entry.stat().st_size,
                    "newest_mtime": "",
                })
        for message in local:
            _warn(warnings, f"{label}: {message}")
        databases.sort(key=lambda item: (item["browser"], item["location"]))
        reports.append({
            "profile": label,
            "database_count": len(databases),
            "databases": databases,
        })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "indexeddb_databases",
        "database_count": sum(item["database_count"] for item in reports),
        "profiles": reports,
        "warnings": warnings,
    }


def storage_metadata(profiles: Any, *, include_keys: bool = False) -> dict[str, Any]:
    """Report Local/Session Storage metadata without exposing stored values.

    Only file counts, sizes, timestamps, origin indicators and (for SQLite
    stores) a row count are emitted. Values are never read; key names require
    the explicit ``include_keys=True`` opt-in and still exclude values.
    """
    if not isinstance(include_keys, bool):
        raise ValidationError("include_keys must be a boolean")
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        local: list[str] = []
        stores: list[dict[str, Any]] = []
        chromium_targets = (
            ("Local Storage/leveldb", "local", CHROMIUM_SOURCE),
            ("Session Storage", "session", CHROMIUM_SOURCE),
        )
        for rel, kind, browser in chromium_targets:
            candidate = path.joinpath(*rel.split("/"))
            if not candidate.is_dir():
                continue
            store = {
                "location": rel,
                "kind": kind,
                "browser": browser,
                "origin_indicators": _scan_leveldb_origins(candidate, local),
                "values_read": False,
                "keys_exposed": False,
                **_directory_stats(candidate),
            }
            stores.append(store)
        firefox_targets = (
            ("storage2/permanent", "local", FIREFOX_SOURCE),
            ("storage2/temporary", "session", FIREFOX_SOURCE),
        )
        for rel, kind, browser in firefox_targets:
            candidate = path.joinpath(*rel.split("/"))
            if not candidate.is_dir():
                continue
            key_count = None
            keys: list[str] = []
            for entry in sorted(candidate.iterdir()):
                if not entry.is_file() or entry.suffix.lower() not in (".sqlite", ".moz"):
                    continue
                try:
                    tables = _tables(entry)
                    table = next(
                        (name for name in ("webappsstore2", "data") if name in tables), None
                    )
                    if table:
                        columns = _columns(entry, table)
                        if "key" in columns:
                            rows = _sqlite_rows(entry, table, ("key",))
                            key_count = (key_count or 0) + len(rows)
                            if include_keys:
                                keys.extend(_text(row.get("key")) for row in rows)
                except (ValidationError, sqlite3.Error):
                    _warn(local, f"Web Storage database could not be read: {entry.name}")
            store = {
                "location": rel,
                "kind": kind,
                "browser": browser,
                "origin_indicators": [],
                "values_read": False,
                "keys_exposed": include_keys,
                "key_count": key_count,
                **_directory_stats(candidate),
            }
            if include_keys:
                store["keys"] = sorted(set(keys))[:MAX_SCAN_FILES]
            stores.append(store)
        for message in local:
            _warn(warnings, f"{label}: {message}")
        reports.append({"profile": label, "stores": stores})
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "storage_metadata",
        "profiles": reports,
        "values_read": False,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0263 -- enterprise policies
# ---------------------------------------------------------------------------

def _policy_files(paths: Any, warnings: list[str]) -> list[tuple[str, Path]]:
    if isinstance(paths, (str, bytes, os.PathLike)):
        items = [Path(paths)]
    elif isinstance(paths, Iterable):
        items = [Path(item) for item in paths]
    else:
        raise ValidationError("paths must be a path or an iterable of paths")
    found: list[tuple[str, Path]] = []
    for item in items:
        if item.is_file():
            found.append((item.name, item))
        elif item.is_dir():
            for rel, candidate in _walk_files(item, {"policies.json", "managed.json", "recommended.json"}):
                found.append((rel, candidate))
            for candidate in sorted(item.glob("*.json")):
                pair = (candidate.name, candidate)
                if pair not in found:
                    found.append(pair)
        else:
            _warn(warnings, f"policy path is not a file or directory: {item.name}")
    return found


def enterprise_policies(paths: Any, *, include_values: bool = False) -> dict[str, Any]:
    """Inventory browser policies from an explicitly supplied collection.

    Files are JSON documents (Chromium ``managed.json``, Firefox
    ``distribution/policies.json`` or an equivalent export). Policy names are
    always reported; values require ``include_values=True`` and are sanitized
    (emails, credentials and absolute paths are redacted).
    """
    if not isinstance(include_values, bool):
        raise ValidationError("include_values must be a boolean")
    warnings: list[str] = []
    sources: list[dict[str, Any]] = []
    all_names: set[str] = set()
    for rel, path in _policy_files(paths, warnings):
        try:
            payload = _read_json(path)
        except (ValidationError, OSError):
            _warn(warnings, f"policy file could not be parsed: {rel}")
            continue
        if not isinstance(payload, Mapping):
            _warn(warnings, f"policy file is not a JSON object: {rel}")
            continue
        policies = payload.get("policies", payload)
        if not isinstance(policies, Mapping):
            _warn(warnings, f"policy file has no object of policies: {rel}")
            continue
        lowered = rel.casefold()
        browser = (
            FIREFOX_SOURCE if "firefox" in lowered or "policies.json" in lowered
            else CHROMIUM_SOURCE if "chrome" in lowered or "chromium" in lowered
            else "unspecified"
        )
        names = sorted(str(key) for key in policies)
        all_names.update(names)
        source: dict[str, Any] = {
            "file": _leaf(rel),
            "browser": browser,
            "policy_count": len(names),
            "policy_names": names,
        }
        if include_values:
            source["values"] = {name: _sanitize(policies[name]) for name in names}
        sources.append(source)
    sources.sort(key=lambda item: (item["file"], item["browser"]))
    return {
        "artifact": "enterprise_policies",
        "sources": sources,
        "policy_names": sorted(all_names),
        "policy_count": len(all_names),
        "values_included": include_values,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0264 -- granted origin permissions
# ---------------------------------------------------------------------------

def origin_permissions(profiles: Any) -> dict[str, Any]:
    """Report permissions granted per origin (camera, mic, geo, notifications).

    Chromium values come from ``profile.content_settings.exceptions``;
    Firefox values come from ``permissions.sqlite``. No permission is
    requested, changed or exercised and no prompt is triggered.
    """
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        local: list[str] = []
        per_origin: dict[str, dict[str, Any]] = defaultdict(lambda: {
            "profile": label,
            "origin": "",
            "browser": "",
            "camera": None,
            "microphone": None,
            "location": None,
            "notifications": None,
            "source": "",
        })

        prefs, sources, pref_warnings = _load_preferences(path)
        for message in pref_warnings:
            _warn(local, message)
        if sources:
            content = prefs.get("profile", {})
            exceptions = content.get("content_settings", {}).get("exceptions", {}) if isinstance(content, Mapping) else {}
            if isinstance(exceptions, Mapping):
                for setting_type, category in _CR_PERMISSION_TYPES.items():
                    entries = exceptions.get(setting_type)
                    if not isinstance(entries, Mapping):
                        continue
                    for pattern, config in entries.items():
                        origin = _origin_from_pattern(pattern)
                        if not origin or origin == "[unparsed]":
                            continue
                        setting = config.get("setting") if isinstance(config, Mapping) else config
                        value = _CR_SETTINGS.get(_int(setting), "unknown")
                        item = per_origin[origin]
                        item["origin"] = origin
                        item["browser"] = CHROMIUM_SOURCE
                        item["source"] = "Preferences.content_settings"
                        item[category] = value

        db_files = _walk_files(path, {"permissions.sqlite"}, max_depth=2)
        if db_files:
            try:
                rows = _sqlite_rows(
                    db_files[0][1], "moz_perms", ("origin", "type", "capability")
                )
                for row in rows:
                    category = _FF_PERMISSION_TYPES.get(_text(row.get("type")).casefold())
                    if not category:
                        continue
                    origin = _text(row.get("origin"))
                    if not origin:
                        continue
                    item = per_origin[origin]
                    item["origin"] = origin
                    item["browser"] = FIREFOX_SOURCE
                    item["source"] = "permissions.sqlite"
                    item[category] = _FF_CAPABILITIES.get(_int(row.get("capability")), "unknown")
            except (ValidationError, sqlite3.Error):
                _warn(local, "permissions.sqlite could not be read")

        records = sorted(per_origin.values(), key=lambda item: (item["browser"], item["origin"]))
        for message in local:
            _warn(warnings, f"{label}: {message}")
        reports.append({
            "profile": label,
            "origin_count": len(records),
            "origins": records,
        })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "origin_permissions",
        "permission_types": list(PERMISSION_TYPES),
        "profiles": reports,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0265 -- certificate exceptions and TLS preferences
# ---------------------------------------------------------------------------

def _certificate_keys() -> tuple[str, ...]:
    return ("ssl", "tls", "cert")


def certificate_preferences(profiles: Any) -> dict[str, Any]:
    """List certificate exceptions and TLS preference names/values.

    Firefox's ``cert_override.txt`` contributes host/port only -- the stored
    certificate blob is never emitted. Preference values are restricted to
    numbers and booleans; strings are reported by type or redacted.
    """
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        local: list[str] = []
        exceptions: list[dict[str, Any]] = []
        tls: list[dict[str, Any]] = []

        prefs, sources, pref_warnings = _load_preferences(path)
        for message in pref_warnings:
            _warn(local, message)
        keys = _certificate_keys()

        def walk(node: Any, prefix: tuple[str, ...]) -> None:
            if isinstance(node, Mapping):
                for key, value in node.items():
                    walk(value, prefix + (_text(key),))
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, prefix + (str(index),))
            elif prefix and any(token in prefix[-1].casefold() for token in keys):
                field = ".".join(prefix)
                if isinstance(node, (bool, int, float)):
                    tls.append({"field": field, "value": node, "source": "Preferences"})
                elif isinstance(node, str):
                    tls.append({"field": field, "value": _sanitize(node), "source": "Preferences"})

        walk(prefs, ())
        exceptions_map = prefs.get("profile", {})
        exceptions_map = exceptions_map.get("content_settings", {}).get("exceptions", {}) if isinstance(exceptions_map, Mapping) else {}
        if isinstance(exceptions_map, Mapping):
            for setting_type, entries in exceptions_map.items():
                if not isinstance(setting_type, str) or not any(
                    token in setting_type.casefold() for token in keys
                ):
                    continue
                if not isinstance(entries, Mapping):
                    continue
                for pattern, config in entries.items():
                    setting = config.get("setting") if isinstance(config, Mapping) else config
                    exceptions.append({
                        "origin": _origin_from_pattern(pattern),
                        "decision": _CR_SETTINGS.get(_int(setting), "unknown"),
                        "type": setting_type,
                        "browser": CHROMIUM_SOURCE,
                    })

        ff_prefs, pref_files = _prefs_file(path, local)
        for name, expression in sorted(ff_prefs.items()):
            lowered = name.casefold()
            if any(token in lowered for token in keys):
                value = _pref_value(expression)
                if isinstance(value, (bool, int, float)):
                    tls.append({"field": name, "value": value, "source": pref_files[0] if pref_files else "prefs.js"})
                elif isinstance(value, str):
                    tls.append({"field": name, "value": _sanitize(value), "source": pref_files[0] if pref_files else "prefs.js"})
        overrides = _walk_files(path, {"cert_override.txt"}, max_depth=2)
        if overrides:
            try:
                raw = _read_text(overrides[0][1])
            except (ValidationError, OSError):
                _warn(local, "cert_override.txt could not be read")
                raw = ""
            for line in raw.splitlines():
                host = line.split("\t", 1)[0].strip()
                if not host:
                    continue
                hostname, _, port = host.rpartition(":")
                if not hostname or not port.isdigit():
                    hostname, port = host, ""
                exceptions.append({
                    "origin": hostname,
                    "port": int(port) if port else None,
                    "decision": "accepted_exception",
                    "type": "cert_override",
                    "browser": FIREFOX_SOURCE,
                    "certificate_excluded": True,
                })
        for message in local:
            _warn(warnings, f"{label}: {message}")
        reports.append({
            "profile": label,
            "exception_count": len(exceptions),
            "exceptions": exceptions,
            "tls_preferences": tls,
        })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "certificate_preferences",
        "profiles": reports,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0266 -- secure DNS comparison
# ---------------------------------------------------------------------------

def _secure_dns_for_profile(path: Path, local: list[str]) -> dict[str, Any]:
    config: dict[str, Any] = {
        "mode": None,
        "templates": [],
        "bootstrap": None,
        "sources": [],
    }
    prefs, sources, pref_warnings = _load_preferences(path)
    for message in pref_warnings:
        _warn(local, message)
    if sources:
        dns = prefs.get("dns_over_https")
        dns = dns if isinstance(dns, Mapping) else {}
        config["mode"] = _text(dns.get("mode")) or None
        templates = dns.get("templates")
        if isinstance(templates, list):
            config["templates"] = sorted(_redact_url(_text(item)) for item in templates)
        elif isinstance(templates, str):
            config["templates"] = [_redact_url(templates)]
        config["sources"].extend(sources)
    ff_prefs, pref_files = _prefs_file(path, local)
    if pref_files:
        if "network.dns.https.enable" in ff_prefs:
            enabled = _pref_value(ff_prefs["network.dns.https.enable"])
            if config["mode"] is None:
                config["mode"] = "secure" if enabled is True else "off"
        if "network.trr.mode" in ff_prefs:
            config["firefox_trr_mode"] = _pref_value(ff_prefs["network.trr.mode"])
        for key in ("network.dns.https.provider.uri", "network.trr.uri"):
            if key in ff_prefs:
                config["templates"].append(_redact_url(_pref_value(ff_prefs[key])))
        if "network.trr.bootstrapAddress" in ff_prefs:
            config["bootstrap"] = _pref_value(ff_prefs["network.trr.bootstrapAddress"])
        config["sources"].append(pref_files[0])
    config["templates"] = sorted(set(config["templates"]))
    return config


def secure_dns(profiles: Any) -> dict[str, Any]:
    """Compare secure-DNS configuration between supplied browser profiles.

    This reads preference values only. It never resolves a hostname, contacts
    a resolver, or validates a template URL against the network.
    """
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        local: list[str] = []
        config = _secure_dns_for_profile(path, local)
        for message in local:
            _warn(warnings, f"{label}: {message}")
        reports.append({"profile": label, **config})
    reports.sort(key=lambda item: item["profile"])
    groups: dict[str, list[str]] = defaultdict(list)
    signatures: dict[str, dict[str, Any]] = {}
    for report in reports:
        data = {
            "mode": report["mode"],
            "templates": report["templates"],
            "bootstrap": report["bootstrap"],
            "firefox_trr_mode": report.get("firefox_trr_mode"),
        }
        signature = json.dumps(data, sort_keys=True, default=str)
        signatures[signature] = data
        groups[signature].append(report["profile"])
    # Emit every field used in the signature: otherwise profiles differing only
    # by bootstrap or TRR mode would be flagged divergent while the reported
    # configurations looked identical (G-0266).
    configurations = [
        {**signatures[signature], "profiles": sorted(names)}
        for signature, names in sorted(groups.items())
    ]
    return {
        "artifact": "secure_dns",
        "profiles": reports,
        "configurations": configurations,
        "divergent": len(configurations) > 1,
        "network_access": False,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0267 -- proxy configuration
# ---------------------------------------------------------------------------

_PROXY_PREF_PREFIXES = ("network.proxy.",)


def proxy_configuration(profiles: Any, *, system_paths: Any = ()) -> dict[str, Any]:
    """Identify proxy settings recorded in profiles and in explicit system files.

    System files are read only when named in ``system_paths``. URLs have
    credentials, query strings and fragments stripped before being returned.
    No proxy is contacted and no environment variable is changed.
    """
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for label, path in _as_profiles(profiles):
        if not path.is_dir():
            _warn(warnings, f"{label}: profile is not a directory")
            continue
        local: list[str] = []
        settings: list[dict[str, Any]] = []
        prefs, sources, pref_warnings = _load_preferences(path)
        for message in pref_warnings:
            _warn(local, message)

        def walk(node: Any, prefix: tuple[str, ...]) -> None:
            if isinstance(node, Mapping):
                for key, value in node.items():
                    walk(value, prefix + (_text(key),))
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, prefix + (str(index),))
            elif prefix and "proxy" in prefix[-1].casefold():
                field = ".".join(prefix)
                value = _sanitize(node)
                settings.append({
                    "field": field,
                    "value": value,
                    "source": ", ".join(sources) or "Preferences",
                })

        walk(prefs, ())
        ff_prefs, pref_files = _prefs_file(path, local)
        for name, expression in sorted(ff_prefs.items()):
            if not name.startswith(_PROXY_PREF_PREFIXES):
                continue
            settings.append({
                "field": name,
                "value": _pref_value(expression),
                "source": pref_files[0] if pref_files else "prefs.js",
            })
        reports.append({
            "profile": label,
            "setting_count": len(settings),
            "settings": settings,
        })
        for message in local:
            _warn(warnings, f"{label}: {message}")

    system: list[dict[str, Any]] = []
    if isinstance(system_paths, (str, bytes, os.PathLike)):
        candidates = [Path(system_paths)]
    elif isinstance(system_paths, Iterable):
        candidates = [Path(item) for item in system_paths]
    else:
        raise ValidationError("system_paths must be a path or an iterable of paths")
    for path in candidates:
        if not path.is_file():
            _warn(warnings, f"system proxy file is not a regular file: {path.name}")
            continue
        try:
            raw = _read_text(path)
        except (ValidationError, OSError):
            _warn(warnings, f"system proxy file could not be read: {path.name}")
            continue
        for match in _ENV_PROXY_RE.finditer(raw):
            system.append({
                "field": match.group(1).casefold(),
                "value": _sanitize(match.group(2).strip()),
                "source": path.name,
            })
    reports.sort(key=lambda item: item["profile"])
    return {
        "artifact": "proxy_configuration",
        "profiles": reports,
        "system": system,
        "warnings": warnings,
    }
