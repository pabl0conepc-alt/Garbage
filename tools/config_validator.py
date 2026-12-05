"""Read-only validator for the local GARBAGE workspace configuration.

Usage: python3 tools/config_validator.py [options]

Checks three sources, all local and without side effects:

* settings stored in the workspace SQLite database (application_settings,
  intel_api_keys and taxii_servers);
* environment variables (and optionally a .env file);
* local plugin manifests (plugin.json inside the plugins folder).

Findings carry a severity and a suggested fix. Values are never printed: the
report contains only sanitised location names and fixed message templates, so
a secret can be reported without disclosing it. stdlib-only; no network, no
writes and no imports from the application package (the setting rules below
mirror garbage_intel.db.SETTING_SCHEMA and are cross-checked by the tests).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import sqlite3
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import quote, urlsplit

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

# Mirrors garbage_intel.db.SETTING_SCHEMA (type, allowed choices / integer
# bounds). Kept local so this tool remains a standalone stdlib script.
SETTING_RULES: dict[str, tuple[str, tuple[str, ...]]] = {
    "interface.theme": ("choice", ("dark", "contrast")),
    "interface.density": ("choice", ("comfortable", "compact")),
    "interface.reduce_motion": ("boolean", ("true", "false")),
    "board.autosave_delay_ms": ("integer", ("300", "30000")),
    "search.result_limit": ("integer", ("3", "20")),
    "report.include_limitations": ("boolean", ("true", "false")),
    "report.include_raw_observations": ("boolean", ("true", "false")),
    "intel.allow_network": ("boolean", ("false", "true")),
    "intel.allow_target_contact": ("boolean", ("false", "true")),
    "intel.max_workers": ("integer", ("1", "16")),
    "intel.connector_timeout_seconds": ("integer", ("5", "300")),
    "sniper.retention_days": ("integer", ("1", "3650")),
    "ai.provider": ("choice", ("disabled", "openai-compatible", "anthropic")),
    "ai.base_url": ("endpoint", ("",)),
    "ai.model": ("text", ("",)),
}

# Mirrors garbage_intel.plugins.DEFAULTS / LIMITS and MANIFEST fields.
PLUGIN_FIELDS = frozenset(
    {
        "id",
        "name",
        "version",
        "description",
        "author",
        "entry",
        "accepts",
        "outputs",
        "permissions",
    }
)
PLUGIN_LIMITS = {"max_requests": 50, "timeout_seconds": 60, "max_output_kb": 1024}
PLUGIN_PERMISSIONS = frozenset(
    {"network", "contacts_target", *PLUGIN_LIMITS}
)
PLUGIN_HOST = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
)

# Environment variables holding file/directory paths used by the application.
PATH_ENV: dict[str, str] = {
    "GARBAGE_PLUGINS_DIR": "directory",
    "GARBAGE_NATIVE_DIR": "directory",
    "GARBAGE_TESSERACT": "file",
    "GARBAGE_PDFTOPPM": "file",
    "GARBAGE_CLAMD": "file",
    "GARBAGE_CLAMSCAN": "file",
    "GARBAGE_SCREENSHOT_BROWSER": "file",
}

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:ant-api03-|proj-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
)
_ASSIGNMENT = re.compile(
    r"\b(?:api[_-]?key|apikey|secret|token|password|passwd|pwd|authorization|"
    r"auth|bearer|access[_-]?key|private[_-]?key)\b\s*[:=]\s*[\"']?([A-Za-z0-9_+./=-]{12,})",
    re.IGNORECASE,
)
_SECRET_NAME = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|AUTH)", re.IGNORECASE
)
_NON_SECRET_ENV_NAME = re.compile(
    r"(?:_CX|_ID|_URL|_PATH|_DIR|_MODEL|_LOCALE|_REGION)$", re.IGNORECASE
)
_SECRET_QUERY = re.compile(
    r"^(?:api[_-]?key|apikey|key|token|access[_-]?token|secret|password)$",
    re.IGNORECASE,
)
_NON_SECRET_ID_PREFIXES = ("ses_", "evt_", "msg_", "req_", "tr_")
_PLACEHOLDERS = frozenset(
    {
        "changeme",
        "change-me",
        "placeholder",
        "your-api-key",
        "your_api_key",
        "your-token",
        "example",
        "dummy",
        "sample",
        "xxx",
        "xxxx",
        "none",
        "null",
        "todo",
        "test",
        "secret",
        "password",
    }
)
_NAME_CLEAN = re.compile(r"[^A-Za-z0-9_.:-]")
_MAX_VALUE = 4096
_MAX_MANIFEST_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Finding:
    """One configuration problem, with no raw configuration value attached."""

    severity: str
    source: str
    location: str
    check: str
    message: str
    fix: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def _entropy(value: str) -> float:
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())


def looks_like_secret(value: Any) -> bool:
    """Conservative secret heuristic; returns only True/False, never a value."""
    if not isinstance(value, str) or not 8 <= len(value) <= _MAX_VALUE:
        return False
    if any(pattern.search(value) for pattern in _SECRET_PATTERNS):
        return True
    match = _ASSIGNMENT.search(value)
    if match and match.group(1).lower() not in _PLACEHOLDERS:
        return True
    candidate = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{32,64}", candidate) or re.fullmatch(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        candidate,
    ):
        return False  # a digest or UUID, not a credential
    if not re.fullmatch(r"[A-Za-z0-9_+=~-]{20,512}", candidate):
        return False  # paths, URLs, model names and prose are not tokens
    if candidate.lower().startswith(_NON_SECRET_ID_PREFIXES):
        return False  # session/event identifiers are not credentials
    if not (re.search(r"[A-Za-z]", candidate) and re.search(r"[0-9]", candidate)):
        return False
    return candidate.lower() not in _PLACEHOLDERS and _entropy(candidate) >= 3.6


def _is_placeholder(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower() in _PLACEHOLDERS


def _safe_text(value: Any) -> str:
    """Last line of defence: no finding field may carry a secret."""
    text = str(value)
    if looks_like_secret(text):
        return "[redacted]"
    match = _ASSIGNMENT.search(text)
    if match:
        return _ASSIGNMENT.sub("[redacted]", text)
    return text[:300]


def _safe_name(value: Any, limit: int = 80) -> str:
    cleaned = _NAME_CLEAN.sub("?", str(value))
    return _safe_text(cleaned[:limit]) or "?"


def _finding(
    severity: str,
    source: str,
    location: str,
    check: str,
    message: str,
    fix: str,
) -> Finding:
    return Finding(
        severity=severity,
        source=_safe_text(source),
        location=_safe_text(location),
        check=_safe_text(check),
        message=_safe_text(message),
        fix=_safe_text(fix),
    )


def _scan_path(
    path: Path, *, source: str, location: str, kind: str, findings: list[Finding]
) -> None:
    """Flag traversal, symlinks and loose permissions; never print the value."""
    if ".." in path.parts:
        findings.append(
            _finding(
                "high",
                source,
                location,
                "insecure_path",
                "Configured path contains a '..' segment.",
                "Use a path inside the workspace without '..' segments.",
            )
        )
    if path.is_symlink():
        findings.append(
            _finding(
                "high",
                source,
                location,
                "insecure_path",
                "Configured path is a symbolic link.",
                "Point the setting at a regular file or directory you own.",
            )
        )
    if not path.exists():
        findings.append(
            _finding(
                "low",
                source,
                location,
                "missing_path",
                "Configured path does not exist.",
                "Check the path or leave the variable unset to use the default.",
            )
        )
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        findings.append(
            _finding(
                "medium",
                source,
                location,
                "unreadable_path",
                "Configured path cannot be inspected.",
                "Grant the current user read access to the path.",
            )
        )
        return
    if kind == "file":
        if not path.is_file():
            findings.append(
                _finding(
                    "high",
                    source,
                    location,
                    "insecure_path",
                    "Expected a regular file.",
                    "Point the setting at a regular file.",
                )
            )
        # Windows has no POSIX mode bits; ``st_mode`` there is a synthesised
        # read-only flag, so these checks would report every file.
        if os.name == "posix" and mode & 0o077:
            findings.append(
                _finding(
                    "high",
                    source,
                    location,
                    "loose_permissions",
                    "The file is accessible to other users.",
                    "Run 'chmod 600' on this file.",
                )
            )
    else:
        if not path.is_dir():
            findings.append(
                _finding(
                    "high",
                    source,
                    location,
                    "insecure_path",
                    "Expected a directory.",
                    "Point the setting at a directory.",
                )
            )
        if os.name == "posix" and mode & (stat.S_IWOTH | stat.S_IWGRP):
            findings.append(
                _finding(
                    "high",
                    source,
                    location,
                    "loose_permissions",
                    "The directory is writable by other users.",
                    "Run 'chmod 755' (or 'chmod 700') on this directory.",
                )
            )


def _check_endpoint(value: str, *, source: str, location: str) -> list[Finding]:
    findings: list[Finding] = []
    if not value.strip():
        return findings
    try:
        parsed = urlsplit(value.strip())
    except ValueError:
        return [
            _finding(
                "high",
                source,
                location,
                "invalid_endpoint",
                "The endpoint is not a valid URL.",
                "Use an https:// URL with a valid host.",
            )
        ]
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return [
            _finding(
                "high",
                source,
                location,
                "invalid_endpoint",
                "The endpoint must be an http(s) URL with a host.",
                "Use an https:// URL with a valid host.",
            )
        ]
    if parsed.username or parsed.password:
        findings.append(
            _finding(
                "critical",
                source,
                location,
                "credential_in_endpoint",
                "The endpoint URL embeds a credential.",
                "Remove the credential from the URL and use the provider's environment variable.",
            )
        )
    query_names = {
        part.partition("=")[0] for part in parsed.query.split("&") if part
    }
    if any(_SECRET_QUERY.fullmatch(name) for name in query_names):
        findings.append(
            _finding(
                "critical",
                source,
                location,
                "credential_in_endpoint",
                "The endpoint URL carries a secret in its query string.",
                "Remove the query secret and use the provider's environment variable.",
            )
        )
    if parsed.scheme == "http":
        host = parsed.hostname
        local = host in {"localhost", "127.0.0.1", "::1"}
        try:
            local = local or ipaddress.ip_address(host).is_private
        except ValueError:
            pass
        if not local:
            findings.append(
                _finding(
                    "high",
                    source,
                    location,
                    "insecure_transport",
                    "The endpoint uses http:// outside this machine or local network.",
                    "Use https:// for remote endpoints.",
                )
            )
    return findings


def _connect_readonly(path: Path) -> sqlite3.Connection:
    safe = "/\\"
    uri = f"file:{quote(str(path), safe=safe)}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def _approved_plugin_ids(database: Path) -> set[str]:
    if not database.is_file():
        return set()
    try:
        connection = _connect_readonly(database)
        with connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            if "plugin_registry" not in tables:
                return set()
            rows = connection.execute(
                "SELECT id FROM plugin_registry WHERE approved_sha256 <> ''"
            ).fetchall()
            return {str(row[0]) for row in rows if str(row[0])}
    except sqlite3.Error:
        return set()
    finally:
        try:
            connection.close()
        except UnboundLocalError:
            pass


def _check_setting(key: str, value: Any) -> list[Finding]:
    source = "database"
    location = f"application_settings:{_safe_name(key)}"
    findings: list[Finding] = []
    text = "" if value is None else str(value)
    if looks_like_secret(text):
        return [
            _finding(
                "critical",
                source,
                location,
                "plaintext_secret",
                "A credential appears in a workspace setting.",
                "Remove the credential from the setting and use the provider's environment variable.",
            )
        ]
    rule = SETTING_RULES.get(key)
    if rule is None:
        return [
            _finding(
                "low",
                source,
                location,
                "unknown_setting",
                "Unknown setting key; the application ignores it.",
                "Remove the key or use one of the documented settings.",
            )
        ]
    kind, options = rule
    if kind == "choice":
        if text.lower() not in {item.lower() for item in options}:
            findings.append(
                _finding(
                    "high",
                    source,
                    location,
                    "out_of_range",
                    "The setting is not one of the accepted choices.",
                    f"Use one of: {', '.join(options)}.",
                )
            )
    elif kind == "boolean":
        if text.strip().lower() not in {"true", "false", "1", "0", "yes", "no", "on", "off"}:
            findings.append(
                _finding(
                    "high",
                    source,
                    location,
                    "out_of_range",
                    "The boolean setting has an invalid value.",
                    "Use true or false.",
                )
            )
    elif kind == "integer":
        try:
            number = int(text)
        except (TypeError, ValueError):
            findings.append(
                _finding(
                    "high",
                    source,
                    location,
                    "out_of_range",
                    "The integer setting is not a number.",
                    f"Use an integer between {options[0]} and {options[1]}.",
                )
            )
        else:
            if not int(options[0]) <= number <= int(options[1]):
                findings.append(
                    _finding(
                        "high",
                        source,
                        location,
                        "out_of_range",
                        "The integer setting is outside its allowed range.",
                        f"Use an integer between {options[0]} and {options[1]}.",
                    )
                )
    elif kind == "endpoint":
        findings.extend(_check_endpoint(text, source=source, location=location))
    elif kind == "text" and len(text) > 200:
        findings.append(
            _finding(
                "medium",
                source,
                location,
                "overlong_value",
                "The text setting is longer than expected.",
                "Shorten the value to at most 200 characters.",
            )
        )
    return findings


def scan_database(database: Path) -> list[Finding]:
    """Validate settings and stored credentials in the workspace database."""
    findings: list[Finding] = []
    _scan_path(
        database,
        source="database",
        location="GARBAGE_DATABASE",
        kind="file",
        findings=findings,
    )
    if not database.is_file():
        findings.append(
            _finding(
                "info",
                "database",
                "GARBAGE_DATABASE",
                "database_missing",
                "No workspace database found; database checks were skipped.",
                "Initialise the workspace or point GARBAGE_DATABASE at an existing database.",
            )
        )
        return findings
    try:
        connection = _connect_readonly(database)
        with connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            if "application_settings" in tables:
                rows = connection.execute(
                    "SELECT key, value FROM application_settings ORDER BY key"
                ).fetchall()
                for key, value in rows:
                    findings.extend(_check_setting(str(key), value))
            else:
                findings.append(
                    _finding(
                        "info",
                        "database",
                        "application_settings",
                        "table_missing",
                        "The database has no settings table.",
                        "Initialise the workspace schema before validating settings.",
                    )
                )
            if "intel_api_keys" in tables:
                count = connection.execute(
                    "SELECT COUNT(*) FROM intel_api_keys WHERE secret <> ''"
                ).fetchone()[0]
                if count:
                    findings.append(
                        _finding(
                            "medium",
                            "database",
                            "intel_api_keys.secret",
                            "plaintext_secret",
                            f"{int(count)} API key(s) are stored in the workspace database.",
                            "Move them to SNIPER_<PROVIDER>_API_KEY environment variables and delete the stored keys.",
                        )
                    )
            if "taxii_servers" in tables:
                count = connection.execute(
                    "SELECT COUNT(*) FROM taxii_servers WHERE password <> ''"
                ).fetchone()[0]
                if count:
                    findings.append(
                        _finding(
                            "high",
                            "database",
                            "taxii_servers.password",
                            "plaintext_secret",
                            f"{int(count)} TAXII password(s) are stored in the workspace database.",
                            "Use a dedicated credential store and clear the password column.",
                        )
                    )
    except sqlite3.Error:
        findings.append(
            _finding(
                "high",
                "database",
                "GARBAGE_DATABASE",
                "unreadable_database",
                "The database could not be read as SQLite.",
                "Point GARBAGE_DATABASE at a readable workspace database.",
            )
        )
    finally:
        try:
            connection.close()
        except UnboundLocalError:
            pass
    return findings


def scan_environment(env: Mapping[str, str]) -> list[Finding]:
    """Validate path variables and flag secrets in non-secret variables."""
    findings: list[Finding] = []
    for name, value in sorted(env.items()):
        safe_name = _safe_name(name)
        if looks_like_secret(value):
            if _SECRET_NAME.search(name) or _NON_SECRET_ENV_NAME.search(name):
                if _is_placeholder(value) and _SECRET_NAME.search(name):
                    findings.append(
                        _finding(
                            "medium",
                            "environment",
                            safe_name,
                            "placeholder_secret",
                            "The secret variable still holds a placeholder value.",
                            "Replace the placeholder with a real key or unset the variable.",
                        )
                    )
            else:
                findings.append(
                    _finding(
                        "high",
                        "environment",
                        safe_name,
                        "plaintext_secret",
                        "A credential appears in a non-secret environment variable.",
                        "Move the credential to a *_KEY / *_TOKEN variable and rotate it.",
                    )
                )
        # GARBAGE_DATABASE and the plugins folder are validated as sources.
        if name in {"GARBAGE_DATABASE", "GARBAGE_PLUGINS_DIR"} or name not in PATH_ENV:
            continue
        configured = str(value).strip()
        if not configured:
            continue
        _scan_path(
            Path(configured),
            source="environment",
            location=safe_name,
            kind=PATH_ENV[name],
            findings=findings,
        )
    return findings


def scan_env_file(path: Path) -> list[Finding]:
    """Inspect an operator-provided .env file without echoing any line."""
    findings: list[Finding] = []
    _scan_path(
        path,
        source="env_file",
        location=_safe_name(path.name),
        kind="file",
        findings=findings,
    )
    if not path.is_file():
        return findings
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        findings.append(
            _finding(
                "medium",
                "env_file",
                _safe_name(path.name),
                "unreadable_env_file",
                "The environment file could not be read.",
                "Grant the current user read access to the file.",
            )
        )
        return findings
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, value = stripped.partition("=")
        value = value.strip().strip("\"'")
        safe_name = _safe_name(name.strip())
        if looks_like_secret(value) or (
            _SECRET_NAME.search(name) and value and not _is_placeholder(value)
        ):
            findings.append(
                _finding(
                    "high",
                    "env_file",
                    safe_name,
                    "plaintext_secret",
                    "A credential is stored in clear text in the environment file.",
                    "Remove it from the file, inject it at runtime and rotate the key.",
                )
            )
    return findings


def _string_fields(raw: Any, prefix: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(raw, dict):
        for key, value in sorted(raw.items(), key=lambda pair: str(pair[0])):
            path = f"{prefix}.{key}" if prefix else str(key)
            yield from _string_fields(value, path)
    elif isinstance(raw, list):
        for index, value in enumerate(raw):
            yield from _string_fields(value, f"{prefix}[{index}]")
    elif isinstance(raw, str):
        yield prefix, raw


def _check_plugin_manifest(
    folder: Path, raw: Any, *, approved_ids: set[str] | None
) -> list[Finding]:
    plugin = _safe_name(folder.name)
    findings: list[Finding] = []
    location = f"plugin:{plugin}"
    if not isinstance(raw, dict):
        return [
            _finding(
                "medium",
                "plugin",
                location,
                "invalid_manifest",
                "The plugin manifest is not a JSON object.",
                "Write a plugin.json object with id, name, version, description, entry, accepts and permissions.",
            )
        ]
    for field, value in _string_fields(raw):
        if looks_like_secret(value):
            findings.append(
                _finding(
                    "critical",
                    "plugin",
                    f"{location}:{_safe_name(field)}",
                    "plaintext_secret",
                    "A credential appears in a plugin manifest.",
                    "Remove the credential from plugin.json and read it from the environment at runtime.",
                )
            )
    unknown = sorted(set(raw) - PLUGIN_FIELDS)
    if unknown:
        findings.append(
            _finding(
                "medium",
                "plugin",
                location,
                "unknown_manifest_field",
                f"The manifest declares {len(unknown)} unknown field(s).",
                "Remove unknown fields; the plugin loader rejects them.",
            )
        )
    entry = raw.get("entry", "main.py")
    if not isinstance(entry, str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{1,60}\.py", entry
    ):
        findings.append(
            _finding(
                "high",
                "plugin",
                f"{location}:entry",
                "insecure_path",
                "The plugin entry is not a plain .py file name inside the plugin folder.",
                "Use a file name such as main.py, without directories or '..'.",
            )
        )
    permissions = raw.get("permissions") or {}
    if not isinstance(permissions, dict):
        return findings
    extra = sorted(set(permissions) - PLUGIN_PERMISSIONS)
    if extra:
        findings.append(
            _finding(
                "medium",
                "plugin",
                f"{location}:permissions",
                "unknown_permission",
                f"The manifest declares {len(extra)} unknown permission(s).",
                "Use only network, contacts_target, max_requests, timeout_seconds and max_output_kb.",
            )
        )
    hosts = permissions.get("network", [])
    if isinstance(hosts, list):
        for host in hosts:
            if not isinstance(host, str) or not PLUGIN_HOST.fullmatch(host.lower()):
                findings.append(
                    _finding(
                        "high",
                        "plugin",
                        f"{location}:permissions.network",
                        "insecure_network_permission",
                        "A declared host is not a public, lowercase domain name.",
                        "Declare only fully qualified domain names the plugin needs.",
                    )
                )
            else:
                try:
                    local = ipaddress.ip_address(host).is_private
                except ValueError:
                    local = host.lower() in {"localhost", "::1"}
                if local:
                    findings.append(
                        _finding(
                            "high",
                            "plugin",
                            f"{location}:permissions.network",
                            "insecure_network_permission",
                            "A declared host points at this machine or the local network.",
                            "Remove local hosts from plugin network permissions.",
                        )
                    )
    for key, ceiling in PLUGIN_LIMITS.items():
        # An absent limit uses the loader default; only explicit values are checked.
        if key not in permissions:
            continue
        value = permissions[key]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= ceiling:
            findings.append(
                _finding(
                    "high",
                    "plugin",
                    f"{location}:permissions.{key}",
                    "out_of_range",
                    "A plugin permission is outside its allowed range.",
                    f"Use an integer between 1 and {ceiling}.",
                )
            )
    if permissions.get("contacts_target") is True:
        findings.append(
            _finding(
                "low",
                "plugin",
                f"{location}:permissions.contacts_target",
                "target_contact",
                "The plugin may contact the target of an investigation.",
                "Set contacts_target to false unless it is strictly necessary.",
            )
        )
    if approved_ids is not None:
        plugin_id = raw.get("id")
        if isinstance(plugin_id, str) and plugin_id not in approved_ids:
            findings.append(
                _finding(
                    "info",
                    "plugin",
                    f"{location}:approval",
                    "not_approved",
                    "The plugin has no approved code digest in the workspace database.",
                    "Review the code and approve the plugin in the module manager before use.",
                )
            )
    return findings


def scan_plugin_manifests(
    plugins_dir: Path, *, approved_ids: set[str] | None = None
) -> list[Finding]:
    """Validate manifests of local plugins without importing or running them."""
    findings: list[Finding] = []
    _scan_path(
        plugins_dir,
        source="plugin",
        location="plugins_dir",
        kind="directory",
        findings=findings,
    )
    if not plugins_dir.is_dir():
        return findings
    for folder in sorted(
        (entry for entry in plugins_dir.iterdir() if entry.is_dir()),
        key=lambda entry: entry.name,
    ):
        _scan_path(
            folder,
            source="plugin",
            location=f"plugin:{_safe_name(folder.name)}",
            kind="directory",
            findings=findings,
        )
        manifest = folder / "plugin.json"
        if not manifest.is_file():
            findings.append(
                _finding(
                    "low",
                    "plugin",
                    f"plugin:{_safe_name(folder.name)}",
                    "manifest_missing",
                    "The plugin folder has no plugin.json manifest.",
                    "Add a manifest or remove the folder.",
                )
            )
            continue
        try:
            if manifest.stat().st_size > _MAX_MANIFEST_BYTES:
                findings.append(
                    _finding(
                        "medium",
                        "plugin",
                        f"plugin:{_safe_name(folder.name)}",
                        "oversized_manifest",
                        "The plugin manifest is larger than the loader accepts.",
                        "Reduce plugin.json to at most 2 MiB.",
                    )
                )
                continue
            raw = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            findings.append(
                _finding(
                    "medium",
                    "plugin",
                    f"plugin:{_safe_name(folder.name)}",
                    "invalid_json",
                    "The plugin manifest is not valid JSON.",
                    "Fix the JSON syntax in plugin.json.",
                )
            )
            continue
        findings.extend(_check_plugin_manifest(folder, raw, approved_ids=approved_ids))
    return findings


def validate_workspace(
    *,
    database: Path | str | None = None,
    plugins_dir: Path | str | None = None,
    env_file: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Validate one workspace and return a JSON-serialisable, secret-free report."""
    environment = dict(os.environ if env is None else env)
    database_path = Path(
        database or environment.get("GARBAGE_DATABASE", "") or ".garbage/intelligence.sqlite3"
    )
    plugins_path = Path(
        plugins_dir
        or environment.get("GARBAGE_PLUGINS_DIR", "")
        or database_path.parent / "plugins"
    )
    findings: list[Finding] = []
    findings.extend(scan_database(database_path))
    findings.extend(scan_environment(environment))
    if env_file is not None:
        findings.extend(scan_env_file(Path(env_file)))
    findings.extend(
        scan_plugin_manifests(plugins_path, approved_ids=_approved_plugin_ids(database_path))
    )
    findings.sort(
        key=lambda item: (
            SEVERITY_RANK[item.severity],
            item.source,
            item.location,
            item.check,
        )
    )
    summary = {name: 0 for name in SEVERITIES}
    for finding in findings:
        summary[finding.severity] += 1
    return {
        "database": _safe_text(database_path),
        "plugins_dir": _safe_text(plugins_path),
        "env_file": _safe_text(env_file) if env_file is not None else None,
        "summary": {**summary, "total": len(findings)},
        "findings": [finding.as_dict() for finding in findings],
        "ok": not findings,
    }


def format_report(report: Mapping[str, Any]) -> str:
    """Render the report; all interpolated text comes from sanitised fields."""
    lines = [
        "Workspace configuration validation",
        f"Database: {_safe_text(report.get('database', ''))}",
        f"Plugins:  {_safe_text(report.get('plugins_dir', ''))}",
    ]
    env_file = report.get("env_file")
    if env_file:
        lines.append(f"Env file: {_safe_text(env_file)}")
    summary = report.get("summary", {})
    total = int(summary.get("total", 0))
    if not total:
        lines.append("No configuration findings.")
        return "\n".join(lines)
    counts = ", ".join(
        f"{name}={int(summary.get(name, 0))}" for name in SEVERITIES if summary.get(name)
    )
    lines.append(f"Findings: {total} ({counts})")
    for raw in report.get("findings", []):
        lines.append(
            f"[{_safe_text(raw['severity'])}] {_safe_text(raw['source'])}:"
            f"{_safe_text(raw['location'])} - {_safe_text(raw['message'])}"
        )
        lines.append(f"  Fix: {_safe_text(raw['fix'])}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate local workspace configuration without printing secrets."
    )
    parser.add_argument("--database", type=Path, help="workspace SQLite database")
    parser.add_argument("--plugins-dir", type=Path, help="folder holding local plugins")
    parser.add_argument("--env-file", type=Path, help="optional .env file to inspect")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    parser.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "none"),
        default="medium",
        help="minimum severity that makes the command exit 1 (default: medium)",
    )
    args = parser.parse_args(argv)
    try:
        report = validate_workspace(
            database=args.database,
            plugins_dir=args.plugins_dir,
            env_file=args.env_file,
        )
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"config_validator: {_safe_text(type(exc).__name__)}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_report(report))
    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return int(
        any(
            SEVERITY_RANK[item["severity"]] <= threshold
            for item in report["findings"]
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
