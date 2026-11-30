"""Offline readers for Unix-like host artifacts (area 04, G-0154..G-0175).

Every function in this module works on text that the caller already has in
memory. Nothing here opens a file, runs a command, loads a kernel module,
starts a service, resolves a dependency or reaches the network. Labels such as
``/etc/crontab`` are just names for the in-memory blobs supplied by the
caller; they are never used as paths to read.

The parsers are deliberately tolerant: unknown lines become notes instead of
aborting a read, and every result is a JSON-serialisable dict. No account,
person or host is enriched or correlated across systems -- only technical
fields present in the supplied material are reported. Values such as syslog
timestamps are preserved verbatim (an RFC 3164 timestamp has no year, so the
``timestamp`` field stays raw and ``iso`` is ``None``).
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import re
import shlex
import struct
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

__all__ = [
    "AUTH_PROFILES",
    "DEFAULT_SSHD_BASELINE",
    "MAX_EVENTS",
    "MAX_LINES",
    "MAX_NOTES",
    "MAX_SOURCES",
    "parse_auth_log",
    "parse_audit_log",
    "group_audit_by_serial",
    "parse_sudo_log",
    "parse_ssh_auth_log",
    "group_ssh_by_method",
    "analyze_sshd_config",
    "parse_authorized_keys",
    "summarize_authorized_keys",
    "parse_known_hosts",
    "compare_known_hosts",
    "parse_dpkg_log",
    "parse_apt_history",
    "parse_unattended_upgrades",
    "parse_apt_log",
    "parse_dnf_log",
    "parse_rpm_log",
    "parse_pacman_log",
    "parse_pacman_desc",
    "parse_zypper_log",
    "parse_apk_history",
    "parse_pkg_add_log",
    "parse_openbsd_pkg_meta",
    "parse_freebsd_pkg_log",
    "parse_pkg_info",
    "inventory_openrc",
    "inventory_systemd_units",
    "systemd_dependency_graph",
    "describe_calendar",
    "parse_systemd_timers",
    "parse_crontab",
    "parse_anacron",
    "inventory_cron_sources",
    "parse_at_queue",
    "parse_at_log",
    "parse_logrotate_config",
    "associate_logrotate_rules",
]

MAX_LINES = 100_000
MAX_SOURCES = 500
MAX_NOTES = 50
MAX_EVENTS = 100_000
MAX_FIELD_CHARS = 20_000

_KEY_PREFIXES = ("ssh-", "ecdsa-", "sk-", "ssh-dss")
_KNOWN_ARCHS = (
    "x86_64", "amd64", "aarch64", "arm64", "armv7hl", "armv7l", "i686",
    "i386", "noarch", "any", "ppc64le", "s390x", "riscv64",
)

_SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d+)>)?"
    r"(?:(?P<ts>\d{4}-\d{2}-\d{2}[T ]\S+)|"
    r"(?P<ts2>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[A-Za-z0-9_.:/@+-]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
_PROC_RE = re.compile(
    r"^(?P<proc>[A-Za-z0-9_.:/@+-]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
_ASSIGN_RE = re.compile(
    r'([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|(\S*))'
)
_AUDIT_KV_RE = re.compile(
    r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?:"(?P<quoted>(?:[^"\\]|\\.)*)"|(?P<plain>\S+))'
)
_AUDIT_RE = re.compile(
    r"^\s*(?:node=(?P<node>\S+)\s+)?"
    r"(?:type=(?P<typed>\S+)\s+)?"
    r"(?:(?P<type>[A-Z][A-Z0-9_]*)\s+)?"
    r"msg=audit\((?P<sec>\d+)\.(?P<msec>\d+):(?P<serial>\d+)\):\s*"
    r"(?P<fields>.*)$"
)

_AUTH_COMMON = (
    ("ssh", "accepted", r"Accepted (?P<method>\S+) for (?P<account>\S+) from (?P<address>\S+)(?: port (?P<port>\d+))?",),
    ("ssh", "failed", r"Failed (?P<method>\S+) for (?:invalid user )?(?P<account>\S+) from (?P<address>\S+)(?: port (?P<port>\d+))?",),
    ("ssh", "invalid_user", r"Invalid user (?P<account>\S+) from (?P<address>\S+)(?: port (?P<port>\d+))?",),
    ("ssh", "pam_failure", r"pam_unix\(sshd:auth\): authentication failure;.*?\buser=(?P<account>\S+)",),
    ("ssh", "disconnect", r"(?:Disconnected from|Received disconnect from) (?P<address>\S+)",),
    ("sudo", "command", r"(?P<account>[^:]+)\s*:\s*.*?COMMAND=(?P<command>.+)",),
    ("session", "opened", r"pam_unix\([^)]*:session\): session opened for user (?P<account>\S+)",),
    ("session", "closed", r"pam_unix\([^)]*:session\): session closed for user (?P<account>\S+)",),
    ("account", "added", r"new user: name=(?P<account>\S+)",),
    ("account", "removed", r"delete user '?(?P<account>[^'\s]+)'?",),
)

AUTH_PROFILES: dict[str, dict[str, Any]] = {
    "debian": {
        "processes": frozenset(
            {"sshd", "sudo", "su", "useradd", "usermod", "userdel", "groupadd",
             "passwd", "cron", "systemd-logind", "login"}
        ),
        "extra": (
            ("account", "added", r"Adding user `(?P<account>[^']+)' \(\S+\)"),
            ("pam", "failure", r"pam_unix\(su:auth\): authentication failure;.*?\buser=(?P<account>\S+)"),
        ),
    },
    "redhat": {
        "processes": frozenset(
            {"sshd", "sudo", "su", "useradd", "usermod", "userdel", "groupadd",
             "passwd", "crond", "systemd-logind", "login", "unix_chkpwd"}
        ),
        "extra": (
            ("pam", "failure", r"pam_unix\(system-auth:auth\): authentication failure;.*?\buser=(?P<account>\S+)"),
            ("account", "added", r"useradd: user '?(?P<account>[^'\s]+)'? already exists"),
        ),
    },
    "suse": {
        "processes": frozenset(
            {"sshd", "sudo", "su", "useradd", "usermod", "userdel", "groupadd",
             "passwd", "cron", "systemd-logind", "login"}
        ),
        "extra": (
            ("pam", "failure", r"pam_unix\(common-auth:auth\): authentication failure;.*?\buser=(?P<account>\S+)"),
        ),
    },
}

DEFAULT_SSHD_BASELINE = {
    "passwordauthentication": "no",
    "permitemptypasswords": "no",
    "permitrootlogin": "no",
    "x11forwarding": "no",
}

_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_CALENDAR_MACROS = {
    "hourly": "*-*-* *:00:00",
    "daily": "*-*-* 00:00:00",
    "weekly": "Mon *-*-* 00:00:00",
    "monthly": "*-*-01 00:00:00",
    "yearly": "*-01-01 00:00:00",
    "annually": "*-01-01 00:00:00",
}
_CRON_MACROS = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}


# ---------------------------------------------------------------------------
# Shared helpers


def _note(notes: list[str], message: str) -> None:
    if len(notes) < MAX_NOTES:
        notes.append(message)


def _as_text(data: Any, name: str) -> str:
    """Accept in-memory text/bytes only; paths and streams are refused."""
    if isinstance(data, str):
        return data
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data).decode("utf-8", "replace")
    raise TypeError(f"{name} must be text or bytes already in memory")


def _lines(text: str, notes: list[str], *, label: str = "",
           max_lines: int = MAX_LINES) -> list[str]:
    parts = text.splitlines()
    if len(parts) > max_lines:
        _note(notes, f"{label or 'input'}: truncated from {len(parts)} to {max_lines} lines")
        parts = parts[:max_lines]
    return parts


def _sources(sources: Any, notes: list[str] | None = None) -> list[tuple[str, Any]]:
    """Normalise a mapping (or iterable of pairs) of labels -> in-memory blobs.

    Excess sources are truncated with a note instead of raising, as promised by
    ``docs/W3_04A.md`` ("excesses are truncated with a note"); callers pass
    their notes list so the truncation is visible in the result.
    """
    if isinstance(sources, Mapping):
        items = list(sources.items())
    else:
        try:
            items = list(sources)
        except TypeError as exc:
            raise TypeError("sources must be a mapping or an iterable of (label, data) pairs") from exc
        for item in items:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise TypeError("each source must be a (label, data) pair")
    if len(items) > MAX_SOURCES:
        if notes is not None:
            _note(notes, f"truncated sources from {len(items)} to {MAX_SOURCES} entries")
        items = items[:MAX_SOURCES]
    return [(str(label), data) for label, data in items]


def _iso(raw: str | None) -> str | None:
    if not raw:
        return None
    try:
        moment = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_epoch_ms(epoch_ms: int) -> str:
    try:
        moment = datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc)
    except (OverflowError, ValueError, OSError):
        return f"epoch-ms:{epoch_ms}"
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{epoch_ms % 1000:03d}Z"


def _syslog(line: str) -> dict[str, Any]:
    match = _SYSLOG_RE.match(line)
    if match:
        raw = match.group("ts") or match.group("ts2")
        return {
            "timestamp": raw,
            "iso": _iso(raw),
            "host": match.group("host"),
            "process": match.group("proc"),
            "pid": int(match.group("pid")) if match.group("pid") else None,
            "message": match.group("msg"),
        }
    match = _PROC_RE.match(line)
    if match:
        return {
            "timestamp": None, "iso": None, "host": None,
            "process": match.group("proc"), "pid": int(match.group("pid")) if match.group("pid") else None,
            "message": match.group("msg"),
        }
    return {
        "timestamp": None, "iso": None, "host": None,
        "process": None, "pid": None, "message": line,
    }


def _assignments(text: str) -> dict[str, str]:
    return {
        match.group(1): (match.group(2) if match.group(2) is not None else match.group(3))
        for match in _ASSIGN_RE.finditer(text)
    }


def _audit_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for match in _AUDIT_KV_RE.finditer(text):
        value = match.group("quoted")
        if value is None:
            value = match.group("plain")
        fields[match.group("key")] = value.replace('\\"', '"')
    return fields


def _nevra(token: str) -> dict[str, str | None]:
    """Best-effort split of a package NEVRA into name/version/release/arch."""
    token = token.strip().strip('"')
    arch = None
    if ":" in token:
        prefix, suffix = token.rsplit(":", 1)
        if suffix in _KNOWN_ARCHS:
            arch = suffix
            token = prefix
    match = re.search(r"\.(" + "|".join(_KNOWN_ARCHS) + r")$", token)
    if match:
        arch = match.group(1)
        token = token[:match.start()]
    parts = token.rsplit("-", 2)
    if len(parts) == 3:
        name, version, release = parts
    elif len(parts) == 2:
        name, version, release = parts[0], parts[1], None
    else:
        name, version, release = token, None, None
    return {"name": name, "version": version, "release": release, "arch": arch}


def _package_op(action: str, package: str, *, timestamp: str | None = None,
                iso: str | None = None, source: str = "", raw: str = "",
                extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    op: dict[str, Any] = {
        "action": action,
        "package": package,
        "timestamp": timestamp,
        "iso": iso,
        "source": source,
        "raw": raw,
    }
    op.update(_nevra(package))
    if extra:
        op.update(dict(extra))
    return op


def _key_fingerprint(blob: str) -> dict[str, Any] | None:
    try:
        raw = base64.b64decode(blob, validate=True)
    except (ValueError, binascii.Error):
        return None
    if not raw:
        return None
    bits = None
    if len(raw) >= 4:
        try:
            bits = struct.unpack(">I", raw[:4])[0]
        except struct.error:
            bits = None
    return {
        "md5": ":".join(f"{byte:02x}" for byte in hashlib.md5(raw).digest()),
        "sha256": base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("="),
        "bits": bits,
    }


def _host_tokens(raw: str) -> list[str]:
    hosts = []
    for token in raw.split(","):
        token = token.strip()
        if token.startswith("[") and "]" in token:
            token = token[1:].replace("]", "")
        hosts.append(token)
    return hosts


# ---------------------------------------------------------------------------
# G-0154: auth.log / secure with distro profiles


def parse_auth_log(text: str | bytes, *, profile: str = "auto",
                   patterns: Mapping[str, Sequence[str]] | None = None,
                   max_events: int = MAX_EVENTS) -> dict[str, Any]:
    """Parse auth.log/secure text with a per-distribution rule set.

    ``profile`` is one of ``auto``, ``debian``, ``redhat`` or ``suse``.
    ``patterns`` adds rules keyed by category; each rule is a regex whose named
    groups become event fields. Nothing is executed against the host.
    """
    data = _as_text(text, "text")
    notes: list[str] = []
    if profile != "auto" and profile not in AUTH_PROFILES:
        raise ValueError(f"unknown auth profile: {profile}")
    if max_events < 1:
        raise ValueError("max_events must be positive")

    # Fourth element marks operator-supplied rules: they are evaluated even
    # when the process is unknown to the selected distribution profile.
    rules: list[tuple[str, str, re.Pattern[str], bool]] = []
    seen: set[tuple[str, str, str, bool]] = set()
    profiles = tuple(AUTH_PROFILES.values()) if profile == "auto" else (AUTH_PROFILES[profile],)
    choices = [(category, outcome, expression, False) for category, outcome, expression in _AUTH_COMMON]
    for item in profiles:
        choices.extend((category, outcome, expression, False)
                       for category, outcome, expression in item["extra"])
    if patterns is not None:
        if not isinstance(patterns, Mapping):
            raise TypeError("patterns must be a mapping of category -> regex list")
        for category, expressions in patterns.items():
            for expression in expressions:
                choices.append((str(category), "observed", str(expression), True))
    for category, outcome, expression, custom in choices:
        key = (category, outcome, expression, custom)
        if key in seen:
            continue
        seen.add(key)
        try:
            rules.append((category, outcome, re.compile(expression, re.IGNORECASE), custom))
        except re.error as exc:
            _note(notes, f"invalid pattern for {category}: {exc}")

    relevant = set().union(*(item["processes"] for item in profiles))
    events: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        if len(events) >= max_events:
            _note(notes, f"stopped after {max_events} auth events")
            break
        parsed = _syslog(line)
        message = parsed["message"]
        if len(message) > MAX_FIELD_CHARS:
            _note(notes, f"line {number}: message truncated to {MAX_FIELD_CHARS} chars")
            message = message[:MAX_FIELD_CHARS]
        known_process = parsed["process"] is None or parsed["process"] in relevant
        if not known_process and not any(rule[3] for rule in rules):
            continue
        candidate_rules = rules if known_process else [rule for rule in rules if rule[3]]
        category = "other"
        outcome = "unknown"
        fields: dict[str, Any] = {}
        matched = False
        for rule_category, rule_outcome, regex, _custom in candidate_rules:
            match = regex.search(message)
            if match:
                matched = True
                category, outcome = rule_category, rule_outcome
                fields = {key: value for key, value in match.groupdict().items() if value is not None}
                break
        if not known_process:
            if not matched:
                continue
        elif category == "other" and parsed["process"]:
            category = parsed["process"].replace("-", "_")
        event = {
            "timestamp": parsed["timestamp"],
            "iso": parsed["iso"],
            "host": parsed["host"],
            "process": parsed["process"],
            "pid": parsed["pid"],
            "message": message,
            "category": category,
            "outcome": outcome,
            "fields": fields,
            "line": number,
        }
        events.append(event)
    return {"events": events, "profile": profile, "notes": notes}


# ---------------------------------------------------------------------------
# G-0155 / G-0156: auditd records and serial grouping


def parse_audit_log(text: str | bytes, *, max_events: int = MAX_EVENTS) -> dict[str, Any]:
    """Read auditd log lines, keeping the event type and serial verbatim."""
    data = _as_text(text, "text")
    notes: list[str] = []
    records: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        if len(records) >= max_events:
            _note(notes, f"stopped after {max_events} audit records")
            break
        match = _AUDIT_RE.match(line)
        if not match:
            if line.strip():
                _note(notes, f"line {number}: not an audit record")
            continue
        serial_raw = match.group("serial")
        epoch_ms = int(match.group("sec")) * 1000 + int(match.group("msec")[:3].ljust(3, "0"))
        kind = match.group("typed") or match.group("type") or "UNKNOWN"
        records.append({
            "type": kind,
            "serial": int(serial_raw),
            "serial_raw": serial_raw,
            "epoch_ms": epoch_ms,
            "timestamp": _iso_epoch_ms(epoch_ms),
            "node": match.group("node"),
            "fields": _audit_fields(match.group("fields")),
            "raw": line,
            "line": number,
        })
    return {"records": records, "notes": notes}


def group_audit_by_serial(value: Any, *, include_unassigned: bool = False) -> dict[str, Any]:
    """Group audit records that share a serial into one event each."""
    if isinstance(value, Mapping):
        records = value.get("records", [])
    elif isinstance(value, (str, bytes, bytearray, memoryview)):
        records = parse_audit_log(value)["records"]
    else:
        try:
            records = list(value)
        except TypeError as exc:
            raise TypeError("expected audit text, result or iterable of records") from exc
    groups: list[dict[str, Any]] = []
    index: dict[Any, dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, Mapping):
            continue
        serial = record.get("serial")
        if serial is None:
            serial = record.get("serial_raw")
        key = serial if serial is not None else None
        if key is None and not include_unassigned:
            continue
        if key not in index:
            group = {
                "serial": serial,
                "events": [],
                "types": [],
                "nodes": [],
                "first_timestamp": None,
                "last_timestamp": None,
            }
            index[key] = group
            groups.append(group)
        group = index[key]
        group["events"].append(dict(record))
        kind = record.get("type")
        if kind and kind not in group["types"]:
            group["types"].append(kind)
        node = record.get("node")
        if node and node not in group["nodes"]:
            group["nodes"].append(node)
        stamp = record.get("timestamp")
        if stamp:
            if group["first_timestamp"] is None:
                group["first_timestamp"] = stamp
            group["last_timestamp"] = stamp
    return {"groups": groups, "count": len(groups), "notes": []}


# ---------------------------------------------------------------------------
# G-0157: sudo log


_SUDO_SPLIT_RE = re.compile(r"^(?P<account>[^:]+)\s*:\s*(?P<rest>.*)$")
_SUDO_PAM_RE = re.compile(
    r"pam_unix\(sudo:(?P<kind>session|auth)\):\s*session (?P<state>opened|closed) "
    r"for user (?P<target>\S+)(?: by (?P<account>\S+))?",
    re.IGNORECASE,
)


def parse_sudo_log(text: str | bytes, *, source: str = "",
                   max_events: int = MAX_EVENTS) -> dict[str, Any]:
    """Extract sudo commands and session events from collected log text."""
    data = _as_text(text, "text")
    notes: list[str] = []
    events: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        if len(events) >= max_events:
            _note(notes, f"stopped after {max_events} sudo events")
            break
        parsed = _syslog(line)
        if parsed["process"] and "sudo" not in parsed["process"].lower():
            continue
        message = parsed["message"]
        pam = _SUDO_PAM_RE.search(message)
        if pam:
            events.append({
                "timestamp": parsed["timestamp"], "iso": parsed["iso"],
                "host": parsed["host"], "pid": parsed["pid"],
                "account": pam.group("account"),
                "target": pam.group("target"),
                "tty": None, "cwd": None, "command": None,
                "outcome": pam.group("state"), "kind": "session",
                "message": message, "source": source, "line": number,
            })
            continue
        split = _SUDO_SPLIT_RE.match(message)
        if not split:
            if message.strip():
                _note(notes, f"line {number}: unrecognised sudo line")
            continue
        rest = split.group("rest")
        fields = _assignments(rest)
        command_match = re.search(r"\bCOMMAND=(.*)$", rest)
        command = command_match.group(1).strip() if command_match else None
        if not command:
            _note(notes, f"line {number}: no COMMAND field")
            continue
        denied = "not allowed" in rest.lower()
        events.append({
            "timestamp": parsed["timestamp"], "iso": parsed["iso"],
            "host": parsed["host"], "pid": parsed["pid"],
            "account": split.group("account").strip() or None,
            "target": fields.get("USER"),
            "tty": fields.get("TTY"), "cwd": fields.get("PWD"),
            "command": command,
            "outcome": "denied" if denied else "executed",
            "kind": "command",
            "message": message, "source": source, "line": number,
        })
    return {"events": events, "notes": notes}


# ---------------------------------------------------------------------------
# G-0158: SSH authentication log and grouping by method


_SSH_ACCEPT_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<account>\S+) from (?P<address>\S+)(?: port (?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_FAIL_RE = re.compile(
    r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<account>\S+) from (?P<address>\S+)(?: port (?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_INVALID_RE = re.compile(
    r"^Invalid user (?P<account>\S+) from (?P<address>\S+)(?: port (?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_PAM_RE = re.compile(
    r"pam_unix\(sshd:auth\): authentication failure;.*?\buser=(?P<account>\S+)",
    re.IGNORECASE,
)
_SSH_DISCONNECT_RE = re.compile(
    r"^(?:Disconnected from|Received disconnect from) (?P<address>\S+)",
    re.IGNORECASE,
)
_SSH_SESSION_RE = re.compile(
    r"session (?:opened|closed) for user (?P<account>\S+)", re.IGNORECASE,
)


def _normal_method(value: str | None) -> str:
    if not value:
        return "unknown"
    method = value.strip().lower().rstrip(",")
    return method or "unknown"


_REDACTED_ACCOUNT = "<redacted>"


def _redact_account_in_message(message: str, account: str | None) -> str:
    """Remove the parsed account name from the emitted syslog message."""
    if not account:
        return message
    return re.sub(re.escape(account), _REDACTED_ACCOUNT, message)


def group_ssh_by_method(value: Any) -> dict[str, Any]:
    """Aggregate SSH auth events by the method recorded in the log."""
    if isinstance(value, Mapping):
        events = value.get("events", [])
    else:
        try:
            events = list(value)
        except TypeError as exc:
            raise TypeError("expected SSH result or iterable of events") from exc
    by_method: dict[str, dict[str, Any]] = {}
    for event in events:
        if not isinstance(event, Mapping):
            continue
        method = _normal_method(event.get("method"))
        group = by_method.setdefault(method, {
            "method": method, "total": 0, "accepted": 0, "failed": 0,
            "other": 0, "addresses": [],
        })
        group["total"] += 1
        outcome = str(event.get("outcome") or "")
        key = "accepted" if outcome == "accepted" else "failed" if outcome in ("failed", "invalid_user", "pam_failure") else "other"
        group[key] += 1
        address = event.get("address")
        if address and address not in group["addresses"]:
            group["addresses"].append(address)
    return {"by_method": by_method, "methods": list(by_method), "notes": []}


def parse_ssh_auth_log(text: str | bytes, *, source: str = "",
                       max_events: int = MAX_EVENTS) -> dict[str, Any]:
    """Parse OpenSSH auth lines and group them by authentication method."""
    data = _as_text(text, "text")
    notes: list[str] = []
    events: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        if len(events) >= max_events:
            _note(notes, f"stopped after {max_events} SSH events")
            break
        parsed = _syslog(line)
        if parsed["process"] and "sshd" not in parsed["process"].lower():
            continue
        message = parsed["message"]
        outcome = None
        method = None
        account = None
        address = None
        port = None
        match = _SSH_ACCEPT_RE.match(message)
        if match:
            outcome, method = "accepted", match.group("method")
        else:
            match = _SSH_FAIL_RE.match(message)
            if match:
                outcome, method = "failed", match.group("method")
            else:
                match = _SSH_INVALID_RE.match(message)
                if match:
                    outcome, method = "invalid_user", "none"
                else:
                    match = _SSH_PAM_RE.search(message)
                    if match:
                        outcome, method = "pam_failure", "unknown"
                    else:
                        match = _SSH_DISCONNECT_RE.match(message)
                        if match:
                            outcome, method = "disconnect", "unknown"
                        else:
                            match = _SSH_SESSION_RE.search(message)
                            if match:
                                outcome, method = "session", "unknown"
        if match is None:
            continue
        groups = match.groupdict()
        account = groups.get("account")
        address = groups.get("address")
        port = groups.get("port")
        events.append({
            "timestamp": parsed["timestamp"], "iso": parsed["iso"],
            "host": parsed["host"], "pid": parsed["pid"],
            "account": _REDACTED_ACCOUNT if account else None,
            "address": address,
            "port": int(port) if port else None,
            "method": _normal_method(method), "outcome": outcome,
            "message": _redact_account_in_message(message, account),
            "source": source, "line": number,
        })
    grouped = group_ssh_by_method(events)
    return {"events": events, "by_method": grouped["by_method"],
            "methods": grouped["methods"], "notes": notes}


# ---------------------------------------------------------------------------
# G-0159: effective sshd configuration from collected output


def analyze_sshd_config(text: str | bytes, *,
                        baseline: Mapping[str, Any] | None = DEFAULT_SSHD_BASELINE
                        ) -> dict[str, Any]:
    """List effective sshd settings from previously collected ``sshd -T`` output."""
    data = _as_text(text, "text")
    notes: list[str] = []
    settings: dict[str, str] = {}
    match_block = False
    for number, line in enumerate(_lines(data, notes), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.lower().startswith("match "):
            match_block = True
            _note(notes, f"line {number}: Match block; values below may not be global")
            continue
        pieces = stripped.split(None, 1)
        if len(pieces) != 2:
            _note(notes, f"line {number}: unrecognised directive")
            continue
        keyword = pieces[0].lower()
        value = pieces[1].strip()
        if keyword in settings:
            _note(notes, f"line {number}: repeated keyword {keyword}; keeping last value")
        settings[keyword] = value

    findings: list[dict[str, Any]] = []
    for keyword, expected in (baseline or {}).items():
        key = keyword.lower()
        actual = settings.get(key)
        comparison = str(expected).strip().lower()
        if actual is None:
            state = "absent"
        elif actual.strip().lower() == comparison:
            state = "matches"
        else:
            state = "differs"
        findings.append({
            "keyword": key, "expected": str(expected), "actual": actual,
            "state": state, "severity": "review" if state != "matches" else "info",
        })
    return {
        "settings": settings, "findings": findings,
        "match_block": match_block, "notes": notes,
    }


# ---------------------------------------------------------------------------
# G-0160 / G-0161: public SSH keys and known_hosts comparisons


def parse_authorized_keys(text: str | bytes, *, source: str = "",
                          max_keys: int = 1000) -> dict[str, Any]:
    """Read authorized_keys lines, computing fingerprints of public blobs only."""
    data = _as_text(text, "text")
    notes: list[str] = []
    keys: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        if len(keys) >= max_keys:
            _note(notes, f"stopped after {max_keys} keys")
            break
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "PRIVATE KEY" in stripped.upper():
            _note(notes, f"line {number}: private key marker ignored")
            continue
        if len(stripped) > MAX_FIELD_CHARS:
            _note(notes, f"line {number}: key line truncated to {MAX_FIELD_CHARS} chars")
            stripped = stripped[:MAX_FIELD_CHARS]
        try:
            tokens = shlex.split(stripped)
        except ValueError:
            tokens = stripped.split()
            _note(notes, f"line {number}: unbalanced quotes, split on whitespace")
        index = None
        for position, token in enumerate(tokens):
            if token.lower().startswith(_KEY_PREFIXES):
                index = position
                break
        if index is None or index + 1 >= len(tokens):
            _note(notes, f"line {number}: no public key blob")
            continue
        blob = tokens[index + 1]
        fingerprint = _key_fingerprint(blob)
        if fingerprint is None:
            _note(notes, f"line {number}: invalid base64 key blob")
            continue
        keys.append({
            "source": source, "line": number,
            "key_type": tokens[index], "options": list(tokens[:index]),
            "comment": " ".join(tokens[index + 2:]),
            "fingerprint": fingerprint,
        })
    return {"keys": keys, "notes": notes}


def summarize_authorized_keys(sources: Any) -> dict[str, Any]:
    """Deduplicate public keys from several labelled authorized_keys copies."""
    notes: list[str] = []
    by_fingerprint: dict[str, dict[str, Any]] = {}
    total = 0
    for label, data in _sources(sources, notes):
        parsed = parse_authorized_keys(data, source=label)
        notes.extend(parsed["notes"])
        for key in parsed["keys"]:
            total += 1
            digest = key["fingerprint"]["sha256"]
            entry = by_fingerprint.setdefault(digest, {
                "sha256": digest, "md5": key["fingerprint"]["md5"],
                "key_type": key["key_type"], "occurrences": [],
            })
            entry["occurrences"].append({
                "source": key["source"], "line": key["line"],
                "comment": key["comment"], "options": key["options"],
            })
    return {
        "total_keys": total, "unique_keys": len(by_fingerprint),
        "keys": list(by_fingerprint.values()), "notes": notes,
    }


def parse_known_hosts(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Read a known_hosts file into host/key fingerprint entries."""
    data = _as_text(text, "text")
    notes: list[str] = []
    entries: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = stripped.split()
        markers: list[str] = []
        while tokens and tokens[0].startswith("@"):
            markers.append(tokens.pop(0))
        if len(tokens) < 3 or not tokens[1].lower().startswith(_KEY_PREFIXES):
            _note(notes, f"line {number}: not a known_hosts entry")
            continue
        fingerprint = _key_fingerprint(tokens[2])
        if fingerprint is None:
            _note(notes, f"line {number}: invalid key blob")
            continue
        hosts = _host_tokens(tokens[0])
        entries.append({
            "source": source, "line": number, "hosts": hosts,
            "key_type": tokens[1], "fingerprint": fingerprint,
            "markers": markers,
            "hashed": any(host.startswith("|1|") for host in hosts),
        })
    return {"entries": entries, "notes": notes}


def compare_known_hosts(copies: Any) -> dict[str, Any]:
    """Compare labelled known_hosts copies against the first one (baseline)."""
    notes: list[str] = []
    sources = _sources(copies, notes)
    if len(sources) < 2:
        raise ValueError("at least two known_hosts copies are required")
    parsed: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for label, data in sources:
        result = parse_known_hosts(data, source=label)
        notes.extend(result["notes"])
        by_host: dict[str, list[dict[str, Any]]] = {}
        for entry in result["entries"]:
            for host in entry["hosts"]:
                by_host.setdefault(host, []).append(entry)
            if entry["hashed"]:
                _note(notes, f"{label}: salted hostname hashes are opaque labels")
        parsed[label] = by_host

    baseline_label = sources[0][0]
    other_labels = [label for label, _ in sources[1:]]
    hosts: list[dict[str, Any]] = []
    for host in dict.fromkeys(host for by_host in parsed.values() for host in by_host):
        before = {
            (entry["key_type"], entry["fingerprint"]["sha256"])
            for entry in parsed[baseline_label].get(host, [])
        }
        report = {
            "host": host, "baseline": baseline_label,
            "added": [], "removed": [], "changed": [], "unchanged": 0,
            "only_in": [label for label in parsed if host in parsed[label] and label != baseline_label and host not in parsed[baseline_label]],
        }
        for label in other_labels:
            after = {
                (entry["key_type"], entry["fingerprint"]["sha256"])
                for entry in parsed[label].get(host, [])
            }
            added, removed = sorted(after - before), sorted(before - after)
            report["added"].append({"copy": label, "keys": [
                {"key_type": kind, "sha256": digest} for kind, digest in added
            ]})
            report["removed"].append({"copy": label, "keys": [
                {"key_type": kind, "sha256": digest} for kind, digest in removed
            ]})
            report["unchanged"] += len(after & before)
            if before and after and host in parsed[baseline_label] and host in parsed[label]:
                old_kinds = {kind for kind, _ in before}
                new_kinds = {kind for kind, _ in after}
                for kind in sorted(old_kinds & new_kinds):
                    old = [digest for k, digest in before if k == kind]
                    new = [digest for k, digest in after if k == kind]
                    for prior in old:
                        for current in new:
                            if prior != current:
                                report["changed"].append({
                                    "copy": label, "key_type": kind,
                                    "before": prior, "after": current,
                                })
        report["added"] = [item for item in report["added"] if item["keys"]]
        report["removed"] = [item for item in report["removed"] if item["keys"]]
        hosts.append(report)
    return {
        "baseline": baseline_label, "copies": [label for label, _ in sources],
        "hosts": hosts, "notes": notes,
        "summary": {
            "hosts": len(hosts),
            "hosts_with_changes": sum(
                1 for host in hosts if host["added"] or host["removed"] or host["changed"]
            ),
        },
    }


# ---------------------------------------------------------------------------
# G-0162: APT / DPKG / unattended-upgrades logs


def parse_dpkg_log(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse dpkg.log status/install/remove/configure lines."""
    data = _as_text(text, "text")
    notes: list[str] = []
    stamp = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<rest>.+)$")
    operations: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        match = stamp.match(line)
        if not match:
            if line.strip():
                _note(notes, f"line {number}: not a dpkg log line")
            continue
        parts = match.group("rest").split()
        if not parts:
            _note(notes, f"line {number}: empty dpkg entry after the timestamp")
            continue
        if parts[0].lower() == "status":
            if len(parts) < 3:
                _note(notes, f"line {number}: short status line")
                continue
            action, package = parts[1], parts[2]
            version = parts[3] if len(parts) > 3 else None
        else:
            if len(parts) < 2:
                _note(notes, f"line {number}: short dpkg line")
                continue
            action, package = parts[0], parts[1]
            version = next((part for part in reversed(parts[2:]) if part != "<none>"), None)
        operations.append(_package_op(
            action.lower(), package, timestamp=match.group("ts"),
            iso=_iso(match.group("ts")), source=source, raw=line,
            extra={"version_hint": version},
        ))
    return {"operations": operations, "notes": notes}


def _split_apt_list(value: str) -> list[str]:
    """Split a comma-separated apt history field, respecting parentheses."""
    items: list[str] = []
    depth = 0
    current: list[str] = []
    for char in value:
        if char == "(":
            depth += 1
        elif char == ")" and depth:
            depth -= 1
        if char == "," and depth == 0:
            items.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    items.append("".join(current).strip())
    return [item for item in items if item]


def parse_apt_history(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse /var/log/apt/history.log stanzas into package operations."""
    data = _as_text(text, "text")
    notes: list[str] = []
    operations: list[dict[str, Any]] = []
    field = re.compile(r"^(?P<key>Start-Date|End-Date|Commandline|Requested-By|Install|Upgrade|Remove|Purge|Downgrade|Error):\s*(?P<value>.*)$")
    current: dict[str, str] = {}
    actions = ("Install", "Upgrade", "Remove", "Purge", "Downgrade")
    for number, line in enumerate(_lines(data, notes), start=1):
        match = field.match(line)
        if not match:
            if line.strip():
                _note(notes, f"line {number}: outside an apt history field")
            continue
        key, value = match.group("key"), match.group("value").strip()
        if key == "Start-Date":
            current = {"Start-Date": value}
            continue
        if key == "End-Date":
            start = current.get("Start-Date")
            for action in actions:
                for item in _split_apt_list(current.get(action, "")):
                    item = item.strip()
                    if not item:
                        continue
                    package = item.split("(", 1)[0].split("=", 1)[0].strip()
                    version_match = re.search(r"\(([^)]*)\)", item) or re.search(r"=([^,]+)", item)
                    operations.append(_package_op(
                        action.lower(), package, timestamp=start, iso=_iso(start),
                        source=source, raw=item,
                        extra={
                            "version_hint": version_match.group(1).strip() if version_match else None,
                            "commandline": current.get("Commandline"),
                            "requested_by": current.get("Requested-By"),
                        },
                    ))
            current = {}
            continue
        if not current:
            _note(notes, f"line {number}: field before Start-Date")
            continue
        current[key] = value
    if current:
        _note(notes, "unterminated apt history stanza")
    return {"operations": operations, "notes": notes}


def parse_unattended_upgrades(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse unattended-upgrades log messages about package changes."""
    data = _as_text(text, "text")
    notes: list[str] = []
    stamp = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+"
        r"(?P<level>INFO|WARNING|ERROR|DEBUG)\s+(?P<msg>.*)$"
    )
    operations: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        match = stamp.match(line)
        if not match:
            if line.strip():
                _note(notes, f"line {number}: not an unattended-upgrades line")
            continue
        message = match.group("msg")
        action = None
        packages: list[str] = []
        upgrade = re.match(r"^Packages that (?:will be|were) upgraded:\s*(.*)$", message, re.IGNORECASE)
        setup = re.match(r"^Setting up (\S+)(?: \(([^)]+)\))?", message, re.IGNORECASE)
        install = re.match(r"^Install (\S+)(?: \(([^)]+)\))?", message, re.IGNORECASE)
        if upgrade:
            action = "upgrade"
            packages = [item for item in re.split(r"[\s,]+", upgrade.group(1)) if item]
        elif setup:
            action, packages = "configure", [setup.group(1)]
        elif install:
            action, packages = "install", [install.group(1)]
        else:
            continue
        raw_time = match.group("ts").replace(",", ".")
        for package in packages:
            operations.append(_package_op(
                action, package, timestamp=match.group("ts"), iso=_iso(raw_time),
                source=source, raw=line,
                extra={"level": match.group("level")},
            ))
    return {"operations": operations, "notes": notes}


def parse_apt_log(text: str | bytes, *, flavor: str = "auto",
                  source: str = "") -> dict[str, Any]:
    """Dispatch to a dpkg, apt-history or unattended-upgrades parser."""
    data = _as_text(text, "text")
    if flavor == "auto":
        if re.search(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\s+\S+", data, re.MULTILINE):
            flavor = "dpkg"
        elif "Start-Date:" in data:
            flavor = "apt-history"
        elif re.search(r"\b(INFO|WARNING)\s+", data):
            flavor = "unattended"
        else:
            return {"operations": [], "flavor": "auto", "notes": ["flavor not detected"]}
    parsers = {
        "dpkg": parse_dpkg_log,
        "apt-history": parse_apt_history,
        "unattended": parse_unattended_upgrades,
    }
    if flavor not in parsers:
        raise ValueError(f"unknown apt flavor: {flavor}")
    result = parsers[flavor](data, source=source)
    result["flavor"] = flavor
    return result


# ---------------------------------------------------------------------------
# G-0163: DNF / RPM logs


def parse_rpm_log(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse rpm transaction log lines."""
    data = _as_text(text, "text")
    notes: list[str] = []
    pattern = re.compile(
        r"^(?P<action>Installed|Updated|Upgraded|Removed|Erased|Downgraded|Reinstalled):\s+(?P<pkg>\S+)",
        re.IGNORECASE,
    )
    operations: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        parsed = _syslog(line)
        if not parsed["process"] or "rpm" not in parsed["process"].lower():
            continue
        match = pattern.match(parsed["message"])
        if not match:
            _note(notes, f"line {number}: not an rpm operation")
            continue
        operations.append(_package_op(
            match.group("action").lower(), match.group("pkg"),
            timestamp=parsed["timestamp"], iso=parsed["iso"],
            source=source, raw=line,
        ))
    return {"operations": operations, "notes": notes}


def parse_dnf_log(text: str | bytes, *, flavor: str = "auto",
                  source: str = "") -> dict[str, Any]:
    """Parse dnf/yum history lines from collected package-manager logs."""
    data = _as_text(text, "text")
    notes: list[str] = []
    pattern = re.compile(
        r"^(?P<action>Installed|Updated|Upgraded|Removed|Erased|Downgraded|Reinstalled):\s+(?P<pkg>\S+)",
        re.IGNORECASE,
    )
    operations: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        parsed = _syslog(line)
        process = (parsed["process"] or "").lower()
        if process not in ("dnf", "yum", "rpm"):
            if line.strip():
                _note(notes, f"line {number}: not a dnf/rpm operation")
            continue
        if flavor != "auto" and process != flavor:
            continue
        match = pattern.match(parsed["message"])
        if not match:
            _note(notes, f"line {number}: no package operation in line")
            continue
        operations.append(_package_op(
            match.group("action").lower(), match.group("pkg"),
            timestamp=parsed["timestamp"], iso=parsed["iso"],
            source=source, raw=line, extra={"manager": process},
        ))
    if flavor not in ("auto", "dnf", "yum", "rpm"):
        raise ValueError(f"unknown dnf flavor: {flavor}")
    return {"operations": operations, "notes": notes, "flavor": flavor}


# ---------------------------------------------------------------------------
# G-0164: Pacman log and local metadata


def parse_pacman_log(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse pacman.log transaction lines (PACMAN and ALPM actors)."""
    data = _as_text(text, "text")
    notes: list[str] = []
    line_re = re.compile(r"^\[(?P<ts>[^\]]+)\]\s+\[(?P<actor>[^\]]+)\]\s+(?P<msg>.*)$")
    operations: list[dict[str, Any]] = []
    installed = re.compile(r"^(?P<action>installed|reinstalled|removed|downgraded) (?P<pkg>\S+) \((?P<detail>[^)]+)\)", re.IGNORECASE)
    upgraded = re.compile(r"^upgraded (?P<pkg>\S+) \((?P<old>\S+) -> (?P<new>[^)]+)\)", re.IGNORECASE)
    running = re.compile(r"^Running (?P<command>.+)$", re.IGNORECASE)
    for number, line in enumerate(_lines(data, notes), start=1):
        match = line_re.match(line)
        if not match:
            if line.strip():
                _note(notes, f"line {number}: not a pacman log line")
            continue
        message = match.group("msg")
        extra: dict[str, Any] = {"actor": match.group("actor")}
        action = None
        package = None
        version = None
        found = installed.match(message) or upgraded.match(message)
        if found:
            action = found.group("action").lower() if "action" in found.groupdict() else "upgraded"
            package = found.group("pkg")
            version = found.group("detail") if "detail" in found.groupdict() else found.group("new")
            if "old" in found.groupdict():
                extra["previous_version"] = found.group("old")
        else:
            command = running.match(message)
            if command:
                action, package = "command", command.group("command")
            else:
                continue
        operations.append(_package_op(
            action, package, timestamp=match.group("ts"), iso=_iso(match.group("ts")),
            source=source, raw=line, extra=extra,
        ))
        if version and action != "command":
            operations[-1]["version_hint"] = version
    return {"operations": operations, "notes": notes}


def parse_pacman_desc(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse a /var/lib/pacman/local/<pkg>-<ver>/desc metadata file."""
    data = _as_text(text, "text")
    notes: list[str] = []
    key_re = re.compile(r"^%([A-Z]+)%\s*$")
    values: dict[str, list[str]] = {}
    current: str | None = None
    for number, line in enumerate(_lines(data, notes), start=1):
        key = key_re.match(line)
        if key:
            current = key.group(1)
            values.setdefault(current, [])
            continue
        if current is None:
            if line.strip():
                _note(notes, f"line {number}: value before any %KEY%")
            continue
        if line.strip():
            values[current].append(line.strip())
    metadata: dict[str, Any] = {}
    for key, items in values.items():
        metadata[key] = items if len(items) > 1 or key in {"FILES", "DEPENDS", "BACKUP"} else (items[0] if items else None)
    return {"metadata": metadata, "source": source, "notes": notes}


# ---------------------------------------------------------------------------
# G-0165: Zypper history


def parse_zypper_log(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse /var/log/zypp/history pipe-delimited package transactions."""
    data = _as_text(text, "text")
    notes: list[str] = []
    pattern = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s*\|\s*"
        r"(?P<action>[^|]+)\|\s*(?P<pkg>[^|]+)\|\s*(?P<version>[^|]*)\|"
        r"\s*(?P<arch>[^|]*)\|?\s*(?P<rest>.*)$"
    )
    operations: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        match = pattern.match(line)
        if not match:
            if line.strip():
                _note(notes, f"line {number}: not a zypp history entry")
            continue
        rest = match.group("rest").split("|")
        operations.append(_package_op(
            match.group("action").strip().lower(), match.group("pkg").strip(),
            timestamp=match.group("ts"), iso=_iso(match.group("ts")),
            source=source, raw=line,
            extra={
                "version_hint": match.group("version").strip() or None,
                "arch": match.group("arch").strip() or None,
                "repository": rest[0].strip() or None,
                "requested_by": rest[1].strip() or None if len(rest) > 1 else None,
            },
        ))
    return {"operations": operations, "notes": notes}


# ---------------------------------------------------------------------------
# G-0166: Alpine APK history


def parse_apk_history(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse APK history/install output with the recorded change sequence."""
    data = _as_text(text, "text")
    notes: list[str] = []
    history_re = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(?P<sign>[+*\-])\s+(?P<pkg>\S+)"
    )
    install_re = re.compile(
        r"^\(\d+/\d+\)\s+(?:Installing|Upgrading|Removing)\s+(?P<pkg>\S+)\s+\((?P<version>[^)]+)\)",
        re.IGNORECASE,
    )
    operations: list[dict[str, Any]] = []
    sign_actions = {"+": "install", "-": "remove", "*": "upgrade"}
    for number, line in enumerate(_lines(data, notes), start=1):
        match = history_re.match(line) or install_re.match(line)
        if not match:
            continue
        if "sign" in match.groupdict() and match.group("sign"):
            action = sign_actions[match.group("sign")]
        else:
            word = re.search(r"Installing|Upgrading|Removing", line, re.IGNORECASE)
            action = word.group(0).lower().replace("ing", "ed") if word else "changed"
        operations.append(_package_op(
            action, match.group("pkg"), timestamp=match.groupdict().get("ts"),
            iso=_iso(match.groupdict().get("ts")), source=source, raw=line,
            extra={"sequence": len(operations) + 1, "version_hint": match.groupdict().get("version")},
        ))
    return {"operations": operations, "notes": notes}


# ---------------------------------------------------------------------------
# G-0167: OpenBSD pkg_add logs and package metadata


def parse_pkg_add_log(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse pkg_add/pkg_delete lines from preserved BSD system logs."""
    data = _as_text(text, "text")
    notes: list[str] = []
    pattern = re.compile(
        r"(?P<proc>pkg_add|pkg_delete)(?:\[\d+\])?:\s*(?P<msg>.*)$", re.IGNORECASE
    )
    ok_re = re.compile(r"^(?P<pkg>\S+)(?: \((?P<version>[^)]+)\))?:\s*(?P<state>ok|failed|warning)", re.IGNORECASE)
    operations: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        match = pattern.search(line)
        if not match:
            continue
        parsed = _syslog(line)
        detail = ok_re.match(match.group("msg"))
        proc = match.group("proc").lower()
        action = "remove" if proc == "pkg_delete" else "install"
        if detail:
            state = detail.group("state").lower()
            if state == "failed":
                action = "failed"
            package = detail.group("pkg")
            version = detail.group("version")
        else:
            words = match.group("msg").split()
            if not words:
                continue
            package = words[0]
            version = None
            if "delet" in match.group("msg").lower():
                action = "remove"
        operations.append(_package_op(
            action, package, timestamp=parsed["timestamp"], iso=parsed["iso"],
            source=source, raw=line,
            extra={"manager": proc, "version_hint": version, "host": parsed["host"]},
        ))
    return {"operations": operations, "notes": notes}


def parse_openbsd_pkg_meta(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Read an OpenBSD +CONTENTS package metadata file."""
    data = _as_text(text, "text")
    notes: list[str] = []
    metadata: dict[str, Any] = {
        "name": None, "comment": None, "description": [],
        "directories": [], "files": [], "source": source,
    }
    single = {"@name": "name", "@comment": "comment"}
    for number, line in enumerate(_lines(data, notes), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        tokens = stripped.split(None, 1)
        directive = tokens[0].lower()
        value = tokens[1] if len(tokens) > 1 else ""
        if directive in single:
            metadata[single[directive]] = value.strip()
        elif directive == "@dir":
            metadata["directories"].append(value.strip())
        elif directive in ("@pkgdesc", "@descr"):
            metadata["description"].append(value.strip())
        elif directive.startswith("@"):
            continue
        elif not stripped.startswith("#"):
            metadata["files"].append(stripped)
    return {"metadata": metadata, "notes": notes}


# ---------------------------------------------------------------------------
# G-0168: FreeBSD pkg logs and installed-package inventory


_PKG_VERB_RE = re.compile(
    r"\b(?P<verb>installed|deinstalled|removed|upgraded|downgraded|reinstalled|"
    r"installing|deinstalling|downloading)\b", re.IGNORECASE
)


def parse_freebsd_pkg_log(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse pkg(8) messages preserved in FreeBSD logs."""
    data = _as_text(text, "text")
    notes: list[str] = []
    operations: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        if not re.search(r"\bpkg(?:\[\d+\])?:", line, re.IGNORECASE):
            continue
        parsed = _syslog(line)
        verb = _PKG_VERB_RE.search(parsed["message"])
        if not verb:
            continue
        tokens = [token for token in re.split(r"[\s,;]+", parsed["message"]) if token]
        package = None
        for token in tokens:
            if token.lower() == verb.group("verb").lower():
                continue
            if _nevra(token)["version"] or "." in token or "-" in token:
                package = token.strip('"\'')
                if package.lower() in ("pkg", "following", "the"):
                    package = None
                    continue
                break
        if not package:
            _note(notes, f"line {number}: no package token in pkg message")
            continue
        operations.append(_package_op(
            verb.group("verb").lower(), package,
            timestamp=parsed["timestamp"], iso=parsed["iso"], source=source, raw=line,
            extra={"host": parsed["host"]},
        ))
    return {"operations": operations, "notes": notes}


def parse_pkg_info(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse a collected ``pkg info`` list of installed packages."""
    data = _as_text(text, "text")
    notes: list[str] = []
    packages: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # ``pkg info -a`` may print "name-version  description"; only the
        # first token is a package identifier.
        token = stripped.split()[0]
        detail = _nevra(token)
        if not detail["version"]:
            continue
        packages.append({"raw": token, **detail, "source": source, "line": number})
    return {"packages": packages, "notes": notes}


# ---------------------------------------------------------------------------
# G-0169: OpenRC service inventory


def inventory_openrc(sources: Any) -> dict[str, Any]:
    """Inventory OpenRC init scripts, runlevels and conf.d settings from text."""
    notes: list[str] = []
    services: dict[str, dict[str, Any]] = {}
    for label, data in _sources(sources, notes):
        text = _as_text(data, label)
        path = label.replace("\\", "/")
        name = path.rstrip("/").split("/")[-1]
        if "/runlevels/" in path:
            level = path.split("/runlevels/", 1)[1].split("/")[0]
            service = services.setdefault(name, {
                "name": name, "runlevels": [], "enabled": False,
                "config": {}, "description": None, "command": None, "sources": [],
            })
            if level not in service["runlevels"]:
                service["runlevels"].append(level)
            service["enabled"] = True
        elif "/init.d/" in path:
            service = services.setdefault(name, {
                "name": name, "runlevels": [], "enabled": False,
                "config": {}, "description": None, "command": None, "sources": [],
            })
            for key, pattern in (
                ("description", r'^\s*description=["\']?(.*?)["\']?\s*$'),
                ("command", r'^\s*command=["\']?(.*?)["\']?\s*$'),
            ):
                match = re.search(pattern, text, re.MULTILINE)
                if match:
                    service[key] = match.group(1)
        elif "/conf.d/" in path:
            service = services.setdefault(name, {
                "name": name, "runlevels": [], "enabled": False,
                "config": {}, "description": None, "command": None, "sources": [],
            })
            for match in re.finditer(
                r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|(\S+))',
                text, re.MULTILINE,
            ):
                value = next((group for group in match.groups()[1:] if group is not None), "")
                service["config"][match.group(1)] = value
        else:
            _note(notes, f"{label}: not an OpenRC service source")
            continue
        service["sources"].append(label)
    return {"services": list(services.values()), "by_name": services, "notes": notes}


# ---------------------------------------------------------------------------
# G-0170 / G-0171: systemd unit inventory and declared dependencies


def _unit_name(label: str) -> str:
    return label.replace("\\", "/").rstrip("/").split("/")[-1]


def inventory_systemd_units(sources: Any) -> dict[str, Any]:
    """Inventory unit files from collected text; never resolves or starts them."""
    notes: list[str] = []
    units: dict[str, dict[str, Any]] = {}
    for label, data in _sources(sources, notes):
        text = _as_text(data, label)
        name = _unit_name(label)
        if "." not in name:
            _note(notes, f"{label}: not a unit file name")
            continue
        unit = {
            "name": name,
            "type": name.rsplit(".", 1)[1],
            "source": label,
            "sections": {},
            "dependencies": {},
            "wanted_by": [],
            "description": None,
            "exec_start": [],
        }
        section = None
        for number, line in enumerate(_lines(text, notes, label=label), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            header = re.match(r"^\[([^\]]+)\]$", stripped)
            if header:
                section = header.group(1)
                unit["sections"].setdefault(section, {})
                continue
            assignment = re.match(r"^([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*)$", stripped)
            if not assignment:
                _note(notes, f"{label}:{number}: unrecognised unit line")
                continue
            key, value = assignment.group(1), assignment.group(2).strip()
            if section is None:
                _note(notes, f"{label}:{number}: directive outside a section")
                continue
            values = unit["sections"][section].setdefault(key, [])
            values.append(value)
            if key in {"After", "Before", "Requires", "Wants", "Conflicts", "BindsTo", "PartOf", "OnFailure"}:
                unit["dependencies"].setdefault(key, [])
                for target in value.split():
                    if target not in unit["dependencies"][key]:
                        unit["dependencies"][key].append(target)
            elif section == "Install" and key == "WantedBy":
                for target in value.split():
                    if target not in unit["wanted_by"]:
                        unit["wanted_by"].append(target)
            elif section == "Unit" and key == "Description" and unit["description"] is None:
                unit["description"] = value
            elif section == "Service" and key == "ExecStart":
                unit["exec_start"].append(value)
        if name in units:
            _note(notes, f"duplicate unit name {name}; keeping last")
        units[name] = unit
    return {"units": list(units.values()), "by_name": units, "notes": notes}


def systemd_dependency_graph(value: Any, *,
                             kinds: Sequence[str] | None = None) -> dict[str, Any]:
    """Build a read-only graph of declared systemd unit relationships."""
    if isinstance(value, Mapping) and "units" in value:
        units = list(value["units"])
    elif isinstance(value, Mapping):
        units = inventory_systemd_units(value)["units"]
    elif isinstance(value, (str, bytes, bytearray, memoryview)):
        units = inventory_systemd_units([("unit.service", value)])["units"]
    else:
        try:
            candidates = list(value)
        except TypeError as exc:
            raise TypeError("expected unit inventory or unit/source iterable") from exc
        if candidates and all(isinstance(item, Mapping) for item in candidates):
            if all("dependencies" in item for item in candidates):
                units = [dict(item) for item in candidates]
            else:
                units = inventory_systemd_units(candidates)["units"]
        else:
            units = inventory_systemd_units(candidates)["units"]

    allowed = set(kinds or ("After", "Before", "Requires", "Wants", "Conflicts", "BindsTo", "PartOf", "OnFailure"))
    edges: list[dict[str, Any]] = []
    nodes: list[str] = []
    for unit in units:
        name = unit.get("name")
        if not name:
            continue
        if name not in nodes:
            nodes.append(name)
        for kind, targets in (unit.get("dependencies") or {}).items():
            if kind not in allowed:
                continue
            for target in targets:
                if target not in nodes:
                    nodes.append(target)
                edges.append({
                    "declared_by": name, "kind": kind, "target": target,
                    "order": "before" if kind == "Before" else "after" if kind == "After" else None,
                })
    present = {unit.get("name") for unit in units}
    missing = sorted({edge["target"] for edge in edges if edge["target"] not in present})
    adjacency: dict[str, list[str]] = {name: [] for name in nodes}
    for edge in edges:
        if edge["kind"] in ("Requires", "Wants", "BindsTo", "PartOf", "OnFailure", "After"):
            adjacency[edge["declared_by"]].append(edge["target"])
    cycles: list[list[str]] = []
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for neighbour in adjacency.get(node, []):
            if state.get(neighbour, 0) == 0:
                visit(neighbour)
            elif state.get(neighbour) == 1 and neighbour in stack:
                cycle = stack[stack.index(neighbour):] + [neighbour]
                if cycle not in cycles:
                    cycles.append(cycle)
        stack.pop()
        state[node] = 2

    for node in nodes:
        if state.get(node, 0) == 0:
            visit(node)
    declaration_note = "declarations only; no unit was queried or started"
    return {
        "nodes": nodes, "edges": edges, "missing": missing,
        "cycles": cycles, "note": declaration_note,
        "notes": [declaration_note],
    }


# ---------------------------------------------------------------------------
# G-0172: systemd timers and calendars


def describe_calendar(expression: str) -> dict[str, Any]:
    """Tokenise an OnCalendar expression without computing a next run."""
    raw = str(expression).strip()
    expanded = _CALENDAR_MACROS.get(raw.lower(), raw)
    tokens = expanded.split()
    result: dict[str, Any] = {
        "raw": raw, "expanded": expanded, "weekdays": [],
        "date": None, "time": None, "alias": raw.lower() if raw.lower() in _CALENDAR_MACROS else None,
    }
    for token in tokens:
        if re.match(r"^\d{1,2}:\d{2}", token):
            result["time"] = token
        elif re.match(r"^\d{4}-\d{2}-\d{2}", token) or re.match(r"^\*-\*-\*", token) or re.match(r"^\*-", token):
            result["date"] = token
        else:
            for part in token.split(","):
                if ".." in part:
                    start, end = part.split("..", 1)
                    try:
                        first, last = _WEEKDAYS.index(start), _WEEKDAYS.index(end)
                    except ValueError:
                        continue
                    result["weekdays"].extend(
                        _WEEKDAYS[first:last + 1] if first <= last else [start, end]
                    )
                else:
                    for name in _WEEKDAYS:
                        if name.lower() == part.lower():
                            result["weekdays"].append(name)
                            break
    result["weekdays"] = list(dict.fromkeys(result["weekdays"]))
    result["notes"] = ["expression tokenised only; the next run time is not computed"]
    return result


def parse_systemd_timers(sources: Any) -> dict[str, Any]:
    """List systemd timers, their calendars and declared target units."""
    inventory = inventory_systemd_units(sources)
    notes = list(inventory["notes"])
    timers: list[dict[str, Any]] = []
    for unit in inventory["units"]:
        if not unit["name"].endswith(".timer"):
            continue
        section = unit["sections"].get("Timer", {})
        schedules = [
            describe_calendar(expr) for expr in section.get("OnCalendar", [])
        ]
        first = lambda key: section.get(key, [None])[0]
        target = first("Unit")
        timers.append({
            "name": unit["name"], "source": unit["source"],
            "description": unit["description"],
            "unit": target or unit["name"][:-6] + ".service",
            "schedules": schedules,
            "on_boot_sec": first("OnBootSec"),
            "on_startup_sec": first("OnStartupSec"),
            "on_unit_active_sec": first("OnUnitActiveSec"),
            "on_unit_inactive_sec": first("OnUnitInactiveSec"),
            "on_active_sec": first("OnActiveSec"),
            "persistent": first("Persistent"),
            "accuracy_sec": first("AccuracySec"),
            "randomized_delay_sec": first("RandomizedDelaySec"),
            "wanted_by": list(unit["wanted_by"]),
        })
        if not schedules and not any(
            first(key) for key in ("OnBootSec", "OnStartupSec", "OnActiveSec", "OnUnitActiveSec", "OnUnitInactiveSec")
        ):
            _note(notes, f"{unit['source']}: timer has no schedule directive")
    return {"timers": timers, "notes": notes}


# ---------------------------------------------------------------------------
# G-0173: cron and anacron


def _cron_scope(source: str, scope: str) -> str:
    if scope != "auto":
        return scope
    path = source.replace("\\", "/")
    return "system" if path.startswith("/etc/") or "/cron.d/" in path else "user"


def parse_crontab(text: str | bytes, *, source: str = "",
                  scope: str = "auto") -> dict[str, Any]:
    """Parse cron lines, recording source and system/user scope."""
    data = _as_text(text, "text")
    notes: list[str] = []
    jobs: list[dict[str, Any]] = []
    environment: list[dict[str, str]] = []
    resolved_scope = _cron_scope(source, scope)
    for number, line in enumerate(_lines(data, notes), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        env = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", stripped)
        if env:
            environment.append({"source": source, "name": env.group(1), "value": env.group(2), "line": number})
            continue
        tokens = stripped.split()
        if not tokens:
            continue
        schedule = tokens[0]
        fields = _CRON_MACROS.get(schedule.lower())
        if fields is not None:
            command_tokens = tokens[1:]
            if not command_tokens:
                _note(notes, f"line {number}: macro without command")
                continue
        else:
            if len(tokens) < 6:
                _note(notes, f"line {number}: too few cron fields")
                continue
            fields = " ".join(tokens[:5])
            command_tokens = tokens[5:]
        parts = fields.split()
        if len(parts) != 5:
            _note(notes, f"line {number}: schedule does not have five fields")
            continue
        account = None
        command = " ".join(command_tokens).strip()
        if len(command_tokens) > 1 and resolved_scope == "system":
            candidate = command_tokens[0]
            if re.match(r"^[A-Za-z0-9_.-]+$", candidate) and not candidate.startswith("/"):
                account = candidate
                command = " ".join(command_tokens[1:]).strip()
        jobs.append({
            "schedule": fields, "minute": parts[0], "hour": parts[1],
            "day_of_month": parts[2], "month": parts[3], "day_of_week": parts[4],
            "command": command, "user": account, "source": source,
            "scope": resolved_scope, "line": number,
        })
    return {"jobs": jobs, "environment": environment, "notes": notes}


def parse_anacron(text: str | bytes, *, source: str = "",
                  scope: str = "system") -> dict[str, Any]:
    """Parse /etc/anacrontab period/delay/identifier/command lines."""
    data = _as_text(text, "text")
    notes: list[str] = []
    jobs: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        env = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", stripped)
        if env:
            continue
        tokens = stripped.split(None, 3)
        if len(tokens) != 4:
            _note(notes, f"line {number}: not a four-field anacron entry")
            continue
        period, delay, identifier, command = tokens
        try:
            delay_minutes = int(delay)
        except ValueError:
            _note(notes, f"line {number}: invalid anacron delay")
            delay_minutes = None
        jobs.append({
            "period": period, "delay_minutes": delay_minutes,
            "identifier": identifier, "command": command,
            "source": source, "scope": scope, "line": number,
        })
    return {"jobs": jobs, "notes": notes}


def inventory_cron_sources(sources: Any) -> dict[str, Any]:
    """Inventory cron/anacron jobs from labelled in-memory source files."""
    notes: list[str] = []
    jobs: list[dict[str, Any]] = []
    environment: list[dict[str, Any]] = []
    for label, data in _sources(sources, notes):
        text = _as_text(data, label)
        if "anacrontab" in label.lower():
            parsed = parse_anacron(text, source=label)
        else:
            parsed = parse_crontab(text, source=label)
        jobs.extend(parsed["jobs"])
        environment.extend(parsed.get("environment", []))
        notes.extend(parsed["notes"])
    return {"jobs": jobs, "environment": environment, "notes": notes}


# ---------------------------------------------------------------------------
# G-0174: at queue and preserved at logs


_MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1
)}


def parse_at_queue(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse ``atq`` output; scheduling is reported, never acted upon."""
    data = _as_text(text, "text")
    notes: list[str] = []
    pattern = re.compile(
        r"^(?P<id>\d+)\s+(?P<dow>[A-Z][a-z]{2})\s+(?P<mon>[A-Z][a-z]{2})\s+"
        r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<year>\d{4})\s+"
        r"(?P<queue>\S)\s+(?P<account>\S+)"
    )
    jobs: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        match = pattern.match(line)
        if not match:
            if line.strip():
                _note(notes, f"line {number}: not an atq entry")
            continue
        stamp = None
        try:
            moment = datetime(
                int(match.group("year")), _MONTHS[match.group("mon")], int(match.group("day")),
                *[int(part) for part in match.group("time").split(":")], tzinfo=timezone.utc,
            )
            stamp = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, KeyError):
            _note(notes, f"line {number}: invalid atq timestamp")
        jobs.append({
            "job_id": int(match.group("id")), "scheduled": stamp,
            "raw_schedule": " ".join(match.group(name) for name in ("dow", "mon", "day", "time", "year")),
            "queue": match.group("queue"), "account": match.group("account"),
            "source": source, "line": number,
        })
    return {"jobs": jobs, "notes": notes}


def parse_at_log(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse preserved at/atd log lines mentioning queued jobs."""
    data = _as_text(text, "text")
    notes: list[str] = []
    pattern = re.compile(
        r"(?P<proc>at|atd)(?:\[\d+\])?:\s*(?P<msg>.*)$", re.IGNORECASE
    )
    state_re = re.compile(
        r"\b(?P<state>completed|failed|started|removed|cannot run|warning)\b", re.IGNORECASE
    )
    events: list[dict[str, Any]] = []
    for number, line in enumerate(_lines(data, notes), start=1):
        match = pattern.search(line)
        if not match:
            continue
        parsed = _syslog(line)
        state = state_re.search(match.group("msg"))
        job = re.search(r"\bjob\s+(?P<id>\d+)", match.group("msg"), re.IGNORECASE)
        events.append({
            "timestamp": parsed["timestamp"], "iso": parsed["iso"],
            "host": parsed["host"], "process": match.group("proc").lower(),
            "job_id": int(job.group("id")) if job else None,
            "state": state.group("state").lower() if state else None,
            "message": match.group("msg"), "source": source, "line": number,
        })
    return {"events": events, "notes": notes}


# ---------------------------------------------------------------------------
# G-0175: logrotate configuration and log-file association


_LOGROTATE_FLAGS = frozenset({
    "daily", "weekly", "monthly", "yearly", "compress", "nocompress",
    "delaycompress", "nodelaycompress", "missingok", "notifempty", "ifempty",
    "copytruncate", "nocopytruncate", "dateext", "nodateext", "sharedscripts",
    "nosharedscripts", "create", "nocreate", "su", "rotate", "maxage", "size",
    "olddir", "postrotate", "prerotate", "firstaction", "lastaction", "endscript",
    "tabooext", "include", "errors", "mail", "nomail", "extension", "start",
    "compresscmd", "uncompresscmd", "compressext", "compressoptions",
})


def parse_logrotate_config(text: str | bytes, *, source: str = "") -> dict[str, Any]:
    """Parse logrotate declarations from collected configuration text."""
    data = _as_text(text, "text")
    notes: list[str] = []
    rules: list[dict[str, Any]] = []
    includes: list[str] = []
    globals_: dict[str, Any] = {}
    pending: list[str] = []
    current: dict[str, Any] | None = None
    in_script = False
    include_next = False

    def append_directive(target: dict[str, Any], tokens: list[str]) -> None:
        index = 0
        while index < len(tokens):
            key = tokens[index]
            if key not in _LOGROTATE_FLAGS:
                _note(notes, f"unknown logrotate directive: {key}")
                index += 1
                continue
            values: list[str] = []
            index += 1
            while index < len(tokens) and tokens[index] not in _LOGROTATE_FLAGS:
                values.append(tokens[index])
                index += 1
            if values:
                target[key] = values if len(values) > 1 else values[0]
            else:
                target[key] = True

    for number, line_no in enumerate(_lines(data, notes), start=1):
        try:
            tokens = shlex.split(line_no, comments=True)
        except ValueError:
            _note(notes, f"line {number}: unbalanced quotes")
            tokens = line_no.split("#", 1)[0].split()
        if current is None and tokens and tokens[0] in _LOGROTATE_FLAGS and tokens[0] != "include":
            append_directive(globals_, tokens)
            continue
        for token in tokens:
            if in_script:
                if token == "endscript":
                    in_script = False
                continue
            if current is not None and token in ("postrotate", "prerotate", "firstaction", "lastaction"):
                in_script = True
                continue
            if token == "{":
                if current is not None:
                    _note(notes, f"line {number}: nested block ignored")
                    continue
                patterns = list(pending)
                pending = []
                if not patterns:
                    _note(notes, f"line {number}: block without log patterns")
                current = {
                    "source": source, "line": number,
                    "patterns": patterns, "directives": {}, "tokens": [],
                }
                rules.append(current)
                continue
            if token == "}":
                if current is None:
                    _note(notes, f"line {number}: unmatched closing brace")
                else:
                    append_directive(current["directives"], current.pop("tokens"))
                    current = None
                continue
            if current is None:
                if include_next:
                    includes.append(token)
                    include_next = False
                    continue
                if token == "include":
                    include_next = True
                    continue
                pending.append(token)
            else:
                current["tokens"].append(token)
    if current is not None:
        append_directive(current["directives"], current.pop("tokens"))
        _note(notes, "unterminated logrotate block")
    if pending:
        _note(notes, "log patterns without a block were ignored")
    for rule in rules:
        rule["effective_directives"] = {**globals_, **rule["directives"]}
    return {
        "rules": rules, "includes": includes, "globals": globals_,
        "notes": notes,
    }


def _normalize_log_path(path: str) -> str:
    value = path.strip()
    for suffix in (".gz", ".xz", ".bz2", ".zst", ".zip", ".old"):
        if value.endswith(suffix):
            value = value[:-len(suffix)]
            break
    value = re.sub(r"\.\d{4}-\d{2}-\d{2}(?:\.\d+)?$", "", value)
    value = re.sub(r"\.\d{8}$", "", value)
    value = re.sub(r"\.\d+$", "", value)
    return value


def associate_logrotate_rules(configs: Any, log_paths: Iterable[str]) -> dict[str, Any]:
    """Match logical log paths against parsed logrotate patterns."""
    notes: list[str] = []
    rules: list[dict[str, Any]] = []
    for label, data in _sources(configs, notes):
        parsed = parse_logrotate_config(data, source=label)
        notes.extend(parsed["notes"])
        rules.extend(parsed["rules"])
    associations: list[dict[str, Any]] = []
    unmatched: list[str] = []
    for raw_path in log_paths:
        path = str(raw_path)
        normalized = _normalize_log_path(path)
        matches = []
        for rule in rules:
            for pattern in rule["patterns"]:
                if fnmatch.fnmatchcase(normalized, pattern):
                    matches.append({
                        "source": rule["source"], "patterns": rule["patterns"],
                        "directives": rule["effective_directives"],
                        "matched_by": pattern,
                    })
                    break
                if pattern.endswith("/") and normalized.startswith(pattern):
                    matches.append({
                        "source": rule["source"], "patterns": rule["patterns"],
                        "directives": rule["effective_directives"],
                        "matched_by": pattern,
                    })
                    break
        if not matches:
            unmatched.append(path)
        associations.append({
            "path": path, "normalized": normalized, "rules": matches,
            "ambiguous": len(matches) > 1,
        })
    signatures: dict[tuple[str, ...], list[str]] = {}
    for rule in rules:
        signatures.setdefault(tuple(rule["patterns"]), []).append(rule["source"])
    duplicates = [
        {"patterns": list(patterns), "sources": sources}
        for patterns, sources in signatures.items() if len(sources) > 1
    ]
    return {
        "associations": associations, "unmatched": unmatched,
        "duplicate_rules": duplicates, "rules": len(rules), "notes": notes,
    }
