"""Local, bounded viewer for local or exported log files.

Usage: python3 tools/log_viewer.py [LOG ...] [options]

Reads plain-text or JSON-lines logs from local files (or ``-`` for stdin),
filters by minimum level, time window and component, masks credentials before
anything is emitted, and writes text, CSV or JSON to stdout. It is a stdlib-only
tool: no database, no network, no external service and no dependency on the
``garbage_intel`` package. Every string that leaves the process goes through
``mask_secrets()`` first, so a secret never reaches stdout or stderr.
"""

from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Sequence, TextIO

REDACTED = "***"
DEFAULT_MAX_LINES = 200
DEFAULT_MAX_BYTES = 1 << 20  # 1 MiB of output
DEFAULT_MAX_LINE_BYTES = 64 << 10  # 64 KiB per input line
DEFAULT_MAX_FILE_BYTES = 64 << 20  # 64 MiB per file
_CHUNK_SIZE = 64 << 10

# Weights are ordinal severities, not syslog priorities. WARN/FATAL are
# accepted as aliases and normalised to WARNING/CRITICAL when displayed.
LEVEL_WEIGHTS = {
    "TRACE": 10,
    "DEBUG": 20,
    "INFO": 30,
    "NOTICE": 35,
    "WARNING": 40,
    "ERROR": 50,
    "CRITICAL": 60,
}
_LEVEL_ALIASES = {"WARN": "WARNING", "FATAL": "CRITICAL"}
_LEVEL_NAMES = tuple(
    sorted(
        (*LEVEL_WEIGHTS, *_LEVEL_ALIASES),
        key=len,
        reverse=True,
    )
)
FORMATS = ("text", "csv", "json")
_CSV_HEADER = ["timestamp", "level", "component", "message", "source", "line"]

# Credential-shaped phrases. The label and separator are kept so the analyst
# still sees *which* credential failed. These mirror the patterns in
# garbage_intel.redaction; they are duplicated here to keep the tool standalone.
_HEADER_SECRET = re.compile(
    r"([\"']?)\b(authorization|proxy-authorization|auth-key|x-api-key|x-apikey|api-key|apikey|"
    r"hibp-api-key|chave-api-dados)\b([\"']?)(\s*[:=]\s*)(bearer\s+|bot\s+|basic\s+)?([^\s,;&\"'}\]]+)",
    re.IGNORECASE,
)
_FIELD_SECRET = re.compile(
    r"([\"']?)\b(api[_-]?key|apikey|auth[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|token|secret|password|passwd|pwd|cookie)\b([\"']?)"
    r"(\s*[:=]\s*)([\"']?)([^\s,;&\"'}\]]+)",
    re.IGNORECASE,
)
_QUERY_SECRET = re.compile(
    r"([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|secret|password|"
    r"auth[_-]?key|client[_-]?secret|sig|signature)=)([^&#\s\"']+)",
    re.IGNORECASE,
)
_BEARER_TOKEN = re.compile(r"(\bbearer\s+)([A-Za-z0-9._~+/=-]{6,})", re.IGNORECASE)
_CONTROL_CHARS = re.compile(r"[\r\n\t]+")

_TIMESTAMP = (
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)"
)
_LEVEL = r"(?P<level>" + "|".join(_LEVEL_NAMES) + r")"
_STRUCTURED_LINE = re.compile(
    rf"^\s*\[?{_TIMESTAMP}\]?\s+[\[(]?{_LEVEL}[\])]?\s+"
    r"(?:\[(?P<component>[^\]]+)\]|(?P<component_colon>[\w.@/-]+):)\s*"
    r"(?P<message>.*)$",
    re.IGNORECASE,
)
_LEVEL_LINE = re.compile(
    rf"^\s*\[?{_TIMESTAMP}\]?\s+[\[(]?{_LEVEL}[\])]?\s+(?P<message>.*)$",
    re.IGNORECASE,
)
_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIMEZONE_SUFFIX = re.compile(r"([+-])(\d{2})(\d{2})$")

_JSON_TIMESTAMP_KEYS = ("timestamp", "time", "asctime", "@timestamp", "date")
_JSON_LEVEL_KEYS = ("level", "levelname", "severity", "lvl")
_JSON_COMPONENT_KEYS = ("component", "logger", "module", "name")
_JSON_MESSAGE_KEYS = ("message", "msg", "event", "text")


class LogViewerError(Exception):
    """Invalid input or an unreadable log file."""


@dataclass(frozen=True)
class LogRecord:
    """One emitted log entry; all human-readable fields are already masked."""

    timestamp: str | None
    level: str | None
    component: str | None
    message: str
    source: str
    line: int

    def as_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp,
            "level": self.level,
            "component": self.component,
            "message": self.message,
            "source": self.source,
            "line": self.line,
        }


def _url_encode(value: str) -> str:
    """Percent-encode without importing any URL/network module."""
    result = []
    for byte in value.encode("utf-8", "replace"):
        char = chr(byte)
        if char.isascii() and (char.isalnum() or char in "-_.~"):
            result.append(char)
        else:
            result.append(f"%{byte:02X}")
    return "".join(result)


def _variants(secret: str) -> tuple[str, ...]:
    """Spellings a secret can take when a service echoes a request back."""
    if not secret:
        return ()
    values = [secret]
    if len(secret) >= 4:
        values.append(_url_encode(secret))
        double_encoded = _url_encode(values[1])
        if double_encoded != values[1]:
            values.append(double_encoded)
        if len(secret) >= 8:
            values.append(base64.b64encode(secret.encode("utf-8")).decode("ascii"))
    # Longest first: an encoded value must not be partially replaced by a
    # shorter substring that happens to occur inside it.
    return tuple(sorted(set(values), key=len, reverse=True))


def mask_secrets(message: object, *secrets: str) -> str:
    """Return ``message`` as text with credentials replaced by ``***``.

    Explicitly supplied secrets are always removed, even when short. Generic
    credential-shaped headers, fields, query parameters and bearer tokens are
    masked too, so a log line is safe to share even when the secret itself is
    unknown to this process. Control characters are collapsed so an entry
    cannot forge a second log line.
    """
    result = "" if message is None else str(message)
    if not result:
        return result
    for secret in secrets:
        for value in _variants(secret):
            result = result.replace(value, REDACTED)
    result = _HEADER_SECRET.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)}"
        f"{m.group(5) or ''}{REDACTED}",
        result,
    )
    result = _QUERY_SECRET.sub(lambda m: f"{m.group(1)}{REDACTED}", result)
    result = _FIELD_SECRET.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)}{m.group(5)}{REDACTED}",
        result,
    )
    result = _BEARER_TOKEN.sub(lambda m: f"{m.group(1)}{REDACTED}", result)
    result = _CONTROL_CHARS.sub(" ", result)
    return result.strip()


def _normalise_level(value: str | None) -> str | None:
    if not value:
        return None
    level = value.strip().upper()
    return _LEVEL_ALIASES.get(level, level)


def level_weight(value: str | None) -> int | None:
    """Ordinal severity for a level name/alias, or None when unknown."""
    if not value:
        return None
    return LEVEL_WEIGHTS.get(_normalise_level(value) or "")


def _parse_timestamp(value: object) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    if _TIMEZONE_SUFFIX.search(text) and ":" not in text[-6:]:
        text = text[:-5] + text[-5:-2] + ":" + text[-2:]
    try:
        parsed = datetime.fromisoformat(text.replace(",", "."))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_boundary(value: str, *, end: bool = False) -> datetime:
    """Parse a --since/--until boundary; a bare date ends at 23:59:59.999999."""
    text = value.strip()
    parsed = _parse_timestamp(text)
    if parsed is None:
        raise LogViewerError(f"invalid timestamp: {value}")
    if end and _DATE_ONLY.fullmatch(text):
        parsed = parsed.replace(hour=23, minute=59, second=59, microsecond=999999)
    return parsed


def _first_str(data: dict, keys: Sequence[str]) -> str | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value).strip()
    return None


def parse_line(
    line: str,
    *,
    source: str,
    line_number: int,
    secrets: Sequence[str] = (),
) -> LogRecord | None:
    """Parse one line into a masked record; None means a blank line.

    Recognised forms are a JSON object with timestamp/level/component/message
    keys (several aliases), ``TIMESTAMP LEVEL [component] message`` (brackets
    optional around timestamp and level, component in brackets or with a
    trailing colon) and plain unstructured text. Unrecognised lines are kept
    as messages with no timestamp, level or component.
    """
    text = line.strip()
    if not text:
        return None

    timestamp: str | None = None
    level: str | None = None
    component: str | None = None
    message = text

    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            timestamp = _first_str(data, _JSON_TIMESTAMP_KEYS)
            level = _normalise_level(_first_str(data, _JSON_LEVEL_KEYS))
            component = _first_str(data, _JSON_COMPONENT_KEYS)
            message = _first_str(data, _JSON_MESSAGE_KEYS) or json.dumps(
                data, ensure_ascii=False, sort_keys=True
            )

    if timestamp is None and level is None:
        match = _STRUCTURED_LINE.match(text) or _LEVEL_LINE.match(text)
        if match:
            timestamp = match.group("timestamp")
            level = _normalise_level(match.group("level"))
            groups = match.groupdict()
            component = groups.get("component") or groups.get("component_colon")
            message = match.group("message")

    return LogRecord(
        timestamp=mask_secrets(timestamp, *secrets) if timestamp else None,
        level=level,
        component=mask_secrets(component, *secrets) if component else None,
        message=mask_secrets(message, *secrets),
        source=mask_secrets(source, *secrets),
        line=line_number,
    )


def matches(
    record: LogRecord,
    *,
    min_level: int | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    components: Sequence[str] = (),
) -> bool:
    """Return whether a record passes the level, period and component filters."""
    if min_level is not None:
        weight = LEVEL_WEIGHTS.get(record.level or "")
        if weight is None or weight < min_level:
            return False
    if since is not None or until is not None:
        parsed = _parse_timestamp(record.timestamp)
        if parsed is None:
            return False
        if since is not None and parsed < since:
            return False
        if until is not None and parsed > until:
            return False
    if components:
        name = (record.component or "").casefold()
        if not name or not any(part in name for part in components):
            return False
    return True


def _clip_line(text: str, max_line_bytes: int, stats: dict) -> tuple[str, bool]:
    raw = text.rstrip("\r")
    encoded = raw.encode("utf-8", "replace")
    if len(encoded) <= max_line_bytes:
        return raw, False
    stats["lines_clipped"] += 1
    return encoded[:max_line_bytes].decode("utf-8", "ignore"), True


def _iter_lines(
    handle: TextIO,
    *,
    max_file_bytes: int,
    max_line_bytes: int,
    stats: dict,
) -> Iterator[tuple[int, str]]:
    """Stream bounded lines: no single read exceeds the configured limits."""
    consumed = 0
    number = 0
    buffer = ""
    while consumed < max_file_bytes:
        chunk = handle.read(min(_CHUNK_SIZE, max_file_bytes - consumed))
        if not chunk:
            break
        consumed += len(chunk)
        buffer += chunk
        while "\n" in buffer:
            line, buffer = buffer.split("\n", 1)
            number += 1
            yield number, _clip_line(line, max_line_bytes, stats)[0]
        if len(buffer.encode("utf-8", "replace")) > max_line_bytes:
            number += 1
            yield number, _clip_line(buffer, max_line_bytes, stats)[0]
            buffer = ""
    if buffer:
        number += 1
        yield number, _clip_line(buffer, max_line_bytes, stats)[0]
    if consumed >= max_file_bytes and handle.read(1):
        stats["files_clipped"] += 1


def iter_records(
    paths: Sequence[str],
    *,
    secrets: Sequence[str] = (),
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    stats: dict | None = None,
) -> Iterator[LogRecord]:
    """Yield masked records from local files in the given order."""
    stats = stats if stats is not None else {}
    stats.setdefault("lines_read", 0)
    stats.setdefault("lines_clipped", 0)
    stats.setdefault("files_clipped", 0)
    for source in paths:
        if source == "-":
            handle = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
            close = False
        else:
            path = Path(source)
            if not path.is_file():
                raise LogViewerError(f"not a regular file: {source}")
            handle = path.open("r", encoding="utf-8", errors="replace")
            close = True
        try:
            for number, text in _iter_lines(
                handle,
                max_file_bytes=max_file_bytes,
                max_line_bytes=max_line_bytes,
                stats=stats,
            ):
                stats["lines_read"] += 1
                record = parse_line(
                    text, source=source, line_number=number, secrets=secrets
                )
                if record is not None:
                    yield record
        finally:
            if close:
                handle.close()


def format_record(record: LogRecord, fmt: str) -> str:
    """Render one record without a trailing newline."""
    if fmt == "json":
        return json.dumps(record.as_dict(), ensure_ascii=False)
    if fmt == "csv":
        output = io.StringIO(newline="")
        writer = csv.writer(output, lineterminator="")
        writer.writerow(
            [
                record.timestamp or "",
                record.level or "",
                record.component or "",
                record.message,
                record.source,
                record.line,
            ]
        )
        return output.getvalue()
    prefix = f"{record.source}:{record.line}: {record.timestamp or '-'} [{record.level or '-'}]"
    if record.component:
        prefix += f" {record.component}:"
    return f"{prefix} {record.message}"


def render(
    records: Sequence[LogRecord],
    fmt: str,
    *,
    matched: int,
    truncated: bool,
    stats: dict,
) -> str:
    """Assemble the final payload for one output format."""
    if fmt == "json":
        payload = {
            "records": [record.as_dict() for record in records],
            "matched": matched,
            "returned": len(records),
            "truncated": truncated,
            "stats": dict(stats),
        }
        return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    lines = [format_record(record, fmt) for record in records]
    if not lines:
        return ""
    if fmt == "csv":
        lines.insert(0, ",".join(_CSV_HEADER))
    return "\n".join(lines) + "\n"


def view(
    paths: Sequence[str],
    *,
    level: str | None = None,
    since: str | None = None,
    until: str | None = None,
    components: Sequence[str] = (),
    secrets: Sequence[str] = (),
    fmt: str = "text",
    max_lines: int = DEFAULT_MAX_LINES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> str:
    """Filter logs and return a masked, size-bounded output string."""
    if not paths:
        raise LogViewerError("at least one log path is required")
    if fmt not in FORMATS:
        raise LogViewerError(f"unsupported format: {fmt}")
    for name, value in (
        ("max-lines", max_lines),
        ("max-bytes", max_bytes),
        ("max-line-bytes", max_line_bytes),
        ("max-file-bytes", max_file_bytes),
    ):
        if value < 1:
            raise LogViewerError(f"--{name} must be positive")

    min_level = level_weight(level)
    if level and min_level is None:
        raise LogViewerError(f"unknown level: {level}")
    start = parse_boundary(since) if since else None
    end = parse_boundary(until, end=True) if until else None
    component_filters = tuple(part.casefold() for part in components if part)
    secret_tuple = tuple(secret for secret in secrets if secret)
    stats: dict = {"lines_read": 0, "lines_clipped": 0, "files_clipped": 0}

    records: list[LogRecord] = []
    piece_bytes = 0
    # Leave room for the CSV header or the JSON metadata wrapper. The final
    # render loop below still enforces the exact cap.
    if fmt == "csv":
        reserved = len(",".join(_CSV_HEADER)) + 2
    elif fmt == "json":
        reserved = len(
            render([], "json", matched=0, truncated=False, stats=stats).encode(
                "utf-8", "replace"
            )
        ) + 64
    else:
        reserved = 0
    matched = 0
    truncated = False
    for record in iter_records(
        paths,
        secrets=secret_tuple,
        max_line_bytes=max_line_bytes,
        max_file_bytes=max_file_bytes,
        stats=stats,
    ):
        if not matches(
            record,
            min_level=min_level,
            since=start,
            until=end,
            components=component_filters,
        ):
            continue
        matched += 1
        if len(records) >= max_lines:
            truncated = True
            break
        size = len(format_record(record, fmt).encode("utf-8", "replace")) + 1
        if piece_bytes + size + reserved > max_bytes:
            truncated = True
            break
        records.append(record)
        piece_bytes += size

    output = render(records, fmt, matched=matched, truncated=truncated, stats=stats)
    while len(output.encode("utf-8", "replace")) > max_bytes and records:
        records.pop()
        truncated = True
        output = render(records, fmt, matched=matched, truncated=truncated, stats=stats)
    if len(output.encode("utf-8", "replace")) > max_bytes:
        raise LogViewerError("--max-bytes is too small to render any output")
    return output


class _ArgParser(argparse.ArgumentParser):
    """Argparse that raises a masked error instead of echoing raw argv."""

    def __init__(self, *args: object, secrets: Sequence[str] = (), **kwargs: object):
        super().__init__(*args, **kwargs)
        self._secrets = tuple(secrets)

    def error(self, message: str) -> None:
        raise LogViewerError(mask_secrets(message, *self._secrets))


def _secrets_in_argv(argv: Sequence[str]) -> tuple[str, ...]:
    found = []
    for index, arg in enumerate(argv):
        if arg == "--secret" and index + 1 < len(argv):
            found.append(argv[index + 1])
        elif arg.startswith("--secret="):
            found.append(arg.split("=", 1)[1])
    return tuple(found)


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; returns 0 on success and 2 on invalid input."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    secrets = _secrets_in_argv(args_list)
    parser = _ArgParser(
        prog="log_viewer",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        secrets=secrets,
    )
    parser.add_argument("paths", nargs="*", metavar="LOG", help="log file, or - for stdin")
    parser.add_argument("--level", help="minimum severity (TRACE..CRITICAL; WARN/FATAL accepted)")
    parser.add_argument("--since", help="inclusive start of the period (ISO-8601)")
    parser.add_argument("--until", help="inclusive end of the period (ISO-8601)")
    parser.add_argument(
        "--component",
        action="append",
        default=[],
        help="case-insensitive component substring (repeatable, OR semantics)",
    )
    parser.add_argument(
        "--secret",
        action="append",
        default=[],
        help="known secret value to mask (repeatable; never echoed)",
    )
    parser.add_argument("--format", choices=FORMATS, default="text", help="output format")
    parser.add_argument("--max-lines", type=_positive_int, default=DEFAULT_MAX_LINES)
    parser.add_argument("--max-bytes", type=_positive_int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--max-line-bytes", type=_positive_int, default=DEFAULT_MAX_LINE_BYTES)
    parser.add_argument("--max-file-bytes", type=_positive_int, default=DEFAULT_MAX_FILE_BYTES)

    try:
        args = parser.parse_args(args_list)
        output = view(
            args.paths,
            level=args.level,
            since=args.since,
            until=args.until,
            components=args.component,
            secrets=args.secret,
            fmt=args.format,
            max_lines=args.max_lines,
            max_bytes=args.max_bytes,
            max_line_bytes=args.max_line_bytes,
            max_file_bytes=args.max_file_bytes,
        )
    except (LogViewerError, OSError) as exc:
        print(mask_secrets(f"log_viewer: {exc}", *secrets), file=sys.stderr)
        return 2
    if output:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
