"""Offline baseline/change tracking for a series (``acompanhar``).

This module closes the "watch" verb of the series domain. It is deliberately
manual and local:

* every run is triggered by a caller, with an explicit operator-supplied
  ``state_path`` and an optional explicit ``now``;
* the watch state is persisted atomically (temp file + ``os.replace``) and
  only to that explicit path;
* consecutive runs are compared by series identity and by a stable digest of
  the canonical events, so a run is ``baseline``, ``unchanged`` or ``changed``;
* history is capped at :data:`MAX_HISTORY` runs and a diff at
  :data:`MAX_DIFF_ITEMS` series ids;
* cadence follows the same fixed-slot rule as ``garbage_intel.monitoring``:
  after missed slots there is exactly one catch-up, never a burst.

There is no import of ``net``, no webhook, no background thread, no scheduler,
no database and no execution of caller data. Cadence is *reimplemented* here as
a pure function rather than imported from ``monitoring`` precisely because that
module imports the network and threading stacks. Standard library only.

The shared series contract (``coerce_events``, ``series_id``, ``ValidationError``,
``SeriesLimitError`` and ``Result``) is reused when ``series_common`` is on
disk; local equivalents keep this module importable and testable on its own.
``series_catalog.inventory_series`` supplies series ids and
``series_integrity.seal_series`` an optional extra head digest when available;
local fallbacks mirror their behaviour otherwise.

Caller data is never mutated. No people, username or e-mail fields are read or
stored in the watch state. See ``docs/SERIES_WATCH.md``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# --- shared contract, with standalone fallbacks -------------------------------

try:  # Prefer the shared primitives when they are on disk.
    from .series_common import (  # type: ignore
        MAX_DIFF as MAX_DIFF_ITEMS,
        MAX_EVENTS,
        MAX_HISTORY,
        MAX_INDEX_BYTES,
        MAX_SERIES,
        MAX_TEXT,
        Result,
        SeriesLimitError,
        ValidationError,
        coerce_events,
        series_id,
    )
except Exception:  # pragma: no cover - used until series_common is integrated

    MAX_EVENTS = 20_000
    MAX_SERIES = 500
    MAX_TEXT = 100_000
    MAX_INDEX_BYTES = 10_485_760
    MAX_HISTORY = 50
    MAX_DIFF_ITEMS = 500

    class ValidationError(ValueError):  # type: ignore[no-redef]
        """A bad argument, unsupported field or untrusted watch state."""

    class SeriesLimitError(ValueError):  # type: ignore[no-redef]
        """A configured bound would be exceeded (``kind/value/limit``)."""

        def __init__(self, kind: str, value: int, limit: int) -> None:
            self.kind = kind
            self.value = value
            self.limit = limit
            super().__init__(f"{kind} limit exceeded: {value} > {limit}")

    def coerce_events(events: Any) -> list[dict[str, Any]]:  # type: ignore[misc]
        """Local equivalent of the shared canonicalisation primitive."""
        if isinstance(events, (bytes, bytearray, memoryview)):
            events = bytes(events).decode("utf-8")
        if isinstance(events, str):
            try:
                events = json.loads(events)
            except (TypeError, ValueError) as exc:
                raise ValidationError("events JSON text is malformed") from exc
        if isinstance(events, Mapping) and "events" in events:
            events = events["events"]
        if not isinstance(events, (list, tuple)):
            raise TypeError("events must be a list, an events mapping, JSON text or bytes")
        if len(events) > MAX_EVENTS:
            events = events[:MAX_EVENTS]
        records: list[dict[str, Any]] = []
        for item in events:
            if isinstance(item, Mapping):
                records.append(_canonical_record(item))
            elif isinstance(item, (str, bytes, bytearray, memoryview)):
                try:
                    decoded = _decode_text(item)
                    parsed = json.loads(decoded)
                except (TypeError, ValueError):
                    continue  # malformed content is skipped, not executed
                if isinstance(parsed, Mapping):
                    records.append(_canonical_record(parsed))
        return records

    def series_id(events: Any) -> str:  # type: ignore[misc]
        """Local stable SHA-256 over canonical events (order independent)."""
        return _digest(events)

    class Result:  # type: ignore[no-redef]
        """Local equivalent of the shared result contract."""

        def __init__(
            self,
            valid: bool = True,
            issues: list[str] | None = None,
            notes: list[str] | None = None,
            totals: dict[str, Any] | None = None,
        ) -> None:
            self.valid = bool(valid)
            self.issues = list(issues or [])
            self.notes = list(notes or [])
            self.totals = dict(totals or {})

        def as_dict(self) -> dict[str, Any]:
            return {
                "valid": self.valid,
                "issues": list(self.issues),
                "notes": list(self.notes),
                "totals": dict(self.totals),
            }


try:  # Optional peer modules; never required for import or testing.
    from .series_catalog import inventory_series as _inventory_series  # type: ignore
except Exception:  # pragma: no cover
    _inventory_series = None  # type: ignore[assignment]

try:
    from .series_integrity import seal_series as _seal_series  # type: ignore
except Exception:  # pragma: no cover
    _seal_series = None  # type: ignore[assignment]


__all__ = [
    "FORMAT_VERSION",
    "STATE_FORMAT",
    "RESULT_FORMAT",
    "DUE_FORMAT",
    "MAX_HISTORY",
    "MAX_DIFF",
    "MAX_DIFF_ITEMS",
    "MAX_DUE_WATCHES",
    "MIN_INTERVAL_MINUTES",
    "MAX_INTERVAL_MINUTES",
    "DEFAULT_INTERVAL_MINUTES",
    "VALIDATION_ERROR_CODES",
    "ValidationError",
    "SeriesLimitError",
    "Result",
    "WatchResult",
    "next_slot_at",
    "watch_series",
    "due_series_watches",
    "read_watch_state",
    "write_watch_state",
]

FORMAT_VERSION = 1
STATE_FORMAT = "series-watch-state"
RESULT_FORMAT = "series-watch"
DUE_FORMAT = "series-watch-due"

# Hard caps. History and diff bounds come from the shared contract (or the
# local fallbacks above) and are capped even if a caller asks for more.
MAX_DIFF = MAX_DIFF_ITEMS  # alias matching series_common.MAX_DIFF
MAX_DUE_WATCHES = 50
MIN_INTERVAL_MINUTES = 15
MAX_INTERVAL_MINUTES = 30 * 24 * 60
DEFAULT_INTERVAL_MINUTES = 60
MAX_NAME_CHARS = 200
MAX_NOTE_CHARS = 400

VALIDATION_ERROR_CODES = (
    "BASELINE_RECORDED",
    "NO_CHANGE_OBSERVED",
    "SERIES_CHANGED",
    "CATCH_UP_DUE",
    "OUTPUT_BOUNDED",
    "UNTRUSTED_STATE_SKIPPED",
)

_JSON_SEPARATORS = (",", ":")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


# --- result -------------------------------------------------------------------


class WatchResult(dict):
    """A JSON-ready result with both mapping and attribute access.

    It is a ``dict`` subclass, so API and CLI callers may serialise it directly
    or take :meth:`as_dict`; attribute access is provided for readability. The
    shared contract's ``valid`` / ``issues`` / ``notes`` / ``totals`` fields are
    always present.
    """

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def as_dict(self) -> dict[str, Any]:
        """Return a fresh shallow copy; nested lists are copied too."""
        payload = dict(self)
        for key in ("issues", "notes", "added", "removed", "series_ids", "history", "due", "skipped"):
            if isinstance(payload.get(key), list):
                payload[key] = list(payload[key])
        return payload


# --- pure canonicalisation helpers -------------------------------------------


def _decode_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8")
    raise TypeError("text value must be str or bytes")


def _canonical_value(value: Any) -> Any:
    """Copy a value into a JSON-safe, order-independent structure."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, Mapping):
        return {str(key): _canonical_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(
            (_canonical_value(item) for item in value),
            key=lambda item: json.dumps(item, sort_keys=True, ensure_ascii=False, default=str),
        )
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _canonical_record(record: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key): _canonical_value(item) for key, item in record.items()}


def _digest(value: Any) -> str:
    """Strict SHA-256 over canonical JSON; used for heads and state seals."""
    payload = json.dumps(
        _canonical_value(value),
        sort_keys=True,
        ensure_ascii=False,
        separators=_JSON_SEPARATORS,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _clean_text(value: Any, limit: int = MAX_NOTE_CHARS) -> str:
    if not isinstance(value, str):
        raise TypeError("text value must be a string")
    return _CONTROL_RE.sub(" ", value)[:limit].strip()


# --- cadence (pure equivalent of monitoring.next_slot_at) ---------------------

def _parse_moment(value: Any) -> datetime:
    """Parse an explicit ``now`` (datetime or ISO-8601 string) as UTC."""
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and _ISO_RE.match(value):
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValidationError("now must be a datetime or an ISO-8601 UTC string")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _parse_stored(value: Any) -> datetime | None:
    """Tolerant parse of a stored slot; unusable anchors restart the cadence."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _interval(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("interval_minutes must be an integer")
    if value < MIN_INTERVAL_MINUTES or value > MAX_INTERVAL_MINUTES:
        raise ValidationError(
            f"interval_minutes must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES}"
        )
    return value


def _bounded(name: str, value: Any, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < low or value > high:
        raise ValidationError(f"{name} must be between {low} and {high}")
    return value


def _cap(name: str, value: Any, high: int, *, allow_zero: bool = False) -> int:
    """Validate a caller bound and clamp anything above the hard cap."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < (0 if allow_zero else 1):
        raise ValidationError(f"{name} must be positive")
    return min(value, high)


def next_slot_at(previous: Any, interval_minutes: int, now: Any = None) -> str:
    """First future slot on a fixed cadence anchored at ``previous`` (UTC).

    The anchor is the slot that was due, not the moment a run finished, so
    schedules never drift. When several slots were missed the schedule jumps
    to the next future slot: one catch-up run, not a burst replaying every
    missed interval. An unparseable anchor restarts the cadence at ``now``.
    This mirrors ``garbage_intel.monitoring.next_slot_at`` without importing
    that module (which pulls in the network and threading stacks).
    """
    moment = _parse_moment(now) if now is not None else datetime.now(timezone.utc)
    step_value = _interval(interval_minutes)
    base = _parse_stored(previous) or moment
    step = timedelta(minutes=step_value)
    if base <= moment:
        missed = (moment - base) // step + 1
        base = base + missed * step
    return _stamp(base)


# --- event / inventory adapters ----------------------------------------------


def _coerce(events: Any) -> list[dict[str, Any]]:
    """Call the shared coercer and return a fresh list of canonical mappings."""
    coerced = coerce_events(events)
    if isinstance(coerced, WatchResult):
        coerced = coerced.as_dict()
    if hasattr(coerced, "as_dict"):
        coerced = coerced.as_dict()
    if isinstance(coerced, Mapping):
        records = coerced.get("events", coerced.get("records", []))
    elif isinstance(coerced, tuple) and len(coerced) == 2 and isinstance(coerced[1], Mapping):
        records = coerced[0]
    elif isinstance(coerced, (list, tuple)):
        records = coerced
    else:
        raise TypeError("coerce_events returned an unsupported value")
    if not isinstance(records, (list, tuple)):
        raise TypeError("coerced events must be a sequence")
    result: list[dict[str, Any]] = []
    for record in records[:MAX_EVENTS]:
        if isinstance(record, Mapping):
            result.append(_canonical_record(record))
    return result


def _entries(data: Any) -> list[dict[str, Any]]:
    """Read series entries from an inventory result without assuming its type."""
    if hasattr(data, "as_dict"):
        data = data.as_dict()
    if not isinstance(data, Mapping):
        return []
    for key in ("series", "series_list", "items", "entries"):
        value = data.get(key)
        if isinstance(value, (list, tuple)):
            return [entry for entry in value if isinstance(entry, Mapping)]
    return []


def _entry_id(entry: Mapping[str, Any]) -> str:
    for key in ("series_id", "id", "key", "signature"):
        value = entry.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _series_ids(records: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Sorted series ids from the catalog, plus any issues from the adapter."""
    issues: list[str] = []
    discovered: set[str] = set()
    if _inventory_series is not None:
        try:
            inventory = _inventory_series(records)
            discovered = {sid for sid in (_entry_id(e) for e in _entries(inventory)) if sid}
        except (TypeError, ValueError) as exc:
            issues.append(f"CATALOG_UNAVAILABLE: {_clean_text(str(exc))}")
    if not discovered:
        # Local fallback: group by the record's declared series label and use
        # the shared series_id primitive for each group. Undated or unlabelled
        # events are grouped together but never fused with a different label.
        groups: dict[str, list[dict[str, Any]]] = {}
        for record in records:
            label = ""
            for key in ("series_id", "series", "stream", "kind", "type", "channel", "source_id"):
                value = record.get(key)
                if isinstance(value, (str, int)) and str(value):
                    label = str(value)
                    break
            groups.setdefault(label, []).append(record)
        for label in sorted(groups):
            try:
                discovered.add(str(series_id(groups[label])))
            except (TypeError, ValueError) as exc:
                issues.append(f"SERIES_ID_UNAVAILABLE: {_clean_text(str(exc))}")
    return sorted(discovered), issues


def _seal_head(records: list[dict[str, Any]]) -> str:
    """Optional extra digest from ``series_integrity.seal_series``."""
    if _seal_series is None:
        return ""
    try:
        seal = _seal_series(records)
        data = seal.as_dict() if hasattr(seal, "as_dict") else seal
        if isinstance(data, Mapping):
            for key in ("head", "digest", "seal", "hash"):
                value = data.get(key)
                if isinstance(value, str) and value:
                    return value
    except (TypeError, ValueError):
        pass
    return ""


# --- explicit-path state IO ---------------------------------------------------

def _resolve_path(state_path: Any, base_dir: Any = None) -> Path:
    """Resolve an operator-supplied path, refusing escapes from ``base_dir``."""
    if not isinstance(state_path, (str, os.PathLike)):
        raise TypeError("state_path must be a string or path-like object")
    if not str(state_path).strip():
        raise ValidationError("state_path must not be empty")
    path = Path(state_path).expanduser()
    if base_dir is None:
        return path.resolve()
    if not isinstance(base_dir, (str, os.PathLike)):
        raise TypeError("base_dir must be a string or path-like object")
    base = Path(base_dir).expanduser().resolve()
    path = path if path.is_absolute() else base / path
    resolved = path.resolve()
    try:
        inside = os.path.commonpath([str(base), str(resolved)]) == str(base)
    except ValueError:
        inside = False
    if not inside or resolved == base:
        raise ValidationError("state_path must stay inside the operator directory")
    return resolved


def _explicit_paths(state_path: Any, base_dir: Any = None) -> list[Path]:
    if isinstance(state_path, (str, os.PathLike)):
        return [_resolve_path(state_path, base_dir)]
    if isinstance(state_path, Sequence) and not isinstance(state_path, (str, bytes)):
        if not state_path:
            raise ValidationError("at least one explicit state_path is required")
        return [_resolve_path(item, base_dir) for item in state_path]
    raise TypeError("state_path must be a path or a sequence of explicit paths")


def _validate_state(state: Any) -> None:
    if not isinstance(state, dict):
        raise ValidationError("watch state must be a JSON object")
    if state.get("format") != STATE_FORMAT or state.get("format_version") != FORMAT_VERSION:
        raise ValidationError("unsupported watch state format")
    history = state.get("history")
    if not isinstance(history, list) or len(history) > MAX_HISTORY:
        raise ValidationError("watch state history is malformed or oversized")
    if any(not isinstance(entry, dict) for entry in history):
        raise ValidationError("watch state history contains a malformed entry")
    for key in ("series_ids", "added", "removed"):
        value = state.get(key)
        if value is None:
            continue
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise ValidationError(f"watch state {key} is malformed")
    if state.get("interval_minutes") is not None:
        _interval(state["interval_minutes"])
    if state.get("status") not in (None, "baseline", "unchanged", "changed"):
        raise ValidationError("watch state status is malformed")
    if state.get("run_count") is not None:
        try:
            _bounded("run_count", state["run_count"], 0, 1_000_000)
        except TypeError as exc:
            raise ValidationError("watch state run_count is malformed") from exc
    # A seal that is absent, blank or not a digest string must not silently
    # disable tamper detection: dropping the seal is itself a tamper.
    declared = state.get("state_seal")
    if not isinstance(declared, str) or not re.fullmatch(r"[0-9a-f]{64}", declared):
        raise ValidationError("watch state seal is missing or malformed")
    if declared != _digest(history):
        raise ValidationError("watch state seal mismatch")


def write_watch_state(state: Any, state_path: Any, *, base_dir: Any = None) -> str:
    """Atomically write watch state to an explicit operator path.

    A temporary file is created in the same directory, flushed and fsynced,
    then moved into place with ``os.replace``. A partial file is never visible
    at the destination. No default or implicit path is ever used.
    """
    path = _resolve_path(state_path, base_dir)
    if path.is_dir():
        raise ValidationError("state_path must be a file, not a directory")
    parent = path.parent
    if not parent.is_dir():
        raise ValidationError("the parent directory of state_path does not exist")
    payload = json.dumps(
        state, sort_keys=True, ensure_ascii=False, separators=_JSON_SEPARATORS, default=str
    ) + "\n"
    data = payload.encode("utf-8")
    if len(data) > MAX_INDEX_BYTES:
        raise SeriesLimitError("state_bytes", len(data), MAX_INDEX_BYTES)
    fd, temporary = tempfile.mkstemp(
        prefix=".series-watch-", suffix=".tmp", dir=str(parent)
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    try:  # Best-effort durability for the directory entry.
        directory_fd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError:
        pass
    return str(path)


def read_watch_state(state_path: Any, *, base_dir: Any = None) -> dict[str, Any]:
    """Read and validate watch state from an explicit operator path."""
    path = _resolve_path(state_path, base_dir)
    if not path.is_file():
        raise ValidationError("watch state file not found")
    size = path.stat().st_size
    if size > MAX_INDEX_BYTES:
        raise SeriesLimitError("state_bytes", size, MAX_INDEX_BYTES)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValidationError("malformed watch state") from exc
    _validate_state(data)
    return data


# --- public verbs -------------------------------------------------------------


def watch_series(
    events: Any,
    *,
    state_path: Any,
    now: Any = None,
    name: Any = None,
    interval_minutes: int = DEFAULT_INTERVAL_MINUTES,
    max_history: int = MAX_HISTORY,
    max_diff: int = MAX_DIFF_ITEMS,
    base_dir: Any = None,
    notes: Sequence[str] | None = None,
) -> WatchResult:
    """Record one manual observation and return its baseline/change status.

    ``state_path`` is mandatory and is the only location this function may
    write. The first observation establishes a baseline; an identical second
    observation is ``unchanged``; a different one is ``changed`` and lists the
    added and removed ``series_id`` values (bounded by ``max_diff``). History
    is bounded by ``max_history`` (at most :data:`MAX_HISTORY`).
    """
    path = _resolve_path(state_path, base_dir)
    moment = _parse_moment(now) if now is not None else datetime.now(timezone.utc)
    interval = _interval(interval_minutes)
    history_cap = _cap("max_history", max_history, MAX_HISTORY)
    diff_cap = _cap("max_diff", max_diff, MAX_DIFF_ITEMS)
    label = _clean_text(name, MAX_NAME_CHARS) if name is not None else ""
    extra_notes = [_clean_text(item) for item in (notes or [])]

    records = _coerce(events)
    current_ids, issues = _series_ids(records)
    head = str(series_id(records))
    seal = _seal_head(records)

    previous: dict[str, Any] | None = None
    if path.exists():
        previous = read_watch_state(path, base_dir=base_dir)

    if previous is None:
        status = "baseline"
        added: list[str] = []
        removed: list[str] = []
        current: list[str] = current_ids
        history: list[dict[str, Any]] = []
        next_due = next_slot_at(moment, interval, moment)
        run = 0
        issue_code = "BASELINE_RECORDED"
    else:
        before_ids = set(previous.get("series_ids") or [])
        after_ids = set(current_ids)
        raw_added = sorted(after_ids - before_ids)
        raw_removed = sorted(before_ids - after_ids)
        added = raw_added[:diff_cap]
        room = max(diff_cap - len(added), 0)
        removed = raw_removed[:room]
        truncated = len(raw_added) > len(added) or len(raw_removed) > len(removed)
        changed = bool(added or removed) or head != previous.get("head")
        status = "changed" if changed else "unchanged"
        current = current_ids
        history = [dict(entry) for entry in (previous.get("history") or [])]
        next_due = next_slot_at(previous.get("next_due_at") or moment, interval, moment)
        run = int(previous.get("run_count", len(history)))
        issue_code = "SERIES_CHANGED" if changed else "NO_CHANGE_OBSERVED"
        if truncated:
            issues.append("OUTPUT_BOUNDED: diff truncated at the configured cap")

    if "truncated" not in locals():
        truncated = False

    entry = {
        "run": run,
        "at": _stamp(moment),
        "status": status,
        "head": head,
        "series_count": len(current_ids),
        "added": list(added),
        "removed": list(removed),
        "truncated": truncated,
    }
    history.append(entry)
    history = history[-history_cap:]

    totals = {
        "events": len(records),
        "series": len(current_ids),
        "added": len(added),
        "removed": len(removed),
        "history": len(history),
        "run": run,
        "skipped": sum(1 for issue in issues if issue.startswith(("CATALOG_", "SERIES_ID_"))),
    }
    notes = [
        "Manual offline observation; no scheduler, webhook, network access or background thread.",
        "Added and removed values are series_id hashes; no cause is inferred for a difference.",
    ] + extra_notes
    if max_history > MAX_HISTORY or max_diff > MAX_DIFF_ITEMS:
        notes.append("OUTPUT_BOUNDED: requested bounds were clamped to the documented caps")

    state: dict[str, Any] = {
        "format": STATE_FORMAT,
        "format_version": FORMAT_VERSION,
        "watch_id": previous.get("watch_id") if previous else _digest([label, str(path)]),
        "name": label,
        "interval_minutes": interval,
        "status": status,
        "head": head,
        "seal_head": seal,
        "series_ids": current,
        "added": added,
        "removed": removed,
        "run_count": run + 1,
        "last_run_at": _stamp(moment),
        "next_due_at": next_due,
        "history": history,
        "truncated": truncated,
        "totals": totals,
        "issues": issues,
        "notes": notes,
        "state_seal": _digest(history),
    }
    write_watch_state(state, path, base_dir=base_dir)

    payload = dict(state)
    payload.update({
        "format": RESULT_FORMAT,
        "state_path": str(path),
        "status": status,
        "added": list(added),
        "removed": list(removed),
        "series_ids": list(current),
        "history": [dict(item) for item in history],
        "next_due_at": next_due,
        "missed_slots": 0,
        "due": [],
        "reason_codes": [issue_code] + (["OUTPUT_BOUNDED"] if truncated else []),
        "valid": not issues,
    })
    return WatchResult(payload)


def due_series_watches(
    state_path: Any,
    *,
    now: Any = None,
    interval_minutes: int | None = None,
    limit: int | None = MAX_DUE_WATCHES,
    base_dir: Any = None,
) -> WatchResult:
    """Advance explicit watches to their next slot and report catch-ups.

    One entry is returned per due watch even when several slots were missed;
    the stored ``next_due_at`` is moved to the next future slot, so calling
    again at the same ``now`` produces no burst. Nothing is executed here: the
    caller decides whether to run a watch for each returned entry.
    """
    moment = _parse_moment(now) if now is not None else datetime.now(timezone.utc)
    paths = _explicit_paths(state_path, base_dir)
    cap = MAX_DUE_WATCHES if limit is None else _cap("limit", limit, MAX_DUE_WATCHES, allow_zero=True)

    due: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    issues: list[str] = []
    for path in paths:
        if len(due) >= cap:
            break
        if not path.is_file():
            skipped.append({"state_path": str(path), "reason": "not_found"})
            issues.append("UNTRUSTED_STATE_SKIPPED: watch state file not found")
            continue
        try:
            state = read_watch_state(path, base_dir=base_dir)
        except (ValidationError, SeriesLimitError) as exc:
            skipped.append({"state_path": str(path), "reason": "untrusted"})
            issues.append(f"UNTRUSTED_STATE_SKIPPED: {_clean_text(str(exc))}")
            continue
        interval = _interval(
            interval_minutes if interval_minutes is not None else state.get("interval_minutes", DEFAULT_INTERVAL_MINUTES)
        )
        previous_due = _parse_stored(state.get("next_due_at"))
        if previous_due is None:
            state["next_due_at"] = next_slot_at(moment, interval, moment)
            state["state_seal"] = _digest(state.get("history") or [])
            write_watch_state(state, path, base_dir=base_dir)
            continue
        if previous_due > moment:
            continue
        step = timedelta(minutes=interval)
        missed = max(0, int((moment - previous_due) // step))
        next_due = next_slot_at(previous_due, interval, moment)
        state["next_due_at"] = next_due
        state["last_due_check_at"] = _stamp(moment)
        state["missed_slots_total"] = int(state.get("missed_slots_total", 0)) + missed
        state["state_seal"] = _digest(state.get("history") or [])
        write_watch_state(state, path, base_dir=base_dir)
        due.append({
            "watch_id": state.get("watch_id", ""),
            "name": state.get("name", ""),
            "state_path": str(path),
            "status": "catch-up",
            "previous_due_at": _stamp(previous_due),
            "next_due_at": next_due,
            "missed_slots": missed,
        })
        if len(due) >= cap:
            break

    payload: dict[str, Any] = {
        "format": DUE_FORMAT,
        "format_version": FORMAT_VERSION,
        "status": "due" if due else "none",
        "now": _stamp(moment),
        "due": due,
        "due_count": len(due),
        "skipped": skipped,
        "issues": issues,
        "notes": [
            "Manual cadence check only: one catch-up per missed watch, never a burst.",
            "No scheduler thread, webhook or network access is used here.",
        ],
        "reason_codes": ["CATCH_UP_DUE"] if due else [],
        "totals": {"paths": len(paths), "due": len(due), "skipped": len(skipped)},
        "valid": not issues,
    }
    return WatchResult(payload)
