"""Monitoring: saved multi-source queries that re-run on a schedule.

A monitor names an artifact, the sources to ask and an interval (at least
15 minutes). The server's scheduler thread runs due monitors through the
normal orchestrator, so the network, target-contact and key gates, cache,
rate limits and provenance all apply. Each run is compared with the
previous one by (source, result type, value): what appeared and what
disappeared are stored with the run, and a change creates an in-app
notification and, when one is set, a webhook message (Discord, Slack or
plain JSON).

The scheduler only runs while the GARBAGE server is running. Slots keep a
fixed cadence, so downtime causes a single catch-up run (never one run per
missed interval), and repeated failures widen the wait without changing the
interval the operator chose. Runs are bounded: one run per monitor at a
time, a capped number of runs per scheduler tick and capped diff/history
sizes. Recovery, notifications and diff summaries stay local; no code here
contacts a source or a recipient except the existing, opt-in webhook.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from . import net
from .db import _connection, module_enabled, new_id, record_activity, require_module, setting_value, utc_now
from .errors import ConflictError, NotFoundError, ValidationError
from .intel import connectors, detect_artifact, get_run, run_query
from .redaction import mask_error, mask_secrets
from .validation import clean_text

MIN_INTERVAL_MINUTES = 15
MAX_INTERVAL_MINUTES = 30 * 24 * 60
MAX_MONITORS = 200
MAX_DIFF_ITEMS = 500
MAX_RUNS_PER_TICK = 10
MAX_RUN_HISTORY = 200
MAX_CONSECUTIVE_FAILURES = 3
BACKOFF_FACTOR = 2
MAX_BACKOFF_MINUTES = 12 * 60
MAX_ERROR_CHARS = 300
TICK_SECONDS = 30
_RUNNING: set[str] = set()
_RUNNING_LOCK = threading.Lock()


def _parse(value: object) -> datetime:
    """Parse one of our UTC timestamps, tolerating legacy naive values."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("empty timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def next_slot_at(previous: object, interval_minutes: int, now: datetime | None = None) -> str:
    """First future slot on a cadence anchored at ``previous`` (UTC).

    The anchor is the slot that was due, not the moment the run finished, so
    runs never drift. When a monitor missed several slots (server down, long
    queue), the schedule jumps to the next future slot: one catch-up run,
    not a burst replaying every missed interval. Unparseable anchors restart
    the cadence at ``now``.
    """
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        base = _parse(previous)
    except (TypeError, ValueError):
        base = moment
    step = timedelta(minutes=max(MIN_INTERVAL_MINUTES, int(interval_minutes)))
    if base <= moment:
        missed = (moment - base) // step + 1
        base = base + missed * step
    return _stamp(base)


def effective_interval(interval_minutes: int, consecutive_failures: int) -> int:
    """Widen the wait after repeated failures; success restores the cadence.

    The configured interval is never modified: only the next slot uses the
    backed-off wait, and the growth is capped so a broken source is checked
    occasionally instead of being dropped forever.
    """
    if consecutive_failures < MAX_CONSECUTIVE_FAILURES:
        return interval_minutes
    exponent = min(10, consecutive_failures - MAX_CONSECUTIVE_FAILURES + 1)
    grown = interval_minutes * (BACKOFF_FACTOR**exponent)
    return max(interval_minutes, min(MAX_BACKOFF_MINUTES, grown))


def _consecutive_failures(connection: Any, monitor_id: str) -> int:
    rows = connection.execute(
        """SELECT status FROM monitor_runs WHERE monitor_id = ?
           ORDER BY started_at DESC, rowid DESC LIMIT ?""",
        (monitor_id, MAX_RUN_HISTORY),
    ).fetchall()
    count = 0
    for row in rows:
        if row["status"] != "error":
            break
        count += 1
    return count


def _diff_key(item: dict[str, Any]) -> tuple[str, str, str]:
    """Stable order for a diff, independent of connector completion order."""
    return (str(item.get("connector_id", "")), str(item.get("result_type", "")), str(item.get("value", "")))


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _row(connection: Any, monitor_id: str) -> dict[str, Any]:
    row = connection.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
    if row is None:
        raise NotFoundError(f"monitor not found: {monitor_id}")
    item = dict(row)
    item["connectors"] = json.loads(item.pop("connectors_json") or "[]")
    item["enabled"] = bool(item["enabled"])
    return item


def _validate(value: object, connector_ids: object, interval: object) -> tuple[dict[str, str], list[str], int]:
    artifact = detect_artifact(value)
    known = {item.connector_id: item for item in connectors()}
    if not isinstance(connector_ids, list) or not connector_ids or not all(isinstance(item, str) for item in connector_ids):
        raise ValidationError("choose at least one source")
    unknown = sorted(set(connector_ids) - set(known))
    if unknown:
        raise ValidationError(f"unknown connectors: {', '.join(unknown)}")
    unusable = sorted(item for item in connector_ids if artifact["type"] not in known[item].accepts)
    if unusable:
        raise ValidationError(f"sources that do not accept {artifact['type']}: {', '.join(unusable)}")
    if isinstance(interval, bool) or not isinstance(interval, int) or not MIN_INTERVAL_MINUTES <= interval <= MAX_INTERVAL_MINUTES:
        raise ValidationError(f"interval must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES} minutes")
    return artifact, sorted(set(connector_ids)), interval


def create_monitor(
    database: str,
    *,
    name: object,
    value: object,
    connector_ids: object,
    interval_minutes: object = 1440,
    investigation_id: object = None,
) -> dict[str, Any]:
    label = clean_text(name, "name", max_length=120, required=True)
    artifact, chosen, interval = _validate(value, connector_ids, interval_minutes)
    case_id = investigation_id if isinstance(investigation_id, str) and investigation_id else None
    monitor_id = new_id()
    now = utc_now()
    with _connection(database) as connection:
        require_module(connection, "monitoring")
        if connection.execute("SELECT COUNT(*) FROM monitors").fetchone()[0] >= MAX_MONITORS:
            raise ValidationError(f"at most {MAX_MONITORS} monitors")
        if case_id and connection.execute("SELECT 1 FROM investigations WHERE id = ?", (case_id,)).fetchone() is None:
            raise NotFoundError(f"investigation not found: {case_id}")
        connection.execute(
            """INSERT INTO monitors (id, name, query_type, query_value, connectors_json, interval_minutes, investigation_id,
                                     enabled, created_at, updated_at, next_run_at, last_run_at, last_status)
               VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, '', '')""",
            (monitor_id, label, artifact["type"], artifact["value"], json.dumps(chosen), interval, case_id, now, now, now),
        )
        record_activity(connection, action="monitor", target_type="monitor", target_id=monitor_id, investigation_id=case_id,
                        summary=f"Monitor created: {label[:80]} ({artifact['type']} {artifact['value'][:80]}, every {interval} min)")
        return _row(connection, monitor_id)


def update_monitor(database: str, monitor_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    unknown = set(payload) - {"name", "enabled", "interval_minutes", "connectors"}
    if unknown:
        raise ValidationError(f"unsupported monitor fields: {', '.join(sorted(unknown))}")
    with _connection(database) as connection:
        require_module(connection, "monitoring")
        current = _row(connection, monitor_id)
        name = clean_text(payload["name"], "name", max_length=120, required=True) if "name" in payload else current["name"]
        enabled = payload.get("enabled", current["enabled"])
        if not isinstance(enabled, bool):
            raise ValidationError("enabled must be a boolean")
        _, chosen, interval = _validate(current["query_value"], payload.get("connectors", current["connectors"]), payload.get("interval_minutes", current["interval_minutes"]))
        next_run = current["next_run_at"]
        if enabled and not current["enabled"]:
            next_run = utc_now()
        connection.execute(
            """UPDATE monitors SET name = ?, enabled = ?, interval_minutes = ?, connectors_json = ?, next_run_at = ?, updated_at = ?
               WHERE id = ?""",
            (name, 1 if enabled else 0, interval, json.dumps(chosen), next_run, utc_now(), monitor_id),
        )
        return _row(connection, monitor_id)


def delete_monitor(database: str, monitor_id: str) -> dict[str, Any]:
    with _connection(database) as connection:
        require_module(connection, "monitoring")
        current = _row(connection, monitor_id)
        connection.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))
        record_activity(connection, action="monitor", target_type="monitor", target_id=monitor_id, summary=f"Monitor deleted: {current['name'][:80]}")
    return {"deleted": monitor_id}


def list_monitors(database: str) -> dict[str, Any]:
    with _connection(database) as connection:
        require_module(connection, "monitoring")
        ids = [row["id"] for row in connection.execute("SELECT id FROM monitors ORDER BY name, id")]
        items = [_row(connection, monitor_id) for monitor_id in ids]
        unread = connection.execute("SELECT COUNT(*) FROM notifications WHERE read_at = ''").fetchone()[0]
    return {"items": items, "total": len(items), "unread_notifications": unread, "scheduler": SCHEDULER.status(database)}


# Values that change without anything meaningful happening (counts, page
# status, images that CDNs re-sign) would alert on every run.
VOLATILE_TYPES = frozenset(
    {
        "member-count", "followers-count", "friends-count", "following-count",
        "invite-expires", "http-response", "avatar", "banner", "posture-score",
        "site-unknown", "news-article", "discussion",
    }
)
VOLATILE_CONNECTORS = frozenset({"local-workspace", "username-variations", "discord-snowflake"})
EXPIRY_WARNING_DAYS = 30


def _signature(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    found = {}
    for item in run["results"]:
        if item["status"] not in ("ok",) or not item["value"]:
            continue
        if item["result_type"] in VOLATILE_TYPES or item["connector_id"] in VOLATILE_CONNECTORS:
            continue
        key = f"{item['connector_id']}\x1f{item['result_type']}\x1f{item['value']}"
        found[key] = {"connector_id": item["connector_id"], "result_type": item["result_type"], "value": item["value"]}
    return found


def expiry_warnings(run: dict[str, Any], now: datetime | None = None) -> list[str]:
    """TLS certificates and domain registrations close to expiry in a run."""
    moment = now or datetime.now(timezone.utc)
    warnings = set()
    for item in run.get("results") or []:
        data = item.get("data") or {}
        if item.get("result_type") == "cert-validity" and isinstance(data.get("days_remaining"), int):
            if data["days_remaining"] <= EXPIRY_WARNING_DAYS:
                warnings.add(f"TLS certificate expires in {data['days_remaining']} days")
        if item.get("result_type") == "rdap-event" and data.get("action") == "expiration":
            try:
                days = (_parse(str(item["value"])) - moment).days
            except ValueError:
                continue
            if days <= EXPIRY_WARNING_DAYS:
                warnings.add(f"Domain registration expires in {days} days ({str(item['value'])[:10]})")
    return sorted(warnings)


def run_monitor(database: str, monitor_id: str, *, trigger: str = "manual") -> dict[str, Any]:
    """Run one monitor now, store the difference from its previous run.

    One run per monitor at a time: a manual run that overlaps the scheduler
    would otherwise diff against the same previous run twice."""
    with _RUNNING_LOCK:
        if monitor_id in _RUNNING:
            raise ConflictError("monitor is already running")
        _RUNNING.add(monitor_id)
    try:
        return _run_monitor(database, monitor_id, trigger)
    finally:
        with _RUNNING_LOCK:
            _RUNNING.discard(monitor_id)


def _run_monitor(database: str, monitor_id: str, trigger: str) -> dict[str, Any]:
    with _connection(database) as connection:
        require_module(connection, "monitoring")
        monitor = _row(connection, monitor_id)
        previous = connection.execute(
            """SELECT intel_run_id FROM monitor_runs WHERE monitor_id = ? AND status <> 'error'
               ORDER BY started_at DESC, rowid DESC LIMIT 1""",
            (monitor_id,),
        ).fetchone()
        last_run = connection.execute(
            "SELECT status, error FROM monitor_runs WHERE monitor_id = ? ORDER BY started_at DESC, rowid DESC LIMIT 1",
            (monitor_id,),
        ).fetchone()
        failures_before = _consecutive_failures(connection, monitor_id)
    started = utc_now()
    try:
        run = run_query(
            database,
            value=monitor["query_value"],
            query_type=monitor["query_type"],
            connector_ids=monitor["connectors"],
            investigation_id=monitor["investigation_id"],
            use_cache=False,
        )
        error = ""
    except Exception as exc:  # noqa: BLE001 - a failing monitor must not stop the scheduler
        # A remote service may echo a request secret in its error; never
        # write the raw exception to the run log or to a notification.
        run, error = None, mask_error(exc, fallback="monitor run failed")[:MAX_ERROR_CHARS]
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    baseline = previous is None
    sources: list[dict[str, str]] = []
    if run is not None:
        current = _signature(run)
        sources = [{"connector_id": item["connector_id"], "status": item["status"]} for item in run["sources"]]
        if previous is not None:
            try:
                before = _signature(get_run(database, previous["intel_run_id"]))
            except NotFoundError:
                before, baseline = {}, True
            # A source that failed this time is not counted as "everything removed".
            failed = {item["connector_id"] for item in run["sources"] if item["status"] not in ("ok", "empty")}
            added = [value for key, value in current.items() if key not in before]
            removed = [value for key, value in before.items() if key not in current and value["connector_id"] not in failed]
    # Connector completion order is not stable: sort so the stored diff and
    # the notification body are reproducible across runs and machines.
    added.sort(key=_diff_key)
    removed.sort(key=_diff_key)
    status = "error" if run is None else ("baseline" if baseline else ("changed" if added or removed else "unchanged"))
    consecutive = failures_before + 1 if run is None else 0
    wait = effective_interval(monitor["interval_minutes"], consecutive)
    next_run = next_slot_at(monitor["next_run_at"], wait)
    # An unchanged failure repeated every interval would fill the inbox.
    # Alert on entering the failure and whenever its reason changes.
    alert_error = status == "error" and (
        last_run is None or last_run["status"] != "error" or (last_run["error"] or "") != error
    )
    should_notify = status == "changed" or alert_error
    finished = utc_now()
    record = {
        "id": new_id(),
        "monitor_id": monitor_id,
        "intel_run_id": run["id"] if run else "",
        "trigger": trigger,
        "status": status,
        "added_count": len(added),
        "removed_count": len(removed),
        "added": added[:MAX_DIFF_ITEMS],
        "removed": removed[:MAX_DIFF_ITEMS],
        "sources": sources,
        "error": error,
        "consecutive_failures": consecutive,
        "effective_interval_minutes": wait,
        "truncated": len(added) > MAX_DIFF_ITEMS or len(removed) > MAX_DIFF_ITEMS,
        "notification_error": "",
        "started_at": started,
        "finished_at": finished,
    }
    diff = {
        "added": record["added"], "removed": record["removed"], "sources": sources,
        "truncated": record["truncated"], "consecutive_failures": consecutive,
    }
    with _connection(database) as connection:
        connection.execute(
            """INSERT INTO monitor_runs (id, monitor_id, intel_run_id, trigger, status, added_count, removed_count,
                                         diff_json, error, started_at, finished_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (record["id"], monitor_id, record["intel_run_id"], trigger, status, len(added), len(removed),
             json.dumps(diff), error, started, finished),
        )
        connection.execute(
            "UPDATE monitors SET last_run_at = ?, last_status = ?, next_run_at = ?, updated_at = ? WHERE id = ?",
            (finished, status, next_run, finished, monitor_id),
        )
        # Keep a bounded history so a long-lived monitor cannot grow the
        # database without limit.
        stale = connection.execute(
            """SELECT id FROM monitor_runs WHERE monitor_id = ? ORDER BY started_at DESC, rowid DESC
               LIMIT -1 OFFSET ?""",
            (monitor_id, MAX_RUN_HISTORY),
        ).fetchall()
        if stale:
            connection.executemany("DELETE FROM monitor_runs WHERE id = ?", [(row["id"],) for row in stale])
        if should_notify:
            try:
                title = (f"{monitor['name']}: {len(added)} new, {len(removed)} gone" if status == "changed"
                         else f"{monitor['name']}: the run failed")
                body = error or ", ".join(item["value"] for item in added[:5])
                connection.execute(
                    """INSERT INTO notifications (id, kind, monitor_id, monitor_run_id, title, body, created_at, read_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, '')""",
                    (new_id(), status, monitor_id, record["id"], title[:200], body[:500], finished),
                )
            except sqlite3.Error as exc:  # the run is already saved: a full inbox must not lose it
                record["notification_error"] = mask_error(exc, fallback="notification failed")[:MAX_ERROR_CHARS]
    warnings = expiry_warnings(run) if run is not None else []
    fresh: list[str] = []
    if warnings:
        try:
            with _connection(database) as connection:
                seen = {row["title"] for row in connection.execute(
                    "SELECT title FROM notifications WHERE monitor_id = ? AND kind = 'expiry'", (monitor_id,))}
                fresh = [text for text in warnings if f"{monitor['name']}: {text}"[:200] not in seen]
                for text in fresh:
                    connection.execute(
                        """INSERT INTO notifications (id, kind, monitor_id, monitor_run_id, title, body, created_at, read_at)
                           VALUES (?, 'expiry', ?, ?, ?, '', ?, '')""",
                        (new_id(), monitor_id, record["id"], f"{monitor['name']}: {text}"[:200], finished),
                    )
        except sqlite3.Error as exc:
            record["notification_error"] = mask_error(exc, fallback="notification failed")[:MAX_ERROR_CHARS]
            fresh = []
        if fresh:
            notify_webhook(database, {"event": "expiry", "monitor": monitor["name"], "value": monitor["query_value"],
                                      "added": fresh, "removed": [], "error": "", "time": finished})
    record["warnings"] = warnings
    if should_notify:
        notify_webhook(database, {
            "event": status, "monitor": monitor["name"], "value": monitor["query_value"],
            "added": [item["value"] for item in added[:20]], "removed": [item["value"] for item in removed[:20]],
            "error": error, "time": finished,
        })
    return record


def monitor_runs(database: str, monitor_id: str, *, limit: int = 30) -> dict[str, Any]:
    with _connection(database) as connection:
        require_module(connection, "monitoring")
        monitor = _row(connection, monitor_id)
        rows = connection.execute(
            "SELECT * FROM monitor_runs WHERE monitor_id = ? ORDER BY started_at DESC LIMIT ?",
            (monitor_id, max(1, min(200, int(limit)))),
        ).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        diff = json.loads(item.pop("diff_json") or "{}")
        item.update(
            added=diff.get("added", []), removed=diff.get("removed", []), sources=diff.get("sources", []),
            truncated=bool(diff.get("truncated", False)),
            consecutive_failures=int(diff.get("consecutive_failures", 0)),
        )
        items.append(item)
    return {"monitor": monitor, "items": items}


def notifications(database: str, *, unread_only: bool = False, limit: int = 50) -> dict[str, Any]:
    with _connection(database) as connection:
        where = "WHERE read_at = ''" if unread_only else ""
        rows = connection.execute(
            f"SELECT * FROM notifications {where} ORDER BY created_at DESC LIMIT ?", (max(1, min(200, int(limit))),)
        ).fetchall()
        unread = connection.execute("SELECT COUNT(*) FROM notifications WHERE read_at = ''").fetchone()[0]
    return {"items": [dict(row) for row in rows], "unread": unread}


def mark_read(database: str, notification_ids: object) -> dict[str, Any]:
    with _connection(database) as connection:
        if notification_ids == "all":
            connection.execute("UPDATE notifications SET read_at = ? WHERE read_at = ''", (utc_now(),))
        elif isinstance(notification_ids, list) and all(isinstance(item, str) for item in notification_ids):
            connection.executemany("UPDATE notifications SET read_at = ? WHERE id = ? AND read_at = ''", [(utc_now(), item) for item in notification_ids[:500]])
        else:
            raise ValidationError('ids must be a list of notification ids or "all"')
    return notifications(database, unread_only=True)


def due_monitors(database: str, now: datetime | None = None, *, limit: int | None = None) -> list[str]:
    moment = _stamp(now or datetime.now(timezone.utc))
    with _connection(database) as connection:
        if not module_enabled(connection, "monitoring"):
            return []
        query = "SELECT id FROM monitors WHERE enabled = 1 AND next_run_at <= ? ORDER BY next_run_at"
        params: list[Any] = [moment]
        if limit is not None:
            query += " LIMIT ?"
            params.append(max(0, int(limit)))
        return [row["id"] for row in connection.execute(query, params)]


def _setting(database: str, key: str, default: str = "") -> str:
    """Read a scheduler marker; an unreadable marker is not a fatal error."""
    if not database:
        return default
    try:
        with _connection(database) as connection:
            return setting_value(connection, key, default)
    except sqlite3.Error:
        return default


def recover_after_restart(database: str, now: datetime | None = None) -> dict[str, Any]:
    """Prepare a freshly started server for monitors left behind by a crash.

    Drops in-memory locks inherited from the old process, repairs unusable
    schedules, and reports overdue monitors with the number of slots they
    missed. Nothing runs here and nothing leaves the application: the
    scheduler will execute each due monitor once on its following tick.
    """
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    stamp = _stamp(moment)
    with _RUNNING_LOCK:
        cleared = len(_RUNNING)
        _RUNNING.clear()
    repaired: list[str] = []
    overdue: list[dict[str, Any]] = []
    anchor_id: str | None = None
    notified = False
    with _connection(database) as connection:
        if not module_enabled(connection, "monitoring"):
            return {"recovered_at": stamp, "cleared_locks": cleared, "repaired": [], "overdue": [], "notified": False}
        rows = connection.execute(
            "SELECT id, name, interval_minutes, next_run_at FROM monitors WHERE enabled = 1 ORDER BY name, id"
        ).fetchall()
        for row in rows:
            try:
                due = _parse(row["next_run_at"])
            except (TypeError, ValueError):
                connection.execute(
                    "UPDATE monitors SET next_run_at = ?, updated_at = ? WHERE id = ?", (stamp, stamp, row["id"])
                )
                repaired.append(str(row["name"]))
                anchor_id = anchor_id or str(row["id"])
                continue
            if due <= moment:
                step = timedelta(minutes=max(MIN_INTERVAL_MINUTES, int(row["interval_minutes"])))
                overdue.append({
                    "id": row["id"], "name": row["name"],
                    "missed_slots": int((moment - due) // step),
                })
                anchor_id = anchor_id or str(row["id"])
        _save(connection, "monitoring.scheduler_recovered_at", stamp)
        if (repaired or overdue) and connection.execute(
            "SELECT 1 FROM notifications WHERE kind = 'recovery' AND read_at = '' LIMIT 1"
        ).fetchone() is None:
            names = [item["name"] for item in overdue[:5]] + repaired[:5]
            title = f"Monitoramento: {len(overdue) + len(repaired)} monitor(es) recuperados após reinício"
            connection.execute(
                """INSERT INTO notifications (id, kind, monitor_id, monitor_run_id, title, body, created_at, read_at)
                   VALUES (?, 'recovery', ?, '', ?, ?, ?, '')""",
                (new_id(), anchor_id, title[:200], (", ".join(names[:10]))[:500], stamp),
            )
            notified = True
    return {
        "recovered_at": stamp, "cleared_locks": cleared, "repaired": repaired,
        "overdue": overdue, "notified": notified,
    }


class Scheduler:
    """One background thread per server; runs due monitors one at a time."""

    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._database = ""
        self.last_tick = ""
        self.last_error = ""
        self.last_run_count = 0
        self.recovery: dict[str, Any] | None = None

    def start(self, database: str, *, recover: bool = True) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._database = database
        self._stop.clear()
        if recover and database:
            try:
                self.recovery = recover_after_restart(database)
            except Exception as exc:  # noqa: BLE001 - recovery must never block server start
                self.last_error = mask_error(exc, fallback="recovery failed")[:MAX_ERROR_CHARS]
        self._thread = threading.Thread(target=self._loop, name="garbage-monitors", daemon=True)
        self._thread.start()

    def stop(self, *, timeout: float = 2.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout)

    def tick(self, *, limit: int | None = None) -> int:
        cap = MAX_RUNS_PER_TICK if limit is None else max(0, int(limit))
        ran = 0
        for monitor_id in due_monitors(self._database, limit=cap):
            if self._stop.is_set():
                break
            try:
                run_monitor(self._database, monitor_id, trigger="schedule")
                ran += 1
            except Exception as exc:  # noqa: BLE001 - one bad monitor must not starve the others
                self.last_error = mask_error(exc, fallback="scheduled run failed")[:MAX_ERROR_CHARS]
        self.last_run_count = ran
        self.last_tick = utc_now()
        self._heartbeat()
        return ran

    def _heartbeat(self) -> None:
        if not self._database:
            return
        try:
            with _connection(self._database) as connection:
                _save(connection, "monitoring.scheduler_last_tick", self.last_tick)
        except sqlite3.Error as exc:
            self.last_error = mask_error(exc, fallback="scheduler heartbeat failed")[:MAX_ERROR_CHARS]

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - keep the loop alive
                self.last_error = mask_error(exc, fallback="scheduler tick failed")[:MAX_ERROR_CHARS]
            self._stop.wait(TICK_SECONDS)

    def status(self, database: str | None = None) -> dict[str, Any]:
        db = database or self._database
        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "last_tick": self.last_tick or _setting(db, "monitoring.scheduler_last_tick"),
            "tick_seconds": TICK_SECONDS,
            "last_error": self.last_error,
            "runs_last_tick": self.last_run_count,
            "overdue": len(due_monitors(db)) if db else 0,
            "max_runs_per_tick": MAX_RUNS_PER_TICK,
            "recovered_at": _setting(db, "monitoring.scheduler_recovered_at") or None,
        }


SCHEDULER = Scheduler()


# ---------------------------------------------------------------------------
# Webhooks

WEBHOOK_FORMATS = ("discord", "slack", "json")
WEBHOOK_SEND: Any = None  # tests replace the background sender


def _save(connection: Any, key: str, value: str) -> None:
    connection.execute(
        """INSERT INTO application_settings (key, value, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
        (key, value, utc_now()),
    )


def webhook(database: str) -> dict[str, Any]:
    """The configured webhook; the URL carries a token, so only its host shows."""
    with _connection(database) as connection:
        url = setting_value(connection, "monitoring.webhook_url", "")
        kind = setting_value(connection, "monitoring.webhook_format", "json") or "json"
        last = setting_value(connection, "monitoring.webhook_last", "")
    host = re.sub(r"^https://([^/]+).*$", r"\1", url) if url else ""
    return {"configured": bool(url), "host": host, "hint": f"…{url[-4:]}" if len(url) > 12 else "", "format": kind, "last": json.loads(last) if last else None}


def set_webhook(database: str, *, url: object, kind: object = "json") -> dict[str, Any]:
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("url is required")
    url = url.strip()
    try:
        net.validate_url(url)
    except net.NetworkPolicyError as exc:
        raise ValidationError(f"webhook address refused: {exc}") from exc
    if kind not in WEBHOOK_FORMATS:
        raise ValidationError(f"format must be one of: {', '.join(WEBHOOK_FORMATS)}")
    with _connection(database) as connection:
        _save(connection, "monitoring.webhook_url", url)
        _save(connection, "monitoring.webhook_format", str(kind))
        record_activity(connection, action="settings", target_type="monitoring", target_id="webhook", summary=f"Monitor webhook set ({kind})")
    return webhook(database)


def delete_webhook(database: str) -> dict[str, Any]:
    with _connection(database) as connection:
        connection.execute("DELETE FROM application_settings WHERE key IN ('monitoring.webhook_url', 'monitoring.webhook_format', 'monitoring.webhook_last')")
    return {"deleted": True}


def _message(kind: str, event: dict[str, Any]) -> dict[str, Any]:
    if event["event"] == "test":
        text = "GARBAGE: teste de aviso do monitoramento."
    elif event["event"] == "expiry":
        text = f"GARBAGE · {event['monitor']} ({event['value']}): " + "; ".join(event["added"])
    elif event["event"] == "integrity":
        text = "GARBAGE · integridade das evidências: " + "; ".join(event["added"])
    elif event["event"] == "error":
        text = f"GARBAGE · {event['monitor']} ({event['value']}): a verificação falhou — {event.get('error') or 'erro'}"
    else:
        parts = [f"GARBAGE · {event['monitor']} ({event['value']}) mudou"]
        if event["added"]:
            parts.append("Novos: " + ", ".join(event["added"][:10]))
        if event["removed"]:
            parts.append("Sumiram: " + ", ".join(event["removed"][:10]))
        text = "\n".join(parts)
    if kind == "discord":
        return {"content": text[:1900], "allowed_mentions": {"parse": []}}
    if kind == "slack":
        return {"text": text[:3000]}
    return {**event, "text": text}


def _deliver(database: str, url: str, kind: str, event: dict[str, Any]) -> dict[str, Any]:
    body = json.dumps(_message(kind, event), ensure_ascii=False).encode("utf-8")
    host = re.sub(r"^https://([^/:]+).*$", r"\1", url)
    try:
        result = net.fetch(url, method="POST", headers={"Content-Type": "application/json"}, body=body, allowed_hosts=(host,), max_bytes=64 * 1024, timeout=15.0)
        outcome = {"ok": result.status < 400, "status": result.status, "time": utc_now()}
    except (net.NetworkError, net.NetworkPolicyError) as exc:
        outcome = {"ok": False, "error": mask_secrets(exc, url)[:200], "time": utc_now()}
    with _connection(database) as connection:
        _save(connection, "monitoring.webhook_last", json.dumps(outcome))
    return outcome


def notify_webhook(database: str, event: dict[str, Any], *, wait: bool = False) -> dict[str, Any] | None:
    with _connection(database) as connection:
        url = setting_value(connection, "monitoring.webhook_url", "")
        kind = setting_value(connection, "monitoring.webhook_format", "json") or "json"
    if not url:
        return None
    if wait:
        return _deliver(database, url, kind, event)
    sender = WEBHOOK_SEND or (lambda work: threading.Thread(target=work, name="webhook", daemon=True).start())
    sender(lambda: _deliver(database, url, kind, event))
    return None


def test_webhook(database: str) -> dict[str, Any]:
    outcome = notify_webhook(database, {"event": "test", "monitor": "", "value": "", "added": [], "removed": [], "time": utc_now()}, wait=True)
    if outcome is None:
        raise ValidationError("set a webhook first")
    return outcome
