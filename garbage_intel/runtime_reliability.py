"""Local, stdlib-only reliability primitives for parsers and analytical jobs.

Catalogue area 24, G-1153 through G-1165.  The neighbouring ideas are already
covered elsewhere and are deliberately *not* duplicated here: G-1151/G-1152 by
``tools/benchmark.py`` and G-1166/G-1167 by ``garbage_intel/schema_audit.py``.

This module is opt-in.  It does not import or modify the application database,
API, web layer or any existing parser.  It never opens a network connection,
spawns a process, executes input bytes or reads case content into metrics.
Job payloads and checkpoints are local JSON values supplied by the caller; the
caller decides what is safe to put in them.

Capabilities:

* a cooperative work budget with cancellation (G-1153);
* a persistent, recoverable SQLite job queue (G-1154);
* byte-exact parser checkpoints and resumable line readers (G-1155);
* pause/resume that refuses jobs holding external resources (G-1156);
* interactive-versus-batch priority lanes (G-1157);
* result-storage backpressure with high/low watermarks (G-1158);
* measurable read/parse/index/render stages (G-1159);
* local per-parser queue, latency and error metrics (G-1160);
* a metrics-only diagnostic report with no case content (G-1161);
* file-descriptor leak detection for long-running tests (G-1162);
* cooperative cancellation stress reads (G-1163);
* corruption probes for SQLite databases and ZIP evidence packages (G-1164);
* deterministic simulation and recovery of an interrupted import (G-1165).
"""

from __future__ import annotations

import gc
import hashlib
import io
import json
import math
import os
import random
import re
import sqlite3
import tempfile
import threading
import time
import uuid
import zipfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FORMAT_VERSION = 1

LANES = ("interactive", "batch")
LANE_PRIORITIES: dict[str, int] = {"interactive": 100, "batch": 0}
JOB_STATES = (
    "queued",
    "running",
    "paused",
    "interrupted",
    "completed",
    "failed",
    "cancelled",
)
ACTIVE_STATES = ("queued", "running", "paused", "interrupted")
STAGES = ("read", "parse", "index", "render")

MAX_JOBS = 10_000
MAX_NAME_CHARS = 96
MAX_ERROR_CHARS = 300
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_CHECKPOINT_BYTES = 16 * 1024
MAX_METRIC_KEYS = 512
MAX_CORRUPT_BYTES = 16 * 1024 * 1024
MAX_STRESS_CHUNKS = 100_000

_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}\Z")


class ReliabilityError(ValueError):
    """Base class for local, safe-to-display reliability failures."""


class BudgetExceeded(ReliabilityError):
    """A job consumed more cooperative work units than its budget allows."""

    def __init__(self, kind: str, value: int, limit: int) -> None:
        self.kind = kind
        self.value = value
        self.limit = limit
        super().__init__(f"{kind} budget exceeded: {value} > {limit}")


class JobCancelled(ReliabilityError):
    """A cooperative cancellation request was observed by a worker."""


class JobStateError(ReliabilityError):
    """A queue transition is not legal for the job's current state."""


class JobPreempted(JobStateError):
    """The job was paused, cancelled or recovered while a worker held it."""


class FdLeakError(ReliabilityError):
    """File-descriptor count grew beyond the configured tolerance."""


def _positive_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ReliabilityError(f"{name} must be a positive integer")
    return value


def _nonnegative_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ReliabilityError(f"{name} must be a non-negative integer")
    return value


def _clean_name(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReliabilityError(f"{name} must be a non-empty string")
    text = value.strip()
    if len(text) > MAX_NAME_CHARS or not _KEY_RE.fullmatch(text):
        raise ReliabilityError(f"{name} contains unsupported characters")
    return text


def _clean_error(value: object) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ReliabilityError("error must be a string")
    return value.replace("\x00", "")[:MAX_ERROR_CHARS]


def _json_bytes(value: Any, name: str, *, limit: int = MAX_PAYLOAD_BYTES) -> bytes:
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError) as error:
        raise ReliabilityError(f"{name} must be JSON-serialisable") from error
    if len(encoded) > limit:
        raise ReliabilityError(f"{name} exceeds {limit} bytes")
    return encoded


def _json_object(value: object, name: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ReliabilityError(f"{name} must be a JSON object")
    _json_bytes(value, name, limit=MAX_CHECKPOINT_BYTES)
    return dict(value)


def _decoded(value: object) -> Any:
    if not isinstance(value, str) or not value:
        return None
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return None


def _atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        dir=path.parent, prefix=".tmp-", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# G-1153: cooperative CPU/work budget
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class WorkBudget:
    """A countable unit budget; workers must call :meth:`request` themselves.

    This is deliberately *cooperative*: it does not pin a process to a CPU,
    send signals or kill threads.  A job that never poll cannot be stopped,
    which is why every loop in this module poll either the budget or an
    explicit ``probe`` callable.
    """

    max_units: int
    name: str = "job"
    used_units: int = field(default=0, init=False)
    _cancel: threading.Event = field(
        default_factory=threading.Event, init=False, repr=False
    )

    def __post_init__(self) -> None:
        self.max_units = _positive_int(self.max_units, "max_units")
        self.name = _clean_name(self.name, "name")

    @property
    def remaining(self) -> int:
        """Work units still available before the ceiling is reached."""

        return max(0, self.max_units - self.used_units)

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def cancel(self) -> None:
        """Request cooperative cancellation of the job using this budget."""

        self._cancel.set()

    def request(self, units: int = 1) -> None:
        """Charge ``units`` before doing the work, or raise.

        Cancellation is checked both before and after the accounting step so a
        concurrent ``cancel()`` cannot be missed by a worker already inside
        this method.
        """

        units = _positive_int(units, "units")
        if self.cancelled:
            raise JobCancelled(f"{self.name}: cancelled")
        total = self.used_units + units
        if total > self.max_units:
            raise BudgetExceeded("work", total, self.max_units)
        self.used_units = total
        if self.cancelled:
            raise JobCancelled(f"{self.name}: cancelled")

    def snapshot(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "max_units": self.max_units,
            "used_units": self.used_units,
            "remaining": self.remaining,
            "cancelled": self.cancelled,
        }


# ---------------------------------------------------------------------------
# G-1155: parser checkpoints and resumable line reads
# ---------------------------------------------------------------------------


class CheckpointStore:
    """Small JSON checkpoint files keyed by an opaque hash of the job id.

    The job id never becomes a path component, so caller-supplied values cannot
    escape the directory.  Writes are atomic; a partially written checkpoint is
    either fully present or indistinguishable from a miss.
    """

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def path_for(self, key: str) -> Path:
        key = _clean_name(key, "key")
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / f"{digest}.json"

    def save(self, key: str, checkpoint: Mapping[str, Any]) -> dict[str, Any]:
        value = _json_object(dict(checkpoint), "checkpoint")
        envelope = {
            "format_version": FORMAT_VERSION,
            "key": _clean_name(key, "key"),
            "checkpoint": value,
        }
        _atomic_write(
            self.path_for(key),
            _json_bytes(envelope, "checkpoint envelope"),
        )
        return value

    def load(self, key: str) -> dict[str, Any] | None:
        try:
            raw = json.loads(self.path_for(key).read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            return None
        if not isinstance(raw, dict) or raw.get("format_version") != FORMAT_VERSION:
            return None
        if raw.get("key") != key or not isinstance(raw.get("checkpoint"), dict):
            return None
        try:
            return _json_object(raw["checkpoint"], "checkpoint")
        except ReliabilityError:
            return None

    def clear(self, key: str) -> bool:
        try:
            self.path_for(key).unlink()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return False


def _line_checkpoint(offset: int, items: int) -> dict[str, Any]:
    return {"version": FORMAT_VERSION, "offset": offset, "items": items}


def checkpointed_lines(
    path: str | Path,
    *,
    checkpoint: Mapping[str, Any] | None = None,
    every: int = 50,
    budget: WorkBudget | None = None,
    probe: Callable[[], bool] | None = None,
    on_commit: Callable[[dict[str, Any]], None] | None = None,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield ``(line, checkpoint)`` pairs with byte-exact resume points.

    The checkpoint refers to the byte offset *after* the line just yielded, so
    a consumer that stops at any point can restart without duplicating a line.
    ``on_commit`` is called every ``every`` lines and once at clean EOF; a
    consumer that breaks early should persist the checkpoint of its last yield.
    Lines are read as bytes and decoded strictly, so ``tell()`` is always a
    byte offset.  No file is modified.
    """

    every = _positive_int(every, "every")
    if budget is not None and not isinstance(budget, WorkBudget):
        raise ReliabilityError("budget must be a WorkBudget")
    if probe is not None and not callable(probe):
        raise ReliabilityError("probe must be callable")
    if on_commit is not None and not callable(on_commit):
        raise ReliabilityError("on_commit must be callable")

    state = dict(checkpoint or {})
    offset = _nonnegative_int(state.get("offset", 0), "checkpoint offset")
    items = _nonnegative_int(state.get("items", 0), "checkpoint items")
    if state.get("version", FORMAT_VERSION) != FORMAT_VERSION:
        raise ReliabilityError("unsupported checkpoint version")

    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"not a regular file: {path}")
    with source.open("rb") as handle:
        handle.seek(offset)
        while True:
            if budget is not None:
                budget.request()
            if probe is not None and probe():
                raise JobCancelled("line reader cancelled")
            raw = handle.readline()
            if not raw:
                break
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ReliabilityError("line is not valid UTF-8") from error
            items += 1
            offset += len(raw)
            point = _line_checkpoint(offset, items)
            yield line, point
            if on_commit is not None and items % every == 0:
                on_commit(point)
        if on_commit is not None and items % every != 0:
            on_commit(_line_checkpoint(offset, items))


# ---------------------------------------------------------------------------
# G-1154 / G-1156 / G-1157 / G-1165: persistent job queue
# ---------------------------------------------------------------------------


class JobQueue:
    """A local SQLite queue whose state survives a restart.

    Every method opens its own short-lived connection, so a queue object can be
    recreated from its file path after a crash.  Leases use wall-clock time
    (``time.time`` by default) rather than a process-local monotonic clock, so
    an orphaned job from a previous process can be detected by :meth:`recover`.

    Payloads are JSON values, not bytes: this module neither reads evidence
    content nor writes it to the queue.  A job flagged ``external_resource``
    cannot be paused, because the queue has no way to release a caller-owned
    handle safely.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        lease_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.path = Path(path)
        if isinstance(lease_seconds, bool) or not isinstance(
            lease_seconds, (int, float)
        ) or not math.isfinite(float(lease_seconds)) or lease_seconds <= 0:
            raise ReliabilityError("lease_seconds must be a positive number")
        self.lease_seconds = float(lease_seconds)
        self.clock = clock or time.time
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS jobs (
                       id TEXT PRIMARY KEY,
                       kind TEXT NOT NULL,
                       payload TEXT NOT NULL,
                       state TEXT NOT NULL,
                       lane TEXT NOT NULL,
                       priority INTEGER NOT NULL,
                       enqueue_seq INTEGER NOT NULL,
                       checkpoint TEXT,
                       external_resource INTEGER NOT NULL,
                       owner TEXT,
                       lease_expires REAL,
                       attempts INTEGER NOT NULL,
                       created_at REAL NOT NULL,
                       updated_at REAL NOT NULL,
                       error TEXT NOT NULL
                   )"""
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS jobs_ordering "
                "ON jobs(state, lane, priority, enqueue_seq)"
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA busy_timeout = 5000")
            yield connection
        finally:
            connection.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                connection.execute("ROLLBACK")
                raise
            else:
                connection.execute("COMMIT")

    @staticmethod
    def _as_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        return {
            "id": row["id"],
            "kind": row["kind"],
            "payload": _decoded(row["payload"]) or {},
            "state": row["state"],
            "lane": row["lane"],
            "priority": int(row["priority"]),
            "enqueue_seq": int(row["enqueue_seq"]),
            "checkpoint": _decoded(row["checkpoint"]),
            "external_resource": bool(row["external_resource"]),
            "owner": row["owner"],
            "lease_expires": row["lease_expires"],
            "attempts": int(row["attempts"]),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
            "error": row["error"],
        }

    def _now(self, now: float | None) -> float:
        value = self.clock() if now is None else now
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ReliabilityError("now must be a number")
        return float(value)

    @staticmethod
    def _recover_locked(connection: sqlite3.Connection, now: float) -> int:
        cursor = connection.execute(
            """UPDATE jobs SET state = 'interrupted', owner = NULL,
                               lease_expires = NULL, updated_at = ?
               WHERE state = 'running'
                 AND (lease_expires IS NULL OR lease_expires <= ?)""",
            (now, now),
        )
        return int(cursor.rowcount)

    @staticmethod
    def _guard_running(
        connection: sqlite3.Connection, job_id: str, worker_id: str | None
    ) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM jobs WHERE id = ?", (job_id,)
        ).fetchone()
        if row is None:
            raise JobStateError(f"unknown job: {job_id}")
        if row["state"] in ("paused", "interrupted", "cancelled"):
            raise JobPreempted(f"job {job_id} is {row['state']}")
        if row["state"] != "running":
            raise JobStateError(f"job {job_id} is {row['state']}")
        if worker_id is not None and row["owner"] != worker_id:
            raise JobStateError(f"job {job_id} is owned by another worker")
        return row

    # -- creation and recovery -------------------------------------------

    def enqueue(
        self,
        kind: str,
        payload: Mapping[str, Any] | None = None,
        *,
        lane: str = "batch",
        priority: int | None = None,
        checkpoint: Mapping[str, Any] | None = None,
        external_resource: bool = False,
    ) -> dict[str, Any]:
        """Add one job and return its row.

        Interactive jobs are served before batch jobs regardless of arrival
        order; within a lane, higher priority and then older enqueue sequence
        win.  An explicit ``priority`` overrides the lane default.
        """

        kind = _clean_name(kind, "kind")
        if lane not in LANES:
            raise ReliabilityError(f"lane must be one of {', '.join(LANES)}")
        if priority is None:
            priority = LANE_PRIORITIES[lane]
        if isinstance(priority, bool) or not isinstance(priority, int) or not -100 <= priority <= 100:
            raise ReliabilityError("priority must be between -100 and 100")
        if not isinstance(external_resource, bool):
            raise ReliabilityError("external_resource must be a boolean")
        payload_bytes = _json_bytes(dict(payload or {}), "payload")
        checkpoint_bytes = (
            _json_bytes(dict(checkpoint), "checkpoint", limit=MAX_CHECKPOINT_BYTES)
            if checkpoint is not None
            else None
        )
        job_id = uuid.uuid4().hex
        now = self._now(None)
        with self._write() as connection:
            sequence = int(
                connection.execute(
                    "SELECT COALESCE(MAX(enqueue_seq), 0) + 1 FROM jobs"
                ).fetchone()[0]
            )
            if sequence > MAX_JOBS:
                raise ReliabilityError(f"at most {MAX_JOBS} jobs are tracked")
            connection.execute(
                """INSERT INTO jobs (id, kind, payload, state, lane, priority,
                                     enqueue_seq, checkpoint, external_resource,
                                     owner, lease_expires, attempts, created_at,
                                     updated_at, error)
                   VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?, NULL, NULL, 0, ?, ?, '')""",
                (
                    job_id,
                    kind,
                    payload_bytes.decode("utf-8"),
                    lane,
                    priority,
                    sequence,
                    checkpoint_bytes.decode("utf-8") if checkpoint_bytes else None,
                    1 if external_resource else 0,
                    now,
                    now,
                ),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    def recover(self, *, now: float | None = None) -> int:
        """Mark running jobs with an expired lease as ``interrupted``.

        Finished work is never lost: a checkpoint written before the crash is
        kept, and :meth:`requeue_interrupted` makes the job claimable again.
        """

        moment = self._now(now)
        with self._write() as connection:
            return self._recover_locked(connection, moment)

    def claim(self, worker_id: str, *, now: float | None = None) -> dict[str, Any] | None:
        """Atomically take the next queued job and give the caller a lease."""

        worker = _clean_name(worker_id, "worker_id")
        moment = self._now(now)
        with self._write() as connection:
            self._recover_locked(connection, moment)
            row = connection.execute(
                """SELECT * FROM jobs WHERE state = 'queued'
                   ORDER BY (lane = 'interactive') DESC, priority DESC,
                            enqueue_seq ASC LIMIT 1"""
            ).fetchone()
            if row is None:
                return None
            connection.execute(
                """UPDATE jobs SET state = 'running', owner = ?,
                                   lease_expires = ?, attempts = attempts + 1,
                                   updated_at = ?, error = ''
                   WHERE id = ?""",
                (worker, moment + self.lease_seconds, moment, row["id"]),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (row["id"],)).fetchone()
            )  # type: ignore[return-value]

    def heartbeat(
        self, job_id: str, worker_id: str, *, now: float | None = None
    ) -> dict[str, Any]:
        """Renew the lease; raise if the job was paused, cancelled or stolen."""

        worker = _clean_name(worker_id, "worker_id")
        moment = self._now(now)
        with self._write() as connection:
            self._guard_running(connection, job_id, worker)
            connection.execute(
                "UPDATE jobs SET lease_expires = ?, updated_at = ? WHERE id = ?",
                (moment + self.lease_seconds, moment, job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    def checkpoint(
        self, job_id: str, worker_id: str, state: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Persist a bounded JSON checkpoint for a leased job."""

        worker = _clean_name(worker_id, "worker_id")
        encoded = _json_bytes(dict(state), "checkpoint", limit=MAX_CHECKPOINT_BYTES)
        with self._write() as connection:
            self._guard_running(connection, job_id, worker)
            connection.execute(
                "UPDATE jobs SET checkpoint = ?, updated_at = ? WHERE id = ?",
                (encoded.decode("utf-8"), self._now(None), job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    def complete(
        self, job_id: str, worker_id: str, *, now: float | None = None
    ) -> dict[str, Any]:
        worker = _clean_name(worker_id, "worker_id")
        moment = self._now(now)
        with self._write() as connection:
            self._guard_running(connection, job_id, worker)
            connection.execute(
                """UPDATE jobs SET state = 'completed', owner = NULL,
                                   lease_expires = NULL, error = '', updated_at = ?
                   WHERE id = ?""",
                (moment, job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    def fail(
        self, job_id: str, worker_id: str, error: object, *, now: float | None = None
    ) -> dict[str, Any]:
        worker = _clean_name(worker_id, "worker_id")
        message = _clean_error(error)
        moment = self._now(now)
        with self._write() as connection:
            self._guard_running(connection, job_id, worker)
            connection.execute(
                """UPDATE jobs SET state = 'failed', owner = NULL,
                                   lease_expires = NULL, error = ?, updated_at = ?
                   WHERE id = ?""",
                (message, moment, job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    # -- pausing, priorities and cancellation ----------------------------

    def pause(self, job_id: str, worker_id: str | None = None) -> dict[str, Any]:
        """Pause a queued or leased job; leased workers are preempted.

        Jobs that declare an external resource are refused: pausing them could
        leave a caller-owned handle open with no way to hand it back safely.
        """

        worker = _clean_name(worker_id, "worker_id") if worker_id is not None else None
        with self._write() as connection:
            row = connection.execute(
                "SELECT * FROM jobs WHERE id = ?", (job_id,)
            ).fetchone()
            if row is None:
                raise JobStateError(f"unknown job: {job_id}")
            if row["external_resource"]:
                raise JobStateError("jobs holding external resources cannot be paused")
            if row["state"] not in ("queued", "running"):
                raise JobStateError(f"cannot pause a {row['state']} job")
            if worker is not None and row["owner"] != worker:
                raise JobStateError(f"job {job_id} is owned by another worker")
            connection.execute(
                """UPDATE jobs SET state = 'paused', owner = NULL,
                                   lease_expires = NULL, updated_at = ? WHERE id = ?""",
                (self._now(None), job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    def resume(self, job_id: str) -> dict[str, Any]:
        """Return a paused job to its lane, preserving its checkpoint."""

        with self._write() as connection:
            row = connection.execute(
                "SELECT state FROM jobs WHERE id = ?", (job_id,)
            ).fetchone()
            if row is None:
                raise JobStateError(f"unknown job: {job_id}")
            if row["state"] != "paused":
                raise JobStateError("only paused jobs can be resumed")
            connection.execute(
                "UPDATE jobs SET state = 'queued', updated_at = ? WHERE id = ?",
                (self._now(None), job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    def requeue_interrupted(self, job_id: str) -> dict[str, Any]:
        """Make a recovered job claimable again without clearing its checkpoint."""

        with self._write() as connection:
            row = connection.execute(
                "SELECT state FROM jobs WHERE id = ?", (job_id,)
            ).fetchone()
            if row is None:
                raise JobStateError(f"unknown job: {job_id}")
            if row["state"] != "interrupted":
                raise JobStateError("only interrupted jobs can be requeued")
            connection.execute(
                "UPDATE jobs SET state = 'queued', updated_at = ? WHERE id = ?",
                (self._now(None), job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    def cancel(self, job_id: str) -> dict[str, Any]:
        with self._write() as connection:
            row = connection.execute(
                "SELECT state FROM jobs WHERE id = ?", (job_id,)
            ).fetchone()
            if row is None:
                raise JobStateError(f"unknown job: {job_id}")
            if row["state"] not in ACTIVE_STATES:
                raise JobStateError(f"cannot cancel a {row['state']} job")
            connection.execute(
                """UPDATE jobs SET state = 'cancelled', owner = NULL,
                                   lease_expires = NULL, updated_at = ? WHERE id = ?""",
                (self._now(None), job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    def simulate_crash(self, job_id: str, worker_id: str) -> dict[str, Any]:
        """Deterministically simulate a worker dying before finishing a job.

        The lease is expired without a ``complete``/``fail`` call, exactly as if
        the process had been killed.  The next :meth:`claim` or :meth:`recover`
        turns the row into ``interrupted``.  No process is spawned or killed.
        """

        worker = _clean_name(worker_id, "worker_id")
        with self._write() as connection:
            self._guard_running(connection, job_id, worker)
            connection.execute(
                "UPDATE jobs SET lease_expires = 0, updated_at = ? WHERE id = ?",
                (self._now(None), job_id),
            )
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )  # type: ignore[return-value]

    # -- inspection -------------------------------------------------------

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            return self._as_row(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            )

    def list_jobs(
        self, state: str | None = None, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        limit = _positive_int(limit, "limit")
        if state is not None and state not in JOB_STATES:
            raise ReliabilityError(f"unknown job state: {state}")
        query = "SELECT * FROM jobs"
        parameters: tuple[Any, ...] = ()
        if state is not None:
            query += " WHERE state = ?"
            parameters = (state,)
        query += " ORDER BY enqueue_seq ASC LIMIT ?"
        with self._connect() as connection:
            rows = connection.execute(query, (*parameters, limit)).fetchall()
        return [self._as_row(row) for row in rows]  # type: ignore[misc]

    def stats(self) -> dict[str, Any]:
        """Return state counts only: no payload, checkpoint or error text."""

        counts = {state: 0 for state in JOB_STATES}
        with self._connect() as connection:
            for row in connection.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state"):
                if row[0] in counts:
                    counts[row[0]] = int(row[1])
        counts["total"] = sum(counts.values())
        return counts


# ---------------------------------------------------------------------------
# G-1158: backpressure for result storage
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Backpressure:
    """Hysteretic admission control measured in abstract storage units.

    Once the high watermark is crossed the gate stays ``paused`` until the load
    falls to the low watermark, preventing rapid open/close flapping.  The class
    is passive: it reports state and rejects admissions, it never blocks or
    sleeps in a caller's thread.
    """

    high_watermark: int
    low_watermark: int
    current: int = 0
    state: str = "open"
    admitted: int = 0
    rejected: int = 0
    transitions: int = 0

    def __post_init__(self) -> None:
        self.high_watermark = _positive_int(self.high_watermark, "high_watermark")
        self.low_watermark = _nonnegative_int(self.low_watermark, "low_watermark")
        if self.low_watermark >= self.high_watermark:
            raise ReliabilityError("low_watermark must be below high_watermark")
        self.current = _nonnegative_int(self.current, "current")
        if self.current > self.high_watermark:
            raise ReliabilityError("current cannot exceed high_watermark")
        self.admitted = _nonnegative_int(self.admitted, "admitted")
        self.rejected = _nonnegative_int(self.rejected, "rejected")
        self.transitions = _nonnegative_int(self.transitions, "transitions")
        if self.state not in ("open", "paused"):
            raise ReliabilityError("state must be 'open' or 'paused'")

    def observe(self, depth: int) -> str:
        """Update the gate from an externally measured queue depth."""

        depth = _nonnegative_int(depth, "depth")
        if self.state == "paused":
            if depth <= self.low_watermark:
                self.state = "open"
                self.transitions += 1
        elif depth >= self.high_watermark:
            self.state = "paused"
            self.transitions += 1
        return self.state

    def admit(self, size: int = 1) -> bool:
        """Reserve ``size`` units, returning ``False`` when under backpressure."""

        size = _positive_int(size, "size")
        if self.state == "paused" or self.current + size > self.high_watermark:
            self.state = "paused"
            self.rejected += 1
            return False
        self.current += size
        self.admitted += 1
        return True

    def release(self, size: int = 1) -> str:
        """Return reserved units and apply low-watermark hysteresis."""

        size = _positive_int(size, "size")
        self.current = max(0, self.current - size)
        return self.observe(self.current)

    def snapshot(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "current": self.current,
            "high_watermark": self.high_watermark,
            "low_watermark": self.low_watermark,
            "admitted": self.admitted,
            "rejected": self.rejected,
            "transitions": self.transitions,
        }


# ---------------------------------------------------------------------------
# G-1159 / G-1160 / G-1161: stages, metrics and metrics-only diagnostics
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _StageMetric:
    calls: int = 0
    errors: int = 0
    total_ms: float = 0.0
    max_ms: float = 0.0


class MetricsRegistry:
    """In-memory counters and stage timings keyed by parser and metric name.

    Values are aggregates only.  Keys are restricted to a technical alphabet
    and the registry never accepts a free-text value, which lets
    :func:`diagnostic_report` prove that a report carries no case content.
    """

    def __init__(self) -> None:
        self._stages: dict[tuple[str, str], _StageMetric] = {}
        self._counters: dict[tuple[str, str], int] = {}

    @staticmethod
    def _key(value: object, label: str) -> str:
        if not isinstance(value, str) or not _KEY_RE.fullmatch(value):
            raise ReliabilityError(f"{label} must be a short technical identifier")
        return value

    def record_stage(
        self, parser: str, stage: str, elapsed_seconds: float, *, error: bool = False
    ) -> None:
        parser = self._key(parser, "parser")
        if stage not in STAGES:
            raise ReliabilityError(f"stage must be one of {', '.join(STAGES)}")
        if isinstance(elapsed_seconds, bool) or not isinstance(
            elapsed_seconds, (int, float)
        ) or not math.isfinite(float(elapsed_seconds)) or elapsed_seconds < 0:
            raise ReliabilityError("elapsed_seconds must be a non-negative number")
        if not isinstance(error, bool):
            raise ReliabilityError("error must be a boolean")
        metric = self._stages.setdefault((parser, stage), _StageMetric())
        milliseconds = float(elapsed_seconds) * 1000.0
        metric.calls += 1
        metric.errors += 1 if error else 0
        metric.total_ms += milliseconds
        metric.max_ms = max(metric.max_ms, milliseconds)

    def increment(self, parser: str, metric: str, amount: int = 1) -> None:
        parser = self._key(parser, "parser")
        metric = self._key(metric, "metric")
        amount = _positive_int(amount, "amount")
        if len(self._counters) >= MAX_METRIC_KEYS and (parser, metric) not in self._counters:
            raise ReliabilityError("too many metric keys")
        key = (parser, metric)
        self._counters[key] = self._counters.get(key, 0) + amount

    def snapshot(self) -> dict[str, Any]:
        parsers: dict[str, dict[str, Any]] = {}
        for (parser, stage), metric in sorted(self._stages.items()):
            entry = parsers.setdefault(parser, {"stages": {}, "counters": {}})
            entry["stages"][stage] = {
                "calls": metric.calls,
                "errors": metric.errors,
                "error_rate": round(metric.errors / metric.calls, 6),
                "total_ms": round(metric.total_ms, 3),
                "mean_ms": round(metric.total_ms / metric.calls, 3),
                "max_ms": round(metric.max_ms, 3),
            }
        for (parser, name), value in sorted(self._counters.items()):
            entry = parsers.setdefault(parser, {"stages": {}, "counters": {}})
            entry["counters"][name] = value
        for entry in parsers.values():
            calls = sum(item["calls"] for item in entry["stages"].values())
            errors = sum(item["errors"] for item in entry["stages"].values())
            entry["calls"] = calls
            entry["errors"] = errors
            entry["error_rate"] = round(errors / calls, 6) if calls else 0.0
        totals = {
            "calls": sum(entry["calls"] for entry in parsers.values()),
            "errors": sum(entry["errors"] for entry in parsers.values()),
        }
        totals["error_rate"] = (
            round(totals["errors"] / totals["calls"], 6) if totals["calls"] else 0.0
        )
        return {"parsers": parsers, "totals": totals}


def run_pipeline(
    stages: Sequence[tuple[str, Callable[[Any], Any]]],
    initial: Any,
    *,
    parser: str,
    metrics: MetricsRegistry,
    budget: WorkBudget | None = None,
) -> Any:
    """Run named stages in order and record a timing for each one.

    The stage names are restricted to ``read``, ``parse``, ``index`` and
    ``render`` so the report has a stable shape.  Exceptions are recorded as
    errors and re-raised unchanged; no input value is stored in metrics.
    """

    if not isinstance(stages, Sequence) or not stages:
        raise ReliabilityError("at least one stage is required")
    if not isinstance(metrics, MetricsRegistry):
        raise ReliabilityError("metrics must be a MetricsRegistry")
    if budget is not None and not isinstance(budget, WorkBudget):
        raise ReliabilityError("budget must be a WorkBudget")
    value = initial
    for name, function in stages:
        if name not in STAGES:
            raise ReliabilityError(f"stage must be one of {', '.join(STAGES)}")
        if not callable(function):
            raise ReliabilityError(f"stage {name} must be callable")
        started = time.perf_counter()
        try:
            if budget is not None:
                budget.request()
            value = function(value)
        except BaseException:
            metrics.record_stage(
                parser, name, time.perf_counter() - started, error=True
            )
            raise
        metrics.record_stage(parser, name, time.perf_counter() - started)
    return value


_ALLOWED_REPORT_STRINGS = frozenset({"metrics-only", "ok", "paused", "open"})


def _assert_metrics_only(value: Any) -> None:
    """Reject anything that could carry case content into a diagnostic report."""

    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not (
                _KEY_RE.fullmatch(key) or key in _ALLOWED_REPORT_STRINGS
            ):
                raise ReliabilityError("diagnostic report has a non-technical key")
            _assert_metrics_only(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_metrics_only(item)
    elif isinstance(value, str):
        if value not in _ALLOWED_REPORT_STRINGS:
            raise ReliabilityError("diagnostic report contains free text")
    elif isinstance(value, (int, float, bool)) or value is None:
        return
    else:
        raise ReliabilityError("diagnostic report contains a non-metric value")


def diagnostic_report(queue: JobQueue, metrics: MetricsRegistry) -> dict[str, Any]:
    """Build a report made exclusively of queue and metric aggregates.

    It contains no payloads, checkpoints, error strings, file paths or case
    identifiers.  The guard runs on the finished object so a future change that
    starts leaking text fails loudly instead of silently exporting content.
    """

    if not isinstance(queue, JobQueue) or not isinstance(metrics, MetricsRegistry):
        raise ReliabilityError("diagnostic_report needs a JobQueue and MetricsRegistry")
    snapshot = metrics.snapshot()
    report = {
        "mode": "metrics-only",
        "format_version": FORMAT_VERSION,
        "content_collected": False,
        "queue": queue.stats(),
        "parsers": snapshot["parsers"],
        "totals": snapshot["totals"],
    }
    _assert_metrics_only(report)
    return report


# ---------------------------------------------------------------------------
# G-1162: file-descriptor leak detection
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FdSample:
    count: int
    method: str


def _count_descriptors() -> FdSample:
    """Count open descriptors with /proc (Linux) or /dev/fd (macOS, BSD),
    else with ``gc``."""

    for directory, method in ((Path("/proc/self/fd"), "proc"), (Path("/dev/fd"), "dev-fd")):
        if directory.is_dir():
            try:
                return FdSample(len(os.listdir(directory)), method)
            except OSError:
                pass
    gc.collect()
    # One open file is several IOBase objects (FileIO under a buffer under a
    # text wrapper): count distinct descriptors, not wrapper objects.
    descriptors: set[int] = set()
    unnumbered = 0
    for item in gc.get_objects():
        if isinstance(item, io.IOBase) and not item.closed:
            try:
                descriptors.add(item.fileno())
            except (OSError, ValueError, io.UnsupportedOperation):
                unnumbered += 1
    return FdSample(len(descriptors) + unnumbered, "gc")


class FdLeakDetector:
    """Context manager that compares descriptor counts across a code block.

    A garbage collection is forced before each sample so short-lived objects
    awaiting finalisation do not look like leaks.  The detector reports counts
    only: it never records descriptor targets, paths or command lines.
    """

    def __init__(self, *, tolerance: int = 0) -> None:
        self.tolerance = _nonnegative_int(tolerance, "tolerance")
        self.baseline: FdSample | None = None
        self.last_report: dict[str, Any] | None = None

    def sample(self) -> FdSample:
        return _count_descriptors()

    def compare(self, before: FdSample, after: FdSample) -> dict[str, Any]:
        delta = after.count - before.count
        report = {
            "before": before.count,
            "after": after.count,
            "delta": delta,
            "tolerance": self.tolerance,
            "method": after.method,
            "leaked": delta > self.tolerance,
        }
        return report

    def __enter__(self) -> FdLeakDetector:
        self.baseline = self.sample()
        self.last_report = None
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        if self.baseline is None:
            return False
        report = self.compare(self.baseline, self.sample())
        self.last_report = report
        # Do not mask an exception raised by the code under test.
        if exc_type is None and report["leaked"]:
            raise FdLeakError(
                f"file descriptors grew by {report['delta']} "
                f"({report['before']} -> {report['after']})"
            )
        return False


# ---------------------------------------------------------------------------
# G-1163: cancellation stress reads
# ---------------------------------------------------------------------------


def stress_read(
    path: str | Path,
    *,
    chunk_bytes: int = 4096,
    max_chunks: int = MAX_STRESS_CHUNKS,
    cancel_after_chunks: int | None = None,
    budget: WorkBudget | None = None,
    probe: Callable[[int, int], bool] | None = None,
) -> dict[str, Any]:
    """Read a local file in bounded chunks, stopping cooperatively.

    Intended for stress tests that cancel a reader part-way through a large
    synthetic file.  ``probe(chunks, bytes_read)`` is polled before each read;
    a ``True`` result stops the loop without raising.  A budget, when supplied,
    can raise :class:`BudgetExceeded` or :class:`JobCancelled` instead.  The
    file is always closed by the ``with`` block.
    """

    chunk_bytes = _positive_int(chunk_bytes, "chunk_bytes")
    if chunk_bytes > 1024 * 1024:
        raise ReliabilityError("chunk_bytes cannot exceed 1 MiB")
    max_chunks = _positive_int(max_chunks, "max_chunks")
    if cancel_after_chunks is not None:
        cancel_after_chunks = _nonnegative_int(cancel_after_chunks, "cancel_after_chunks")
    if budget is not None and not isinstance(budget, WorkBudget):
        raise ReliabilityError("budget must be a WorkBudget")
    if probe is not None and not callable(probe):
        raise ReliabilityError("probe must be callable")
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"not a regular file: {path}")

    started = time.perf_counter()
    chunks = 0
    bytes_read = 0
    cancelled = False
    exhausted = False
    with source.open("rb") as handle:
        while chunks < max_chunks:
            if budget is not None:
                budget.request()
            if probe is not None and probe(chunks, bytes_read):
                cancelled = True
                break
            if cancel_after_chunks is not None and chunks >= cancel_after_chunks:
                cancelled = True
                break
            block = handle.read(chunk_bytes)
            if not block:
                exhausted = True
                break
            chunks += 1
            bytes_read += len(block)
            if len(block) < chunk_bytes:
                exhausted = True
    return {
        "chunks": chunks,
        "bytes_read": bytes_read,
        "cancelled": cancelled,
        "exhausted": exhausted,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


# ---------------------------------------------------------------------------
# G-1164: corruption probes
# ---------------------------------------------------------------------------


def corrupt_copy(
    source: str | Path,
    destination: str | Path,
    *,
    mode: str = "truncate",
    fraction: float = 0.5,
    seed: int = 1164,
) -> Path:
    """Write a deliberately damaged copy of a local file for negative tests.

    Modes are ``truncate``, ``zero_header`` and ``flip``.  The original is only
    read; the copy is written atomically through a temporary file.  Inputs above
    ``MAX_CORRUPT_BYTES`` are refused before being read.
    """

    if mode not in ("truncate", "zero_header", "flip"):
        raise ReliabilityError("mode must be truncate, zero_header or flip")
    if isinstance(fraction, bool) or not isinstance(fraction, (int, float)) or not 0 < float(fraction) < 1:
        raise ReliabilityError("fraction must be between 0 and 1")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ReliabilityError("seed must be an integer")
    original = Path(source)
    if not original.is_file():
        raise FileNotFoundError(f"not a regular file: {source}")
    size = original.stat().st_size
    if size < 1 or size > MAX_CORRUPT_BYTES:
        raise ReliabilityError("source size is outside the corruption budget")
    data = bytearray(original.read_bytes())
    if mode == "truncate":
        data = data[: max(1, int(len(data) * float(fraction)))]
    elif mode == "zero_header":
        data[: min(16, len(data))] = b"\x00" * min(16, len(data))
    else:
        rng = random.Random(seed)
        for _ in range(min(8, len(data))):
            index = rng.randrange(len(data))
            data[index] ^= 0xFF
    target = Path(destination)
    _atomic_write(target, bytes(data))
    return target


def check_sqlite_integrity(path: str | Path) -> dict[str, Any]:
    """Run SQLite's integrity check on a read-only connection.

    A damaged or unreadable file returns ``ok=False`` and a short reason; it
    never raises a raw SQLite exception to a caller or test.
    """

    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"not a regular file: {path}")
    try:
        uri = f"{source.resolve().as_uri()}?mode=ro"
        connection = sqlite3.connect(uri, uri=True)
        try:
            rows = connection.execute("PRAGMA integrity_check").fetchall()
        finally:
            connection.close()
        result = [str(row[0]) for row in rows]
        ok = result == ["ok"]
        return {"ok": ok, "result": result[:10] if not ok else ["ok"]}
    except (sqlite3.Error, OSError, ValueError) as error:
        return {"ok": False, "result": [_clean_error(str(error)) or "unreadable"]}
sqlite_integrity = check_sqlite_integrity  # W8-FIX-01: compat alias for the pre-disambiguation name


def zip_integrity(path: str | Path) -> dict[str, Any]:
    """Check a ZIP package's central directory and CRCs without extracting it."""

    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"not a regular file: {path}")
    try:
        with zipfile.ZipFile(source) as archive:
            members = archive.infolist()
            bad = archive.testzip()
        return {
            "ok": bad is None,
            "member_count": len(members),
            "bad_member": bad if isinstance(bad, str) else None,
        }
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as error:
        return {"ok": False, "member_count": 0, "bad_member": None, "error": _clean_error(str(error))}


def package_integrity(path: str | Path, *, kind: str = "sqlite") -> dict[str, Any]:
    """Dispatch to the SQLite or ZIP probe depending on ``kind``."""

    if kind == "sqlite":
        return check_sqlite_integrity(path)
    if kind == "zip":
        return zip_integrity(path)
    raise ReliabilityError("kind must be 'sqlite' or 'zip'")


__all__ = [
    "FORMAT_VERSION",
    "LANES",
    "STAGES",
    "ReliabilityError",
    "BudgetExceeded",
    "JobCancelled",
    "JobStateError",
    "JobPreempted",
    "FdLeakError",
    "WorkBudget",
    "CheckpointStore",
    "checkpointed_lines",
    "JobQueue",
    "Backpressure",
    "MetricsRegistry",
    "run_pipeline",
    "diagnostic_report",
    "FdSample",
    "FdLeakDetector",
    "stress_read",
    "corrupt_copy",
    "check_sqlite_integrity", "sqlite_integrity",
    "zip_integrity",
    "package_integrity",
]
