"""Self-contained reliability and compatibility controls (G-1168 .. G-1184).

This module implements the gaps of catalog area 24 that were not already
covered by :mod:`garbage_intel.schema_audit` (G-1172),
:mod:`garbage_intel.parser_cache` (G-1178/G-1179) and
:mod:`garbage_intel.parser_limits` (G-1182/G-1183). It is standard-library
only, never opens a network connection, never reads personal data and never
changes an existing parser, public API, database schema or web route.

Groups of controls:

* Python and platform compatibility (G-1168, G-1169, G-1170);
* SQLite benchmarking and safe compaction after a validated backup
  (G-1171, G-1173);
* storage accounting and evidence moves with a verifiable plan
  (G-1174, G-1175);
* external-volume disconnect handling (G-1176, G-1177);
* parser timeouts, subprocess isolation and reference-loop detection
  (G-1180, G-1181, G-1184).

Every entry point is opt in: importing this module has no side effects and no
existing caller is affected. See ``docs/W3_24B.md``.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import platform
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

SCHEMA_VERSION = 1

MIN_PYTHON = (3, 10)
MAX_TESTED_PYTHON = (3, 14)
SUPPORTED_SYSTEMS = frozenset({"Linux", "Windows", "Darwin"})
DEFAULT_HASH_CHUNK = 64 * 1024


class ResilienceError(Exception):
    """Base class for errors raised by the reliability controls."""


class BackupValidationError(ResilienceError):
    """A proposed backup is not a valid, current copy of a database."""


class LimitsError(ResilienceError):
    """A caller-supplied bound was invalid or exceeded."""


class PlanError(ResilienceError):
    """An evidence plan is malformed, stale or unsafe to execute."""


class VolumeUnavailableError(ResilienceError):
    """An external volume disappeared while it was being used."""

    def __init__(self, root: str, state: dict[str, Any]) -> None:
        self.root = root
        self.state = state
        super().__init__(f"external volume unavailable: {root}")


class TimeoutExpiredError(ResilienceError):
    """A cooperative parser deadline elapsed."""


class ReferenceLoopError(ResilienceError):
    """A structured value contains a cycle on the current path."""

    def __init__(self, path: str, depth: int) -> None:
        self.path = path
        self.depth = depth
        super().__init__(f"reference loop at {path} (depth {depth})")


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _as_path(value: str | os.PathLike[str]) -> Path:
    return Path(value)


def _int(value: object, name: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _version_text(version: tuple[int, ...]) -> str:
    return ".".join(str(part) for part in version)


# ---------------------------------------------------------------------------
# G-1168: supported Python versions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FeatureProbe:
    """A stdlib feature the project relies on, with its introduction version."""

    name: str
    module: str
    attribute: str
    minimum: tuple[int, int]
    required: bool = True


FEATURE_PROBES: tuple[FeatureProbe, ...] = (
    FeatureProbe("dataclass", "dataclasses", "dataclass", (3, 7)),
    FeatureProbe("zoneinfo", "zoneinfo", "ZoneInfo", (3, 9)),
    FeatureProbe("graphlib", "graphlib", "TopologicalSorter", (3, 9)),
    FeatureProbe("functools.cache", "functools", "cache", (3, 9)),
    FeatureProbe("typing.ParamSpec", "typing", "ParamSpec", (3, 10)),
    FeatureProbe("tomllib", "tomllib", "load", (3, 11), required=False),
    FeatureProbe("datetime.UTC", "datetime", "UTC", (3, 11), required=False),
)


def check_python_version(version: tuple[int, int, int]) -> dict[str, Any]:
    """Compare a version tuple with the declared support window, purely."""

    if len(version) != 3 or any(
        isinstance(part, bool) or not isinstance(part, int) or part < 0
        for part in version
    ):
        raise ValueError("version must be a triple of non-negative integers")
    return {
        "version": _version_text(version),
        "minimum": _version_text(MIN_PYTHON),
        "maximum_tested": _version_text(MAX_TESTED_PYTHON),
        "at_least_minimum": tuple(version) >= MIN_PYTHON,
        "within_tested_window": MIN_PYTHON <= tuple(version) <= MAX_TESTED_PYTHON,
    }


def syntax_compatibility(
    paths: str | os.PathLike[str] | Iterable[str | os.PathLike[str]] | None = None,
    *,
    minimum: tuple[int, int] = MIN_PYTHON,
) -> dict[str, Any]:
    """Parse Python sources with the grammar of the oldest supported version.

    ``paths`` may be a directory (scanned recursively for ``*.py``), a single
    file, an iterable of either, or ``None`` for this package. Only source text
    is read; nothing is imported or executed.
    """

    if not isinstance(minimum, tuple) or len(minimum) != 2 or any(
        isinstance(part, bool) or not isinstance(part, int) or part < 0
        for part in minimum
    ):
        raise ValueError("minimum must be a (major, minor) tuple")
    if paths is None:
        targets: list[Path] = [Path(__file__).resolve().parent]
    elif isinstance(paths, (str, os.PathLike)):
        targets = [_as_path(paths)]
    else:
        targets = [_as_path(item) for item in paths]

    sources: list[Path] = []
    for target in targets:
        if target.is_dir():
            for source in sorted(target.rglob("*.py")):
                if source.is_file():
                    sources.append(source)
        elif target.is_file():
            sources.append(target)
        else:
            raise FileNotFoundError(f"source path does not exist: {target}")

    incompatible: list[dict[str, str]] = []
    for source in sources:
        try:
            text = source.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        try:
            ast.parse(text, filename=str(source), feature_version=minimum)
        except SyntaxError as exc:
            incompatible.append(
                {
                    "path": str(source),
                    "line": str(exc.lineno or 0),
                    "reason": str(exc.msg or "syntax error"),
                }
            )
    return {
        "minimum": _version_text(minimum),
        "checked_files": len(sources),
        "incompatible": incompatible,
        "compatible": not incompatible,
    }


def python_compatibility_report() -> dict[str, Any]:
    """Report interpreter version, stdlib features and grammar compatibility."""

    current = tuple(sys.version_info[:3])
    version = check_python_version(current)
    features: list[dict[str, Any]] = []
    for probe in FEATURE_PROBES:
        try:
            module = __import__(probe.module, fromlist=[probe.attribute])
            available = hasattr(module, probe.attribute)
        except (ImportError, OSError):
            available = False
        needed_on_minimum = probe.required or current >= probe.minimum
        features.append(
            {
                "name": probe.name,
                "minimum": _version_text(probe.minimum),
                "required": probe.required,
                "available": available,
                "ok": (not needed_on_minimum) or available,
            }
        )
    syntax = syntax_compatibility()
    ok = (
        version["at_least_minimum"]
        and all(item["ok"] for item in features)
        and syntax["compatible"]
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "current": version,
        "features": features,
        "syntax": syntax,
        "ok": ok,
    }


# ---------------------------------------------------------------------------
# G-1169 / G-1170: platform, architecture and optional-dependency matrix
# ---------------------------------------------------------------------------

ARCHITECTURES: dict[str, dict[str, Any]] = {
    "x86_64": {
        "aliases": ("amd64", "x64", "x86-64"),
        "level": "full",
        "pointer_bits": 64,
    },
    "aarch64": {
        "aliases": ("arm64", "armv8", "aarch64_be"),
        "level": "full",
        "pointer_bits": 64,
    },
    "i686": {
        "aliases": ("i386", "i586", "x86"),
        "level": "limited",
        "pointer_bits": 32,
    },
    "armv7l": {
        "aliases": ("armv7", "armhf"),
        "level": "limited",
        "pointer_bits": 32,
    },
    "ppc64le": {
        "aliases": ("ppc64", "powerpc64le"),
        "level": "experimental",
        "pointer_bits": 64,
    },
    "s390x": {
        "aliases": (),
        "level": "experimental",
        "pointer_bits": 64,
    },
    "riscv64": {
        "aliases": (),
        "level": "experimental",
        "pointer_bits": 64,
    },
}

OPTIONAL_ENGINES: dict[str, tuple[str, ...]] = {
    "garbage_c": ("entropy", "hardening", "fuzzy-digests"),
    "garbage_cpp": ("graph-metrics", "graph-analytics", "shortest-path"),
    "garbage_rust": (
        "domain-distance",
        "domain-skeleton",
        "signature-scan",
        "typosquat",
    ),
}

SYSTEM_LABELS = {"Linux": "linux", "Windows": "windows", "Darwin": "macos"}


def normalize_architecture(machine: str | None) -> str:
    """Map a ``platform.machine()`` value to a canonical architecture key."""

    if not machine:
        return "unknown"
    candidate = machine.strip().lower()
    for canonical, info in ARCHITECTURES.items():
        if candidate == canonical or candidate in info["aliases"]:
            return canonical
    return "unknown"


def host_architecture() -> str:
    """Return the canonical architecture of the running interpreter."""

    return normalize_architecture(platform.machine())


def architecture_support(machine: str | None = None) -> dict[str, Any]:
    """Describe support for a machine name (defaults to the host)."""

    raw = platform.machine() if machine is None else machine
    canonical = normalize_architecture(raw)
    info = ARCHITECTURES.get(canonical)
    return {
        "machine": raw or "unknown",
        "architecture": canonical,
        "level": info["level"] if info else "unknown",
        "pointer_bits": info["pointer_bits"] if info else None,
        "runnable": bool(info),
    }


def missing_dependency_report(
    system: str, missing: Iterable[str] = ()
) -> dict[str, Any]:
    """Describe which analyses keep working when optional engines are absent.

    This is a declarative simulation: no optional library is imported and no
    foreign platform is executed. Native engines are optional by design; the
    Python reference implementation remains the fallback for their features.
    """

    if system not in SUPPORTED_SYSTEMS:
        raise ValueError(f"unsupported system: {system}")
    absent = {str(item).strip().lower() for item in missing}
    known = set(OPTIONAL_ENGINES)
    unknown = sorted(absent - known)
    features: list[dict[str, str]] = []
    for engine, names in OPTIONAL_ENGINES.items():
        backend = "python-fallback" if engine in absent else "native-if-available"
        for name in names:
            features.append(
                {"feature": name, "engine": engine, "backend": backend}
            )
    return {
        "system": system,
        "label": SYSTEM_LABELS[system],
        "missing": sorted(absent & known),
        "unknown_missing": unknown,
        "features": features,
        "core_available": True,
        "all_features_have_fallback": True,
    }


def platform_matrix(
    systems: Iterable[str] | None = None,
    architectures: Iterable[str] | None = None,
    missing: Iterable[str] = (),
) -> dict[str, Any]:
    """Build the support matrix for platforms, architectures and absent deps.

    Combinations are simulations derived from the declared support data; only
    the host row can be exercised locally. Nothing is downloaded, installed or
    imported from the matrix itself.
    """

    selected_systems = tuple(sorted(systems if systems is not None else SUPPORTED_SYSTEMS))
    selected_architectures = tuple(
        architectures if architectures is not None else ARCHITECTURES.keys()
    )
    for system in selected_systems:
        if system not in SUPPORTED_SYSTEMS:
            raise ValueError(f"unsupported system: {system}")
    normalized = [normalize_architecture(item) for item in selected_architectures]
    if "unknown" in normalized:
        raise ValueError("unknown architecture in requested matrix")

    combinations: list[dict[str, Any]] = []
    for system in selected_systems:
        dependency = missing_dependency_report(system, missing)
        for architecture in normalized:
            info = ARCHITECTURES[architecture]
            runnable = system in SUPPORTED_SYSTEMS and info["level"] != "unknown"
            combinations.append(
                {
                    "system": system,
                    "architecture": architecture,
                    "level": info["level"],
                    "pointer_bits": info["pointer_bits"],
                    "runnable": runnable,
                    "core_available": dependency["core_available"],
                    "native_backends": [
                        engine
                        for engine in OPTIONAL_ENGINES
                        if engine not in dependency["missing"]
                    ],
                    "python_fallbacks": [
                        engine for engine in OPTIONAL_ENGINES if engine in dependency["missing"]
                    ],
                }
            )
    return {
        "schema_version": SCHEMA_VERSION,
        "host": {
            "system": platform.system(),
            "architecture": host_architecture(),
        },
        "systems": list(selected_systems),
        "architectures": list(normalized),
        "missing": sorted({str(item).strip().lower() for item in missing}),
        "combinations": combinations,
        "all_runnable": all(item["runnable"] for item in combinations),
    }


# ---------------------------------------------------------------------------
# G-1171: reproducible SQLite benchmark
# ---------------------------------------------------------------------------

def _median(values: list[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def benchmark_sqlite(
    sizes: Iterable[int] = (100, 1000),
    *,
    repeat: int = 3,
    indexed: bool = True,
    seed: int = 1151,
) -> dict[str, Any]:
    """Time inserts, index creation, lookups and scans on synthetic rows.

    All databases live in a temporary directory and contain only generated
    integers and printable ASCII. No application database is opened. Bounds
    keep the measurement short on modest machines.
    """

    rows = [int(item) for item in sizes]
    if not rows or len(rows) > 16:
        raise ValueError("sizes must contain between 1 and 16 entries")
    for row in rows:
        _int(row, "row count", minimum=1, maximum=20_000)
    repeat = _int(repeat, "repeat", minimum=1, maximum=5)
    seed = _int(seed, "seed", minimum=0, maximum=2_147_483_647)

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="garbage-sqlite-bench-") as folder:
        database = Path(folder) / "bench.sqlite3"
        for count in rows:
            connection = sqlite3.connect(database)
            try:
                generator = random.Random(seed + count)
                payload = [
                    (
                        f"key-{generator.randrange(1_000_000):06d}",
                        "x" * 32,
                    )
                    for _ in range(count)
                ]
                connection.execute(
                    "CREATE TABLE items (id INTEGER PRIMARY KEY, key TEXT NOT NULL, value TEXT NOT NULL)"
                )
                started = time.perf_counter()
                connection.executemany(
                    "INSERT INTO items (key, value) VALUES (?, ?)", payload
                )
                connection.commit()
                insert_seconds = time.perf_counter() - started

                index_seconds = 0.0
                if indexed:
                    started = time.perf_counter()
                    connection.execute("CREATE INDEX items_key ON items (key)")
                    connection.commit()
                    index_seconds = time.perf_counter() - started

                lookup_samples: list[float] = []
                for _ in range(repeat):
                    started = time.perf_counter()
                    for key, _ in payload[: min(50, count)]:
                        connection.execute(
                            "SELECT value FROM items WHERE key = ?", (key,)
                        ).fetchone()
                    lookup_samples.append(time.perf_counter() - started)

                scan_samples: list[float] = []
                for _ in range(repeat):
                    started = time.perf_counter()
                    connection.execute("SELECT COUNT(*) FROM items").fetchone()
                    scan_samples.append(time.perf_counter() - started)
            finally:
                connection.close()

            dataset_digest = hashlib.sha256(
                "".join(key + value for key, value in payload).encode("utf-8")
            ).hexdigest()
            results.append(
                {
                    "rows": count,
                    "indexed": indexed,
                    "dataset_sha256": dataset_digest,
                    "insert_seconds": insert_seconds,
                    "index_seconds": index_seconds,
                    "lookup_seconds": _median(lookup_samples),
                    "scan_seconds": _median(scan_samples),
                    "lookup_rows": min(50, count),
                    "database_bytes": database.stat().st_size,
                }
            )
            database.unlink()
    return {
        "schema_version": SCHEMA_VERSION,
        "seed": seed,
        "repeat": repeat,
        "indexed": indexed,
        "results": results,
        "ok": True,
    }


# ---------------------------------------------------------------------------
# G-1173: compact only after a validated backup
# ---------------------------------------------------------------------------

def _read_only_uri(path: Path) -> str:
    return f"{path.resolve().as_uri()}?mode=ro"


def _table_counts(connection: sqlite3.Connection) -> dict[str, int]:
    tables = [
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]
    counts: dict[str, int] = {}
    for table in tables:
        quoted = '"' + table.replace('"', '""') + '"'
        counts[table] = int(
            connection.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
        )
    return counts


def validate_backup(database: str | os.PathLike[str], backup: str | os.PathLike[str]) -> dict[str, Any]:
    """Check that ``backup`` is an intact, current copy of ``database``."""

    source = _as_path(database)
    candidate = _as_path(backup)
    reasons: list[str] = []
    for label, path in (("database", source), ("backup", candidate)):
        if not path.is_file():
            reasons.append(f"{label} is not a regular file")
    if reasons:
        return {
            "valid": False,
            "reasons": reasons,
            "integrity": None,
            "source_bytes": source.stat().st_size if source.is_file() else None,
            "backup_bytes": candidate.stat().st_size if candidate.is_file() else None,
        }

    source_connection = sqlite3.connect(_read_only_uri(source), uri=True)
    backup_connection = sqlite3.connect(_read_only_uri(candidate), uri=True)
    try:
        integrity_rows = backup_connection.execute("PRAGMA integrity_check").fetchall()
        integrity = "; ".join(str(row[0]) for row in integrity_rows)
        if integrity != "ok":
            reasons.append(f"backup integrity check failed: {integrity[:120]}")
        source_counts = _table_counts(source_connection)
        backup_counts = _table_counts(backup_connection)
        missing = sorted(set(source_counts) - set(backup_counts))
        if missing:
            reasons.append("backup is missing tables: " + ", ".join(missing[:8]))
        changed = sorted(
            table
            for table in set(source_counts) & set(backup_counts)
            if source_counts[table] != backup_counts[table]
        )
        if changed:
            reasons.append("backup row counts differ: " + ", ".join(changed[:8]))
    except sqlite3.DatabaseError as exc:
        reasons.append(f"not a usable SQLite database: {type(exc).__name__}")
        integrity = None
        source_counts = {}
        backup_counts = {}
    finally:
        source_connection.close()
        backup_connection.close()

    return {
        "valid": not reasons,
        "reasons": reasons,
        "integrity": integrity,
        "source_bytes": source.stat().st_size,
        "backup_bytes": candidate.stat().st_size,
        "source_tables": len(source_counts),
        "backup_tables": len(backup_counts),
    }


def compact_after_backup(
    database: str | os.PathLike[str],
    backup: str | os.PathLike[str],
    *,
    output: str | os.PathLike[str] | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    """Vacuum a database into a new file, but only with a validated backup.

    ``output`` defaults to a sibling ``*.compact.sqlite3`` file. The source is
    left untouched unless ``replace=True`` is passed explicitly; in that case
    the verified compact file atomically replaces it. A WAL-mode source is
    checkpointed before replacement so stale sidecar files cannot resurrect
    old pages.
    """

    source = _as_path(database)
    validation = validate_backup(source, backup)
    if not validation["valid"]:
        raise BackupValidationError("; ".join(validation["reasons"]))

    if output is None:
        fd, temporary_name = tempfile.mkstemp(
            prefix=source.name + ".compact-", suffix=".sqlite3", dir=source.parent
        )
        os.close(fd)
        Path(temporary_name).unlink()
        target = Path(temporary_name)
    else:
        target = _as_path(output)
        if target.resolve() in {source.resolve(), _as_path(backup).resolve()}:
            raise ValueError("output must differ from the database and backup")
        if target.exists():
            raise FileExistsError(f"output already exists: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)

    source_connection = sqlite3.connect(source)
    try:
        journal_mode = str(
            source_connection.execute("PRAGMA journal_mode").fetchone()[0]
        ).lower()
        if replace and journal_mode == "wal":
            source_connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        source_connection.execute("VACUUM INTO ?", (str(target),))
        expected = _table_counts(source_connection)
    finally:
        source_connection.close()

    check_connection = sqlite3.connect(_read_only_uri(target), uri=True)
    try:
        integrity = str(check_connection.execute("PRAGMA integrity_check").fetchone()[0])
        actual = _table_counts(check_connection)
    finally:
        check_connection.close()
    if integrity != "ok" or actual != expected:
        target.unlink(missing_ok=True)
        raise BackupValidationError("compacted database failed post-vacuum verification")

    before = source.stat().st_size
    after = target.stat().st_size
    replaced = False
    if replace:
        os.replace(target, source)
        replaced = True
    return {
        "schema_version": SCHEMA_VERSION,
        "validated_backup": True,
        "journal_mode": journal_mode,
        "before_bytes": before,
        "after_bytes": after,
        "reduction_bytes": max(0, before - after),
        "output": str(source if replaced else target),
        "replaced": replaced,
        "integrity": integrity,
    }


# ---------------------------------------------------------------------------
# G-1174: storage footprint accounting
# ---------------------------------------------------------------------------

def _directory_footprint(
    root: Path, *, max_files: int, max_depth: int
) -> dict[str, Any]:
    result = {
        "files": 0,
        "directories": 0,
        "bytes": 0,
        "largest_file": 0,
        "symlinks_skipped": 0,
        "truncated": False,
    }
    seen: set[tuple[int, int]] = set()
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        try:
            info = current.stat()
        except OSError:
            continue
        identity = (info.st_dev, info.st_ino)
        if identity in seen:
            continue
        seen.add(identity)
        if depth > max_depth:
            result["truncated"] = True
            continue
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    result["symlinks_skipped"] += 1
                    continue
                if entry.is_dir(follow_symlinks=False):
                    result["directories"] += 1
                    stack.append((Path(entry.path), depth + 1))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            result["files"] += 1
            result["bytes"] += size
            result["largest_file"] = max(result["largest_file"], size)
            if result["files"] >= max_files:
                result["truncated"] = True
                stack.clear()
                break
    return result


def storage_footprint(
    paths: Mapping[str, str | os.PathLike[str]],
    *,
    max_files: int = 100_000,
    max_depth: int = 32,
) -> dict[str, Any]:
    """Summarise disk usage by category without reading file contents."""

    max_files = _int(max_files, "max_files", minimum=1, maximum=1_000_000)
    max_depth = _int(max_depth, "max_depth", minimum=0, maximum=256)
    categories: dict[str, Any] = {}
    for name, raw in paths.items():
        path = _as_path(raw)
        base = {
            "path": str(path),
            "exists": path.exists(),
            "files": 0,
            "directories": 0,
            "bytes": 0,
            "largest_file": 0,
            "symlinks_skipped": 0,
            "truncated": False,
        }
        if path.is_file():
            base["files"] = 1
            base["bytes"] = path.stat().st_size
            base["largest_file"] = base["bytes"]
        elif path.is_dir():
            base.update(_directory_footprint(path, max_files=max_files, max_depth=max_depth))
        categories[str(name)] = base
    return {
        "schema_version": SCHEMA_VERSION,
        "categories": categories,
        "total_bytes": sum(item["bytes"] for item in categories.values()),
        "truncated": any(item["truncated"] for item in categories.values()),
    }


# ---------------------------------------------------------------------------
# G-1175: evidence move with a verifiable plan
# ---------------------------------------------------------------------------

def _hash_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(DEFAULT_HASH_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def plan_evidence_move(
    source: str | os.PathLike[str],
    destination: str | os.PathLike[str],
    *,
    max_files: int = 10_000,
    max_bytes: int = 2 * 1024 * 1024 * 1024,
) -> dict[str, Any]:
    """Hash every regular file under ``source`` and produce a move plan."""

    source_path = _as_path(source)
    destination_path = _as_path(destination)
    max_files = _int(max_files, "max_files", minimum=1, maximum=100_000)
    max_bytes = _int(max_bytes, "max_bytes", minimum=1, maximum=8 * 1024 * 1024 * 1024)
    if not source_path.is_dir():
        raise PlanError("evidence source must be an existing directory")
    if destination_path.exists() and (
        not destination_path.is_dir() or any(destination_path.iterdir())
    ):
        raise PlanError("evidence destination must be absent or an empty directory")
    try:
        destination_path.relative_to(source_path)
    except ValueError:
        pass
    else:
        raise PlanError("evidence destination must not be inside the source")

    files: list[dict[str, Any]] = []
    total = 0
    symlinks_skipped = 0
    for path in sorted(source_path.rglob("*")):
        if path.is_symlink():
            symlinks_skipped += 1
            continue
        if not path.is_file():
            continue
        if len(files) >= max_files:
            raise LimitsError("evidence file count exceeds max_files")
        size, digest = _hash_file(path)
        total += size
        if total > max_bytes:
            raise LimitsError("evidence size exceeds max_bytes")
        files.append(
            {
                "relative": path.relative_to(source_path).as_posix(),
                "size": size,
                "sha256": digest,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "source": str(source_path),
        "destination": str(destination_path),
        "files": files,
        "total_bytes": total,
        "symlinks_skipped": symlinks_skipped,
        "created_at": _utc_now(),
    }


def verify_evidence_plan(plan: Mapping[str, Any], root: str | os.PathLike[str]) -> dict[str, Any]:
    """Compare an on-disk tree with a plan, reporting every mismatch."""

    source = _as_path(root)
    entries = plan.get("files")
    if not isinstance(entries, list):
        raise PlanError("plan has no file list")
    mismatches: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise PlanError("plan contains an invalid file entry")
        relative = entry.get("relative")
        if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
            raise PlanError("plan contains an unsafe relative path")
        seen.add(relative)
        path = source / relative
        try:
            inside = path.resolve().is_relative_to(source.resolve())
        except OSError:
            inside = False
        if not inside:
            raise PlanError("plan path escapes the evidence root")
        if not path.is_file() or path.is_symlink():
            mismatches.append(f"missing: {relative}")
            continue
        size, digest = _hash_file(path)
        if size != entry.get("size") or digest != entry.get("sha256"):
            mismatches.append(f"changed: {relative}")
    for path in sorted(source.rglob("*")):
        if path.is_file() and not path.is_symlink():
            relative = path.relative_to(source).as_posix()
            if relative not in seen:
                mismatches.append(f"unexpected: {relative}")
    return {
        "verified": not mismatches,
        "files": len(entries),
        "mismatches": mismatches,
        "root": str(source),
    }


def execute_evidence_move(
    plan: Mapping[str, Any], *, delete_source: bool = False
) -> dict[str, Any]:
    """Stage, verify and publish an evidence move described by ``plan``.

    Verification happens before and after publication. The source is removed
    only when ``delete_source=True`` and the published tree matches the plan;
    symlinks and files not covered by the plan are never deleted.
    """

    if plan.get("schema_version") != SCHEMA_VERSION:
        raise PlanError("plan schema version is not supported")
    source = _as_path(plan.get("source", ""))
    destination = _as_path(plan.get("destination", ""))
    if not source.is_dir() or not destination.parent.is_dir():
        raise PlanError("plan source or destination parent no longer exists")
    if destination.exists() and (
        not destination.is_dir() or any(destination.iterdir())
    ):
        raise PlanError("evidence destination is not empty")
    try:
        destination.relative_to(source)
    except ValueError:
        pass
    else:
        raise PlanError("evidence destination must not be inside the source")

    before = verify_evidence_plan(plan, source)
    if not before["verified"]:
        raise PlanError("source no longer matches the plan: " + "; ".join(before["mismatches"][:8]))

    staging = Path(tempfile.mkdtemp(prefix=".evidence-move-", dir=destination.parent))
    try:
        for entry in plan["files"]:
            relative = entry["relative"]
            target = staging / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / relative, target)
        staged = verify_evidence_plan(plan, staging)
        if not staged["verified"]:
            raise PlanError("staged copy failed verification: " + "; ".join(staged["mismatches"][:8]))
        if destination.exists():
            destination.rmdir()
        os.replace(staging, destination)
        published = verify_evidence_plan(plan, destination)
        if not published["verified"]:
            raise PlanError("published evidence failed verification")
    finally:
        if staging.exists():
            shutil.rmtree(staging)

    removed = False
    if delete_source:
        for entry in plan["files"]:
            (source / entry["relative"]).unlink()
        for directory in sorted(
            (path for path in source.rglob("*") if path.is_dir()),
            key=lambda item: len(item.parts),
            reverse=True,
        ):
            try:
                directory.rmdir()
            except OSError:
                pass
        try:
            source.rmdir()
        except OSError:
            pass
        removed = True
    return {
        "schema_version": SCHEMA_VERSION,
        "verified": True,
        "files": len(plan["files"]),
        "total_bytes": plan["total_bytes"],
        "destination": str(destination),
        "source_removed": removed,
    }


# ---------------------------------------------------------------------------
# G-1176 / G-1177: external volumes and disconnect-safe reads
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VolumeSnapshot:
    """A point-in-time observation of an external volume root."""

    root: str
    device: int | None
    marker_present: bool
    connected: bool
    checked_at: str


@dataclass(frozen=True)
class GuardedRead:
    """Bytes read before a possible disconnect plus resumable case state."""

    data: bytes
    state: dict[str, Any]
    error: str | None
    complete: bool


class ExternalVolume:
    """Tracks presence and identity of an analyst-selected external folder.

    No mount, unmount or drive-letter operation is performed. A volume is
    considered connected while its root is stat-able and its marker file is
    present; a change of device number means the volume was replaced or
    remounted. ``reconnect()`` deliberately re-baselines that identity.
    """

    def __init__(
        self, root: str | os.PathLike[str], *, marker: str = ".garbage-volume"
    ) -> None:
        self.root = _as_path(root)
        self.marker = marker
        first = self.snapshot()
        self._expected_device = first.device

    def snapshot(self) -> VolumeSnapshot:
        """Observe the volume without touching any file content."""

        try:
            info = self.root.stat()
        except OSError:
            return VolumeSnapshot(
                str(self.root), None, False, False, _utc_now()
            )
        marker_present = True
        if self.marker:
            try:
                marker_present = (self.root / self.marker).is_file()
            except OSError:
                marker_present = False
        return VolumeSnapshot(
            str(self.root), info.st_dev, marker_present, marker_present, _utc_now()
        )

    def refresh(self) -> VolumeSnapshot:
        """Publish the latest observation as the new baseline."""

        current = self.snapshot()
        self._expected_device = current.device
        return current

    def reconnect(self) -> VolumeSnapshot:
        """Explicitly accept a reattached volume as the new baseline."""

        return self.refresh()

    @property
    def connected(self) -> bool:
        current = self.snapshot()
        return current.connected and current.device == self._expected_device

    def check(self) -> VolumeSnapshot:
        """Raise :class:`VolumeUnavailableError` with resumable state."""

        current = self.snapshot()
        state = {
            "volume": str(self.root),
            "device": self._expected_device,
            "observed_device": current.device,
            "connected": current.connected,
            "checked_at": current.checked_at,
        }
        if not current.connected or current.device != self._expected_device:
            raise VolumeUnavailableError(str(self.root), state)
        return current


def external_volume_status(root: str | os.PathLike[str]) -> dict[str, Any]:
    """Return a JSON-friendly volume observation for diagnostics."""

    volume = ExternalVolume(root)
    current = volume.snapshot()
    return {
        "schema_version": SCHEMA_VERSION,
        "root": current.root,
        "device": current.device,
        "marker_present": current.marker_present,
        "connected": current.connected,
        "checked_at": current.checked_at,
    }


def read_preserving_state(
    volume: ExternalVolume,
    relative: str | os.PathLike[str],
    *,
    max_bytes: int = 4 * 1024 * 1024,
    chunk_size: int = 64 * 1024,
) -> GuardedRead:
    """Read a file in chunks, rechecking the volume after every chunk.

    A disconnect never discards bytes already read: they are returned with a
    state dictionary that records the device, offsets and status so the case
    can be resumed later. Only paths inside the volume root are accepted.
    """

    max_bytes = _int(max_bytes, "max_bytes", minimum=1, maximum=64 * 1024 * 1024)
    chunk_size = _int(chunk_size, "chunk_size", minimum=1, maximum=1024 * 1024)
    relative_path = Path(relative)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        raise ValueError("relative path must stay inside the volume root")
    # G-1177: the operator selected one folder as the volume. A symlink inside
    # it must never turn this read into access to an arbitrary user file.
    target = volume.root / relative_path
    try:
        inside = target.resolve().is_relative_to(volume.root.resolve())
    except (OSError, RuntimeError):
        inside = False
    if not inside or target.is_symlink():
        raise ValueError("relative path must stay inside the volume root")
    state: dict[str, Any] = {
        "volume": str(volume.root),
        "relative": relative_path.as_posix(),
        "device": volume._expected_device,
        "bytes_read": 0,
        "chunks": 0,
        "status": "ok",
        "started_at": _utc_now(),
    }
    try:
        volume.check()
    except VolumeUnavailableError as exc:
        state["status"] = "volume-unavailable"
        state["error"] = str(exc)
        return GuardedRead(b"", state, "volume-unavailable", False)

    try:
        handle: BinaryIO = target.open("rb")
    except OSError as exc:
        state["status"] = "open-error"
        state["error"] = type(exc).__name__
        return GuardedRead(b"", state, "open-error", False)

    parts: list[bytes] = []
    error: str | None = None
    complete = False
    total = 0
    with handle:
        while total < max_bytes:
            try:
                chunk = handle.read(min(chunk_size, max_bytes - total))
            except OSError:
                error = "read-error"
                state["status"] = "read-error"
                break
            if not chunk:
                complete = True
                break
            parts.append(chunk)
            total += len(chunk)
            state["bytes_read"] = total
            state["chunks"] += 1
            try:
                volume.check()
            except VolumeUnavailableError as exc:
                state["status"] = "volume-unavailable"
                state["error"] = str(exc)
                state["state"] = exc.state
                error = "volume-unavailable"
                break
    state["status"] = "ok" if complete and error is None else state["status"]
    return GuardedRead(b"".join(parts), state, error, complete)


# ---------------------------------------------------------------------------
# G-1181: wall-clock timeout policy per parser family
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ParserTimeout:
    """A per-family wall-clock budget with a short rationale."""

    family: str
    seconds: float
    note: str


PARSER_TIMEOUTS: dict[str, ParserTimeout] = {
    "text": ParserTimeout("text", 5.0, "plain bytes and strings"),
    "archive": ParserTimeout("archive", 15.0, "nested container traversal"),
    "office": ParserTimeout("office", 20.0, "ZIP-based document suites"),
    "pdf": ParserTimeout("pdf", 20.0, "object graph and stream decoding"),
    "image": ParserTimeout("image", 10.0, "metadata and thumbnail parsing"),
    "media": ParserTimeout("media", 15.0, "container metadata only"),
    "forensic": ParserTimeout("forensic", 30.0, "artifact and journal parsing"),
    "default": ParserTimeout("default", 30.0, "unclassified parser family"),
}


def timeout_for(
    family: str, *, overrides: Mapping[str, float] | None = None
) -> float:
    """Resolve the wall-clock budget for a parser family."""

    if not isinstance(family, str) or not family:
        raise ValueError("family must be a non-empty string")
    if overrides and family in overrides:
        seconds = float(overrides[family])
    else:
        policy = PARSER_TIMEOUTS.get(family, PARSER_TIMEOUTS["default"])
        seconds = policy.seconds
    if seconds <= 0 or seconds > 3600:
        raise ValueError("timeout seconds must be in (0, 3600]")
    return seconds


class Deadline:
    """Monotonic cooperative deadline for a parsing operation."""

    def __init__(self, seconds: float, *, now: float | None = None) -> None:
        seconds = float(seconds)
        if seconds <= 0 or seconds > 3600:
            raise ValueError("seconds must be in (0, 3600]")
        self.seconds = seconds
        self._end = (time.monotonic() if now is None else now) + seconds

    @property
    def remaining(self) -> float:
        return max(0.0, self._end - time.monotonic())

    @property
    def expired(self) -> bool:
        return self.remaining == 0.0

    def check(self, label: str = "parser") -> None:
        """Raise :class:`TimeoutExpiredError` once the deadline elapsed."""

        if self.expired:
            raise TimeoutExpiredError(f"{label} deadline of {self.seconds:g}s expired")


def parser_deadline(
    family: str, *, overrides: Mapping[str, float] | None = None
) -> Deadline:
    """Build a cooperative deadline using the per-family policy."""

    return Deadline(timeout_for(family, overrides=overrides))


def timeout_policy_report(
    *, overrides: Mapping[str, float] | None = None
) -> dict[str, Any]:
    """Describe the policy and whether a hard POSIX timer can be used."""

    import signal
    import threading

    importable = hasattr(signal, "setitimer")
    hard = importable and threading.current_thread() is threading.main_thread()
    families = sorted(set(PARSER_TIMEOUTS) | set(overrides or {}))
    return {
        "schema_version": SCHEMA_VERSION,
        "hard_timer_available": hard,
        "enforcement": "cooperative-deadline-or-isolated-subprocess",
        "policies": [
            {"family": name, "seconds": timeout_for(name, overrides=overrides)}
            for name in families
        ],
    }


# ---------------------------------------------------------------------------
# G-1180: subprocess isolation for third-party parser callables
# ---------------------------------------------------------------------------

_RUNNER_SOURCE = r'''
import base64
import json
import os
import sys

_fd = os.dup(1)
os.dup2(2, 1)
sys.stdout = sys.stderr
try:
    import socket

    def _blocked(*args, **kwargs):
        raise PermissionError("network disabled in isolated parser")

    socket.socket = _blocked
    socket.create_connection = _blocked
except Exception:
    pass

module_path = sys.argv[1]
function_name = sys.argv[2]
limit = int(sys.argv[3])
try:
    sys.path.insert(0, os.path.dirname(os.path.abspath(module_path)))
    name = os.path.splitext(os.path.basename(module_path))[0]
    module = __import__(name)
    function = getattr(module, function_name)
    payload = base64.b64decode(sys.stdin.buffer.read().strip() or b"")
    result = function(payload)
    text = json.dumps({"ok": True, "result": result}, ensure_ascii=False, default=str)
except BaseException as exc:
    text = json.dumps(
        {"ok": False, "error": type(exc).__name__ + ": " + str(exc)[:200]},
        ensure_ascii=False,
    )
raw = text.encode("utf-8", "replace")
if len(raw) > limit:
    raw = b'{"ok": false, "error": "output limit exceeded"}'
os.write(_fd, raw)
os.close(_fd)
'''


def isolated_parse(
    module_path: str | os.PathLike[str],
    function: str,
    data: bytes | bytearray | memoryview,
    *,
    timeout_seconds: float = 5.0,
    max_output_bytes: int = 64 * 1024,
    memory_mb: int = 128,
) -> dict[str, Any]:
    """Call an analyst-approved parser module in a fresh child process.

    The child gets a minimal environment, no inherited Python settings, a
    blocked socket constructor, POSIX address-space/CPU/core limits and a hard
    wall-clock timeout. Only a JSON-serialisable return value crosses the
    boundary. The module is selected by the caller, never by input bytes, and
    must still be reviewed before it is executed.
    """

    module = _as_path(module_path).resolve()
    if not module.is_file() or module.suffix != ".py":
        raise ValueError("module_path must be an existing .py file")
    if not module.stem.isidentifier() or not function.isidentifier():
        raise ValueError("module stem and function must be identifiers")
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes-like")
    timeout_seconds = float(timeout_seconds)
    if timeout_seconds <= 0 or timeout_seconds > 60:
        raise ValueError("timeout_seconds must be in (0, 60]")
    max_output_bytes = _int(
        max_output_bytes, "max_output_bytes", minimum=1024, maximum=8 * 1024 * 1024
    )
    memory_mb = _int(memory_mb, "memory_mb", minimum=32, maximum=1024)

    env = {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONIOENCODING": "utf-8",
        "PATH": "",
    }
    if os.name == "nt":
        env["SystemRoot"] = os.environ.get("SystemRoot", "")

    preexec = None
    if os.name == "posix":
        import resource

        def preexec() -> None:  # noqa: ANN202 - signature is fixed by subprocess
            try:
                ceiling = memory_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (ceiling, ceiling))
                cpu = int(timeout_seconds) + 2
                resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            except (OSError, ValueError):
                pass

    command = [
        sys.executable,
        "-I",
        "-c",
        _RUNNER_SOURCE,
        str(module),
        function,
        str(max_output_bytes),
    ]
    with tempfile.TemporaryDirectory(prefix="garbage-isolated-parser-") as folder:
        try:
            completed = subprocess.run(
                command,
                input=base64.b64encode(data),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                env=env,
                cwd=folder,
                preexec_fn=preexec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "value": None,
                "error": "parser wall-clock timeout",
                "timed_out": True,
                "engine": "isolated-subprocess",
                "stdout_bytes": 0,
                "stderr_bytes": 0,
                "memory_limit_mb": memory_mb if preexec else None,
            }
        except OSError as exc:
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "value": None,
                "error": f"child process could not start: {type(exc).__name__}",
                "timed_out": False,
                "engine": "isolated-subprocess",
                "stdout_bytes": 0,
                "stderr_bytes": 0,
                "memory_limit_mb": memory_mb if preexec else None,
            }

    stdout = completed.stdout[: max_output_bytes + 1024]
    stderr_bytes = len(completed.stderr)
    try:
        reply = json.loads(stdout.decode("utf-8", "replace"))
        ok = bool(reply.get("ok"))
        value = reply.get("result") if ok else None
        error = None if ok else str(reply.get("error", "parser error"))[:200]
    except (ValueError, AttributeError):
        ok = False
        value = None
        error = "invalid parser reply"
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": ok,
        "value": value,
        "error": error,
        "timed_out": False,
        "engine": "isolated-subprocess",
        "stdout_bytes": len(stdout),
        "stderr_bytes": stderr_bytes,
        "memory_limit_mb": memory_mb if preexec else None,
    }


# ---------------------------------------------------------------------------
# G-1184: reference loops in structured formats
# ---------------------------------------------------------------------------

_CONTAINER_TYPES = (dict, list, tuple, set, frozenset)


def _segment(segment: object) -> str:
    text = repr(segment)
    return text if len(text) <= 40 else text[:37] + "..."


def detect_reference_loops(
    value: Any,
    *,
    max_depth: int = 64,
    max_items: int = 100_000,
    raise_on_loop: bool = True,
) -> dict[str, Any]:
    """Walk a Python structure iteratively, stopping at the first cycle.

    Shared references that are not on the current path are visited once and
    do not count as loops. A cycle raises :class:`ReferenceLoopError` by
    default; with ``raise_on_loop=False`` it is recorded and that branch is
    cut, which lets a caller keep parsing a damaged document.
    """

    max_depth = _int(max_depth, "max_depth", minimum=1, maximum=4096)
    max_items = _int(max_items, "max_items", minimum=1, maximum=10_000_000)

    def children(container: Any):
        if isinstance(container, dict):
            for key, item in container.items():
                yield _segment(key), key
                yield _segment(key), item
        else:
            for index, item in enumerate(container):
                yield f"[{index}]", item

    loops: list[dict[str, Any]] = []
    items = 0
    containers = 1
    deepest = 0
    if not isinstance(value, _CONTAINER_TYPES):
        return {
            "schema_version": SCHEMA_VERSION,
            "items": 0,
            "containers": 0,
            "max_depth": 0,
            "loops": loops,
            "ok": True,
        }

    active: set[int] = {id(value)}
    visited: set[int] = set()
    stack: list[list[Any]] = [[value, iter(children(value)), "root"]]
    while stack:
        frame = stack[-1]
        try:
            segment, child = next(frame[1])
        except StopIteration:
            finished = stack.pop()
            active.discard(id(finished[0]))
            visited.add(id(finished[0]))
            continue

        items += 1
        if items > max_items:
            raise LimitsError(f"item limit exceeded: {items} > {max_items}")
        path = frame[2] + ("." + segment if not segment.startswith("[") else segment)
        deepest = max(deepest, len(stack))

        if isinstance(child, _CONTAINER_TYPES):
            identity = id(child)
            if identity in active:
                entry = {"path": path, "depth": len(stack)}
                if raise_on_loop:
                    raise ReferenceLoopError(path, len(stack))
                loops.append(entry)
                continue
            if identity in visited:
                continue
            if len(stack) + 1 > max_depth:
                raise LimitsError(
                    f"depth limit exceeded: {len(stack) + 1} > {max_depth}"
                )
            active.add(identity)
            containers += 1
            stack.append([child, iter(children(child)), path])
    return {
        "schema_version": SCHEMA_VERSION,
        "items": items,
        "containers": containers,
        "max_depth": deepest,
        "loops": loops,
        "ok": not loops,
    }


def _json_pointer_tokens(reference: str) -> tuple[str, ...]:
    if not reference.startswith("#/"):
        raise ValueError("only local JSON pointers are supported")
    return tuple(
        part.replace("~1", "/").replace("~0", "~") for part in reference[2:].split("/")
    )


def _resolve_pointer(document: Any, tokens: tuple[str, ...]) -> Any:
    current = document
    for token in tokens:
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list) and token.isdigit():
            index = int(token)
            if index >= len(current):
                raise KeyError(token)
            current = current[index]
        else:
            raise KeyError(token)
    return current


def detect_json_ref_loops(
    document: Any, *, max_depth: int = 64, raise_on_loop: bool = True
) -> dict[str, Any]:
    """Follow local ``$ref`` pointers and stop on a reference cycle.

    Only ``#/...`` pointers into the supplied document are resolved. Remote
    URLs, file paths and absolute pointers are ignored, so the check stays
    offline. Schema keywords such as ``definitions`` are treated as ordinary
    containers. The walk is iterative: long acyclic chains work up to
    ``max_depth`` without hitting Python's recursion limit.
    """

    max_depth = _int(max_depth, "max_depth", minimum=1, maximum=4096)
    loops: list[dict[str, Any]] = []
    seen_refs: set[str] = set()
    # Iterative on purpose: a declared max_depth of 4096 must not turn into a
    # RecursionError on long (but acyclic) $ref chains. Children are pushed in
    # reverse so the traversal order matches the former recursive walk.
    stack: list[tuple[Any, frozenset[str], int, str]] = [
        (document, frozenset(), 0, "root")
    ]
    while stack:
        node, active, depth, path = stack.pop()
        if depth > max_depth:
            raise LimitsError(f"depth limit exceeded: {depth} > {max_depth}")
        if isinstance(node, dict):
            reference = node.get("$ref")
            if isinstance(reference, str) and reference.startswith("#/"):
                seen_refs.add(reference)
                if reference in active:
                    entry = {"path": path, "depth": depth, "ref": reference}
                    if raise_on_loop:
                        raise ReferenceLoopError(path, depth)
                    loops.append(entry)
                    continue
                try:
                    target = _resolve_pointer(document, _json_pointer_tokens(reference))
                except (KeyError, ValueError):
                    continue
                stack.append(
                    (
                        target,
                        active | {reference},
                        depth + 1,
                        path + " -> " + reference,
                    )
                )
                continue
            children = [
                (item, active, depth + 1, path + "." + _segment(key))
                for key, item in node.items()
            ]
            stack.extend(reversed(children))
        elif isinstance(node, list):
            children = [
                (item, active, depth + 1, path + f"[{index}]")
                for index, item in enumerate(node)
            ]
            stack.extend(reversed(children))
    return {
        "schema_version": SCHEMA_VERSION,
        "refs": len(seen_refs),
        "loops": loops,
        "ok": not loops,
    }
