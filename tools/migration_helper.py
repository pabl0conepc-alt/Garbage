"""Read-first CLI helper for SQLite workspace migrations (stdlib only).

Usage:
    python3 tools/migration_helper.py check --database case.sqlite3
    python3 tools/migration_helper.py plan --database case.sqlite3
    python3 tools/migration_helper.py backup --database case.sqlite3 --output backup.sqlite3
    python3 tools/migration_helper.py verify --backup backup.sqlite3 [--expect sha256]

Every command prints a single JSON document to stdout. Errors (including a
refused destructive action) print JSON to stderr and exit 2. ``check`` exits 1
when the schema is inconsistent or migrations are not idempotent; ``verify``
exits 1 when a digest does not match the expected value or the file is not a
SQLite database. Successful, uneventful runs exit 0.

Safety: no command modifies the source database. ``check`` and ``plan`` only
read it (the idempotency check works on a temporary copy). ``backup`` creates
a new file with SQLite's backup API; an existing destination is never replaced
without the explicit ``--force`` confirmation, and the source and destination
may never be the same file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from garbage_intel import db, schema_audit  # noqa: E402

CHUNK_SIZE = 1024 * 1024
SQLITE_HEADER = b"SQLite format 3\x00"

EXIT_OK = 0
EXIT_ISSUE = 1
EXIT_ERROR = 2


class MigrationHelperError(Exception):
    """Bad input or a destructive action that was not confirmed."""


def _emit(payload: dict[str, Any], *, stream: Any = None) -> None:
    print(json.dumps(payload, indent=2), file=stream or sys.stdout)


@contextmanager
def _readonly(path: Path) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
    finally:
        connection.close()


def _require_file(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file():
        raise MigrationHelperError(f"{label} must be an existing regular file: {path}")
    return path.resolve()


def _version(value: Any) -> Any:
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def _digest(value: str) -> str:
    normalised = value.strip().lower()
    if normalised.startswith("sha256:"):
        normalised = normalised.split(":", 1)[1]
    try:
        raw = bytes.fromhex(normalised)
    except ValueError as exc:
        raise MigrationHelperError("--expect must be a hex SHA-256 digest") from exc
    if len(raw) != hashlib.sha256().digest_size:
        raise MigrationHelperError("--expect must be a 64-character hex SHA-256 digest")
    return raw.hex()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_sqlite(path: Path) -> bool:
    with path.open("rb") as handle:
        return handle.read(len(SQLITE_HEADER)) == SQLITE_HEADER


def command_check(database: Path) -> tuple[dict[str, Any], int]:
    """Combine schema and idempotency audits from ``schema_audit.py``."""
    source = _require_file(database, "database")
    schema = schema_audit.audit_schema(source)
    try:
        idempotency = schema_audit.check_idempotent_migrations(source)
        idempotent = bool(idempotency["consistent"])
    except (sqlite3.Error, ValueError) as exc:
        # A legacy schema may not be migratable on its isolated copy; that is
        # an audit finding, not a CLI usage error.
        idempotency = {"consistent": False, "error": str(exc)}
        idempotent = False
    consistent = bool(schema["consistent"])
    report = {
        "database": str(source),
        "ok": consistent and idempotent,
        "consistent": consistent,
        "idempotent": idempotent,
        "schema": schema,
        "idempotency": idempotency,
    }
    return report, EXIT_OK if report["ok"] else EXIT_ISSUE


def command_plan(database: Path) -> tuple[dict[str, Any], int]:
    """List migrations that have not been recorded by the target database."""
    if database.is_symlink() or (database.exists() and not database.is_file()):
        raise MigrationHelperError(f"database must be a regular file: {database}")
    exists = database.is_file()

    applied: list[dict[str, Any]] = []
    if exists:
        with _readonly(database.resolve()) as connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            if "schema_migrations" in tables:
                applied = [
                    {"version": _version(row[0]), "description": str(row[1])}
                    for row in connection.execute(
                        "SELECT version, description FROM schema_migrations"
                    )
                ]

    defined = [
        {"version": version, "description": description}
        for version, description, _apply in db.MIGRATIONS
    ]
    applied_descriptions = [row["description"] for row in applied]
    applied_set = set(applied_descriptions)
    defined_set = {row["description"] for row in defined}
    pending = [row for row in defined if row["description"] not in applied_set]
    counts: dict[str, int] = {}
    for description in applied_descriptions:
        counts[description] = counts.get(description, 0) + 1
    duplicates = sorted(
        description for description, count in counts.items() if count > 1
    )
    report = {
        "database": str(database.resolve()),
        "database_exists": exists,
        "defined_count": len(defined),
        "applied_count": len(applied),
        "pending_count": len(pending),
        "up_to_date": not pending,
        "defined": defined,
        "applied": applied,
        "pending": pending,
        "unknown": [row for row in applied if row["description"] not in defined_set],
        "duplicate_descriptions": duplicates,
    }
    return report, EXIT_OK


def command_backup(
    database: Path, output: Path, *, force: bool = False
) -> tuple[dict[str, Any], int]:
    """Create a consistent copy via ``sqlite3.Connection.backup``."""
    source = _require_file(database, "source database")
    destination = Path(output)
    if destination.is_symlink():
        raise MigrationHelperError(
            f"backup destination must not be a symbolic link: {destination}"
        )
    if destination.resolve() == source:
        raise MigrationHelperError("backup destination must differ from the source database")

    overwritten = destination.exists()
    if overwritten:
        if not force:
            raise MigrationHelperError(
                f"backup destination already exists: {destination}; "
                "re-run with --force to confirm replacement"
            )
        if sys.stdin.isatty():
            answer = input(f"Type 'yes' to overwrite {destination}: ").strip()
            if answer != "yes":
                raise MigrationHelperError("overwrite not confirmed; nothing was changed")

    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    os.close(descriptor)
    try:
        source_connection: sqlite3.Connection | None = None
        destination_connection: sqlite3.Connection | None = None
        try:
            source_connection = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
            destination_connection = sqlite3.connect(temporary_name)
            source_connection.backup(destination_connection)
        except sqlite3.Error as exc:
            raise MigrationHelperError(f"could not back up database: {exc}") from exc
        finally:
            if destination_connection is not None:
                destination_connection.close()
            if source_connection is not None:
                source_connection.close()
        if overwritten:
            os.replace(temporary_name, destination)
        else:
            # Create-only hard link: fails atomically if another process won
            # the race, and never truncates an existing file.
            os.link(temporary_name, destination)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass

    report = {
        "source": str(source),
        "backup": str(destination.resolve()),
        "created": True,
        "overwritten": overwritten,
        "method": "sqlite3.Connection.backup",
        "size_bytes": destination.stat().st_size,
        "sha256": _sha256_file(destination),
    }
    return report, EXIT_OK


def command_verify(backup: Path, expect: str | None = None) -> tuple[dict[str, Any], int]:
    """Hash a backup and optionally compare it with an expected digest."""
    path = _require_file(backup, "backup")
    expected = _digest(expect) if expect is not None else None
    digest = _sha256_file(path)
    sqlite_file = _is_sqlite(path)
    report: dict[str, Any] = {
        "backup": str(path),
        "algorithm": "sha256",
        "sha256": digest,
        "size_bytes": path.stat().st_size,
        "is_sqlite": sqlite_file,
    }
    if expected is not None:
        report["expected_sha256"] = expected
        report["matches_expected"] = digest == expected
    ok = sqlite_file and report.get("matches_expected", True)
    report["ok"] = ok
    return report, EXIT_OK if ok else EXIT_ISSUE


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect, plan and back up SQLite workspace migrations without changing the source.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("check", help="schema consistency and migration idempotency")
    check.add_argument("--database", type=Path, required=True)
    check.set_defaults(handler=lambda args: command_check(args.database))

    plan = commands.add_parser("plan", help="list migrations not yet recorded")
    plan.add_argument("--database", type=Path, required=True)
    plan.set_defaults(handler=lambda args: command_plan(args.database))

    backup = commands.add_parser("backup", help="consistent, create-only SQLite copy")
    backup.add_argument("--database", type=Path, required=True)
    backup.add_argument("--output", type=Path, required=True)
    backup.add_argument(
        "--force",
        action="store_true",
        help="confirm replacement of an existing destination (interactive shells ask again)",
    )
    backup.set_defaults(
        handler=lambda args: command_backup(args.database, args.output, force=args.force)
    )

    verify = commands.add_parser("verify", help="SHA-256 hash of a backup")
    verify.add_argument("--backup", type=Path, required=True)
    verify.add_argument("--expect", help="expected hex SHA-256 digest (optional 'sha256:' prefix)")
    verify.set_defaults(handler=lambda args: command_verify(args.backup, args.expect))

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report, code = args.handler(args)
    except (MigrationHelperError, sqlite3.Error, OSError, ValueError, EOFError) as exc:
        _emit({"command": args.command, "error": str(exc)}, stream=sys.stderr)
        return EXIT_ERROR
    _emit(report)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
