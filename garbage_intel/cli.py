"""Command-line interface for the GARBAGE evidence ledger.

Standard library only. Commands keep their original exit codes (0 success,
2 failure) and JSON stdout; ``--json`` also makes rendered reports and
failures machine-readable. Arguments are validated before any SQLite file is
created or opened.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .store import (
    COLLECTION_BASES,
    MAX_ARCHIVE_BYTES,
    add_observation,
    backup_sqlite_database,
    build_timeline,
    build_report,
    create_json_backup,
    create_investigation,
    import_archive,
    initialize,
    list_investigations,
    set_investigation_status,
)
from .api import serve
from .db import normalize_timestamp
from .errors import AppError, InvalidPathError
from .modules.forensics import hash_file
from .modules.document_metadata import get_document_metadata
from .modules.cisa_kev import (
    cached_status,
    list_cached,
    refresh_cisa_kev,
)
from .reporting import render_csv_report, render_html_report
from .platform_support import runtime_diagnostics
from .redaction import sanitize_log
from .validation import existing_file, parse_integer, safe_path


_JSON_HELP = "print one JSON document to stdout; errors become JSON on stderr"
_DB_COMMANDS = frozenset(
    {
        "init",
        "investigation",
        "observation",
        "intel",
        "serve",
        "app",
        "forensics",
        "report",
        "import",
    }
)


class _CommandParser(argparse.ArgumentParser):
    """Parser whose usage errors follow the same contract as command errors."""

    json_requested = False

    def error(self, message: str) -> None:
        if self.json_requested:
            _emit_error(ValueError(message), args=None, json_mode=True)
            self.exit(2)
        super().error(message)


def _database_default() -> str:
    return os.environ.get("GARBAGE_DATABASE", ".garbage/intelligence.sqlite3")


def _json_parent() -> argparse.ArgumentParser:
    """Reusable ``--json`` flag accepted at any command nesting level.

    ``SUPPRESS`` keeps an option placed before the subcommand from being
    overwritten by the subcommand's default.
    """
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help=_JSON_HELP
    )
    return parent


def _command(
    commands,
    name: str,
    *,
    help: str,
    description: str,
    aliases: tuple[str, ...] = (),
    examples: str = "",
) -> argparse.ArgumentParser:
    """Add a documented subcommand with aliases and per-command help."""
    child = commands.add_parser(
        name,
        aliases=list(aliases),
        help=help,
        description=description,
        epilog=examples or None,
        parents=[_json_parent()],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    child._canonical_name = name
    return child


def _canonicalize_aliases(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> None:
    """Replace invoked aliases with canonical names before dispatch.

    argparse stores the spelling typed by the operator in each subcommand
    ``dest``; command handling relies on the canonical names only.
    """
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        value = getattr(args, action.dest, None)
        if value is None:
            continue
        for choice, child in action.choices.items():
            canonical = getattr(child, "_canonical_name", choice)
            if choice == value and canonical != choice:
                setattr(args, action.dest, canonical)
                value = canonical
                break
        child = action.choices.get(value)
        if isinstance(child, argparse.ArgumentParser):
            _canonicalize_aliases(child, args)


def build_parser() -> argparse.ArgumentParser:
    parser = _CommandParser(
        prog="garbage",
        description=(
            "Record and report sourced observations for investigations.\n"
            "Commands print JSON; --json also keeps rendered reports and errors "
            "machine-readable."
        ),
        epilog=(
            "Examples:\n"
            "  garbage init\n"
            "  garbage inv new --name 'Case 001'\n"
            "  garbage inv ls\n"
            "  garbage obs add --investigation-id ID --title T --content C --source-reference URL --collection-basis public\n"
            "  garbage rep --investigation-id ID --format csv\n"
            "  garbage doctor --json\n\n"
            "Aliases: init=i, investigation=inv/case, observation=obs, report=rep,\n"
            "backup=bk, import=imp, forensics=fx, serve=web, app=desktop,\n"
            "doctor=doc, intel=ti. See 'garbage <command> --help' for details."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--database",
        default=_database_default(),
        help="SQLite database path (default: GARBAGE_DATABASE or %(default)s)",
    )
    parser.add_argument("--json", action="store_true", help=_JSON_HELP)
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    _command(
        commands,
        "init",
        aliases=("i",),
        help="initialize the local intelligence database (alias: i)",
        description=(
            "Create the SQLite database and schema if missing. Safe to repeat; "
            "existing records are never overwritten."
        ),
        examples="Example:\n  garbage init --database .garbage/intelligence.sqlite3",
    )
    _command(
        commands,
        "doctor",
        aliases=("doc",),
        help="show Python and operating-system compatibility (alias: doc)",
        description=(
            "Report local compatibility as JSON without touching a database. "
            "Exit status is 2 when a required check is unsupported."
        ),
        examples="Example:\n  garbage doctor --json",
    )
    intelligence = _command(
        commands,
        "intel",
        aliases=("ti",),
        help="read-only public intelligence connectors (alias: ti)",
        description=(
            "Inspect a cached intelligence snapshot. Refreshing is an explicit "
            "action and the only command that may use HTTPS."
        ),
        examples=(
            "Examples:\n"
            "  garbage intel kev status\n"
            "  garbage intel kev list --search CVE-2024 --limit 25"
        ),
    )
    intelligence_commands = intelligence.add_subparsers(
        dest="intel_command", required=True
    )
    kev = _command(
        intelligence_commands,
        "kev",
        help="inspect CISA Known Exploited Vulnerabilities metadata",
        description=(
            "Work with the local CISA KEV cache. 'status' and 'list' never use "
            "the network; 'refresh' does so only when explicitly requested."
        ),
        examples="Example:\n  garbage intel kev status",
    )
    kev_commands = kev.add_subparsers(dest="kev_command", required=True)
    refresh = _command(
        kev_commands,
        "refresh",
        aliases=("update",),
        help="explicitly refresh the KEV cache over HTTPS (alias: update)",
        description="Fetch the CISA KEV feed once and store its provenance locally.",
        examples="Example:\n  garbage intel kev refresh --force",
    )
    refresh.add_argument(
        "--force",
        action="store_true",
        help="bypass the 15-minute cache interval; still performs only one request",
    )
    _command(
        kev_commands,
        "status",
        aliases=("show",),
        help="show cached CISA KEV provenance (alias: show)",
        description="Show when and from where the cached KEV snapshot was stored.",
        examples="Example:\n  garbage intel kev status --json",
    )
    kev_list = _command(
        kev_commands,
        "list",
        aliases=("ls",),
        help="search cached CISA KEV metadata (alias: ls)",
        description="Filter the cached KEV entries locally; no network access.",
        examples="Example:\n  garbage intel kev ls --search CVE-2024 --limit 25",
    )
    kev_list.add_argument(
        "--search", default="", help="case-insensitive text filter (default: all entries)"
    )
    kev_list.add_argument(
        "--limit", type=int, default=25, help="maximum entries, 1-100 (default: 25)"
    )
    backup = _command(
        commands,
        "backup",
        aliases=("bk",),
        help="create a create-only database backup (alias: bk)",
        description=(
            "Write a versioned JSON archive or a consistent SQLite copy. An "
            "existing destination is never replaced."
        ),
        examples=(
            "Examples:\n"
            "  garbage backup --output evidence.json\n"
            "  garbage backup --format sqlite --output copy.sqlite3"
        ),
    )
    backup.add_argument(
        "--output",
        type=Path,
        required=True,
        help="new destination path (must not already exist)",
    )
    backup.add_argument(
        "--format",
        choices=("json", "sqlite"),
        default="json",
        help="json archive (default) or a consistent sqlite copy",
    )
    restore = _command(
        commands,
        "import",
        aliases=("imp",),
        help="import a versioned JSON evidence archive (alias: imp)",
        description=(
            "Validate an archive created by 'backup' before inserting anything. "
            "Invalid or conflicting archives leave the target database unchanged."
        ),
        examples="Example:\n  garbage import --input evidence.json",
    )
    restore.add_argument(
        "--input",
        type=Path,
        required=True,
        help="existing JSON archive from 'garbage backup' (maximum 10 MiB)",
    )

    investigation = _command(
        commands,
        "investigation",
        aliases=("inv", "case"),
        help="manage investigations (aliases: inv, case)",
        description="Create, list, inspect and change the status of investigations.",
        examples="Example:\n  garbage investigation list",
    )
    investigation_commands = investigation.add_subparsers(
        dest="investigation_command", required=True
    )
    create = _command(
        investigation_commands,
        "create",
        aliases=("new",),
        help="create an investigation (alias: new)",
        description="Create a new open investigation and print its generated ID.",
        examples="Example:\n  garbage inv new --name 'Case 001'",
    )
    create.add_argument("--name", help="short investigation name (required)")
    create.add_argument(
        "--description", default="", help="optional longer description"
    )
    _command(
        investigation_commands,
        "list",
        aliases=("ls",),
        help="list investigations (alias: ls)",
        description="List stored investigations and their current status.",
        examples="Example:\n  garbage inv ls",
    )
    inv_show = _command(
        investigation_commands,
        "show",
        aliases=("get",),
        help="show an investigation report (alias: get)",
        description="Print the integrated report for one investigation.",
        examples="Example:\n  garbage inv get --investigation-id ID",
    )
    inv_show.add_argument(
        "--investigation-id", help="investigation ID (see 'garbage investigation list')"
    )
    timeline = _command(
        investigation_commands,
        "timeline",
        aliases=("tl",),
        help="show chronological events (alias: tl)",
        description="Print observations and status changes in chronological order.",
        examples="Example:\n  garbage inv tl --investigation-id ID",
    )
    timeline.add_argument(
        "--investigation-id", help="investigation ID (see 'garbage investigation list')"
    )
    status = _command(
        investigation_commands,
        "set-status",
        aliases=("status",),
        help="open or close an investigation (alias: status)",
        description="Change an investigation's status and record a status event.",
        examples="Example:\n  garbage inv status --investigation-id ID --status closed",
    )
    status.add_argument(
        "--investigation-id", help="investigation ID (see 'garbage investigation list')"
    )
    status.add_argument(
        "--status",
        choices=("open", "closed", "cancelled"),
        help="new status: open, closed or cancelled",
    )

    observation = _command(
        commands,
        "observation",
        aliases=("obs",),
        help="record a sourced observation (alias: obs)",
        description="Add observations with an explicit source and collection basis.",
        examples=(
            "Example:\n"
            "  garbage obs add --investigation-id ID --title T --content C "
            "--source-reference URL --collection-basis public"
        ),
    )
    observation_commands = observation.add_subparsers(
        dest="observation_command", required=True
    )
    add = _command(
        observation_commands,
        "add",
        aliases=("new", "log"),
        help="add an observation (aliases: new, log)",
        description="Record one observation; closed investigations reject new evidence.",
        examples=(
            "Example:\n"
            "  garbage obs add --investigation-id ID --title 'Public notice' "
            "--content 'Observed value' --source-reference https://example.test/n "
            "--collection-basis public"
        ),
    )
    add.add_argument(
        "--investigation-id", help="investigation ID (see 'garbage investigation list')"
    )
    add.add_argument("--title", help="short observation title (required)")
    add.add_argument("--content", help="observed content (required)")
    add.add_argument(
        "--source-reference", help="URL, note identifier or other source (required)"
    )
    add.add_argument(
        "--collection-basis",
        required=True,
        choices=COLLECTION_BASES,
        help="why this source may be used: " + ", ".join(COLLECTION_BASES),
    )
    add.add_argument(
        "--observed-at",
        help="ISO 8601 observation time with timezone (defaults to now), e.g. 2025-03-01T10:00:00Z",
    )

    report = _command(
        commands,
        "report",
        aliases=("rep",),
        help="render an investigation report (alias: rep)",
        description=(
            "Render JSON (default), CSV or HTML. With --json the rendered text "
            "is wrapped in a JSON object instead of being printed raw."
        ),
        examples=(
            "Examples:\n"
            "  garbage rep --investigation-id ID\n"
            "  garbage rep --investigation-id ID --format csv --output report.csv"
        ),
    )
    report.add_argument(
        "--investigation-id", help="investigation ID (see 'garbage investigation list')"
    )
    report.add_argument(
        "--format",
        choices=("json", "html", "csv"),
        default="json",
        help="output format: json (default), html or csv",
    )
    report.add_argument(
        "--output",
        type=Path,
        help="create a report file without overwriting an existing file",
    )

    server = _command(
        commands,
        "serve",
        aliases=("web",),
        help="run the local development API and web interface (alias: web)",
        description="Serve the workstation on loopback. Blocks until interrupted.",
        examples="Example:\n  garbage serve --port 8000",
    )
    server.add_argument("--port", type=int, default=8000, help="loopback port, 0-65535 (default: 8000)")
    app = _command(
        commands,
        "app",
        aliases=("desktop",),
        help="open the workstation in its own window (alias: desktop)",
        description=(
            "Run the desktop wrapper instead of a browser tab. Port 0 picks a "
            "free loopback port."
        ),
        examples="Example:\n  garbage app --engine auto --port 0",
    )
    app.add_argument(
        "--engine",
        choices=("auto", "webview", "browser", "none"),
        default="auto",
        help="webview (pywebview), browser (Chromium app mode), none, or auto (default)",
    )
    app.add_argument(
        "--port", type=int, default=0, help="loopback port, 0-65535 (default: 0, a free port)"
    )

    forensics = _command(
        commands,
        "forensics",
        aliases=("fx",),
        help="analyze one explicitly provided local file (alias: fx)",
        description=(
            "Operate on one local file provided by the analyst; symlinks are "
            "not followed and no path outside the argument is scanned."
        ),
        examples="Example:\n  garbage fx hash --investigation-id ID --path evidence.bin",
    )
    forensics_commands = forensics.add_subparsers(
        dest="forensics_command", required=True
    )
    hash_command = _command(
        forensics_commands,
        "hash-file",
        aliases=("hash",),
        help="record a SHA-256 hash and metadata (alias: hash)",
        description="Hash one regular file and store its metadata as an observation.",
        examples="Example:\n  garbage fx hash --investigation-id ID --path evidence.bin",
    )
    hash_command.add_argument(
        "--investigation-id", help="investigation ID (see 'garbage investigation list')"
    )
    hash_command.add_argument(
        "--path", help="existing local regular file to hash (required)"
    )
    metadata_command = _command(
        forensics_commands,
        "document-metadata",
        aliases=("metadata",),
        help="inspect document metadata (alias: metadata)",
        description="Print filesystem metadata only; never opens a database.",
        examples="Example:\n  garbage fx metadata --path notes.txt --json",
    )
    metadata_command.add_argument(
        "--path", help="existing local document to inspect (required)"
    )
    return parser


def _require_text(value: object, label: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must not be empty (see --help for required options)")


def _validate_database_path(database: str) -> None:
    path = Path(database)
    if path.is_dir():
        raise ValueError(
            f"database path is a directory: {database} (pass a SQLite file via --database)"
        )
    if path.is_symlink() and not path.is_file():
        raise ValueError(
            f"database path is a broken symlink: {database} (pass a SQLite file via --database)"
        )
    parent = path.parent
    if parent.exists() and not parent.is_dir():
        raise ValueError(
            f"database parent is not a directory: {parent} (fix --database path)"
        )


def _validate_port(port: int) -> None:
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError(
            f"port must be between 0 and 65535 (got {port}); try --port 8000"
        )


def _validate_file_path(path: str, label: str) -> None:
    candidate = Path(path)
    if candidate.is_symlink() or not candidate.is_file():
        raise ValueError(
            f"{label} does not exist or is not a regular file: {path} "
            "(pass an existing local file via --path; symlinks are not followed)"
        )


def _validate_timestamp(value: str) -> None:
    try:
        normalize_timestamp(value)
    except ValueError as exc:
        raise ValueError(
            f"{exc}; use e.g. 2025-03-01T10:00:00Z or 2025-03-01T10:00:00+02:00"
        ) from exc


def validate_args(args: argparse.Namespace) -> None:
    """Reject malformed input before any database file is created or opened."""
    command = args.command
    uses_database = command in _DB_COMMANDS and not (
        command == "forensics"
        and args.forensics_command == "document-metadata"
    )
    if uses_database:
        _validate_database_path(args.database)
    if command in {"serve", "app"}:
        _validate_port(args.port)
    if (
        command == "intel"
        and args.intel_command == "kev"
        and args.kev_command == "list"
        and not 1 <= args.limit <= 100
    ):
        raise ValueError("limit must be between 1 and 100 (try --limit 25)")
    if command == "backup":
        output = args.output
        if output.exists() or output.is_symlink():
            raise ValueError(
                f"backup destination already exists: {output} (choose a new --output path)"
            )
        if output.is_dir():
            raise ValueError(f"backup destination must be a file path: {output}")
        if output.parent.exists() and not output.parent.is_dir():
            raise ValueError(
                f"backup output parent is not a directory: {output.parent}"
            )
        if output.resolve() == Path(args.database).resolve():
            raise ValueError("backup destination must differ from the source database")
    if command == "import":
        # The import path must obey the same rules as every other front end:
        # no symlinks, no directories, no traversal. Keep the long-standing
        # CLI wording for a missing file while surfacing the specific reason
        # for the other refusals (notably symbolic links).
        try:
            safe_path(args.input, "archive input", must_exist=True, expect_file=True)
        except InvalidPathError as exc:
            if "must exist" in str(exc):
                raise ValueError(
                    "archive input must be an existing regular file "
                    "(create one with 'garbage backup --output archive.json')"
                ) from exc
            raise ValueError(str(exc)) from exc
    if command == "investigation":
        if args.investigation_command in {"show", "timeline", "set-status"}:
            _require_text(args.investigation_id, "investigation id")
        if args.investigation_command == "create":
            _require_text(args.name, "name")
    if command == "observation":
        for field, label in (
            ("investigation_id", "investigation id"),
            ("title", "title"),
            ("content", "content"),
            ("source_reference", "source reference"),
        ):
            _require_text(getattr(args, field), label)
        if args.observed_at is not None:
            _validate_timestamp(args.observed_at)
    if command == "report":
        _require_text(args.investigation_id, "investigation id")
        if args.output is not None and (args.output.exists() or args.output.is_symlink()):
            raise ValueError(f"output already exists: {args.output} (choose a new --output path)")
    if command == "forensics":
        if args.forensics_command == "hash-file":
            _require_text(args.investigation_id, "investigation id")
            _validate_file_path(args.path, "file")
        elif args.forensics_command == "document-metadata":
            _validate_file_path(args.path, "document")


def _error_hint(exc: BaseException, args: argparse.Namespace | None) -> str:
    message = str(exc).casefold()
    command = getattr(args, "command", None) if args is not None else None
    if "investigation not found" in message:
        return "Run 'garbage investigation list' to get a valid --investigation-id."
    if "investigation is closed" in message:
        return (
            "Reopen it first: 'garbage investigation set-status --investigation-id ID "
            "--status open'."
        )
    if "timestamp" in message or "iso 8601" in message:
        return "Use an ISO 8601 time with timezone, e.g. 2025-03-01T10:00:00Z."
    if "port must be" in message:
        return "Choose a port from 0 to 65535, e.g. 'garbage serve --port 8000'."
    if "limit must be" in message:
        return "Choose a limit from 1 to 100, e.g. 'garbage intel kev list --limit 25'."
    if "no cisa kev cache" in message:
        return "Populate the cache explicitly with 'garbage intel kev refresh'."
    if "backup destination already exists" in message or "output already exists" in message:
        return "Pick a different --output path; existing files are never overwritten."
    if (
        "archive input" in message
        or "archive must match" in message
        or "unsupported archive" in message
        or "archive schema" in message
    ):
        return "Create a compatible archive with 'garbage backup --output archive.json' (max 10 MiB)."
    if "existing regular file" in message or "source database" in message:
        return "Run 'garbage init' first, then retry with the same --database path."
    if "must not be empty" in message:
        return "Give the required option a non-empty value; see 'garbage <command> --help'."
    if "database path" in message:
        return "--database must point to a SQLite file, not a directory."
    if "does not exist" in message or "not a regular file" in message:
        return "Pass an existing local file to --path; symlinks are not followed."
    if "conflicts with existing" in message:
        return "Import into a fresh --database instead of a database with those IDs."
    if "invalid choice" in message:
        return "Run 'garbage --help' or 'garbage <command> --help' for valid choices."
    if "required" in message:
        return "Run 'garbage <command> --help' to see all required options."
    if command:
        return f"Check the arguments and run 'garbage {command} --help' for examples."
    return "Run 'garbage --help' to list commands and options."


def _emit_error(exc: BaseException, args: argparse.Namespace | None, json_mode: bool) -> None:
    message = sanitize_log(exc) or exc.__class__.__name__
    hint = sanitize_log(_error_hint(exc, args))
    if json_mode:
        error: dict[str, object] = {"message": message, "hint": hint}
        if isinstance(exc, AppError):
            error["code"] = exc.code
        payload: dict[str, object] = {"error": error}
        if args is not None and getattr(args, "command", None):
            payload["command"] = args.command
        print(json.dumps(payload, ensure_ascii=False), file=sys.stderr)
    else:
        print(f"garbage: {message}", file=sys.stderr)
        if hint:
            print(f"hint: {hint}", file=sys.stderr)


def _emit(result: object) -> None:
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    _CommandParser.json_requested = "--json" in arguments
    parser = build_parser()
    args = parser.parse_args(arguments)
    _canonicalize_aliases(parser, args)
    json_mode = bool(getattr(args, "json", False))
    try:
        validate_args(args)
        if (
            args.command == "forensics"
            and args.forensics_command == "document-metadata"
        ):
            _emit(get_document_metadata(args.path))
            return 0
        if args.command == "doctor":
            result = runtime_diagnostics()
            _emit(result)
            return 0 if all(item["supported"] for item in result.values()) else 2
        if args.command == "backup":
            if args.format == "sqlite":
                result = backup_sqlite_database(args.database, args.output)
            else:
                result = create_json_backup(args.database, args.output)
            _emit(result)
            return 0
        if args.command == "import":
            input_path = existing_file(
                args.input, "archive input", max_bytes=MAX_ARCHIVE_BYTES
            )
            with input_path.open("rb") as source:
                raw_archive = source.read(MAX_ARCHIVE_BYTES + 1)
            if len(raw_archive) > MAX_ARCHIVE_BYTES:
                raise ValueError("archive input exceeds the 10 MiB limit")
            try:
                archive = json.loads(raw_archive.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("archive input must be valid UTF-8 JSON") from exc
            _emit(import_archive(args.database, archive))
            return 0
        initialize(args.database)
        if args.command == "init":
            result = {"database": args.database, "initialized": True}
        elif args.command == "investigation":
            if args.investigation_command == "create":
                result = create_investigation(args.database, args.name, args.description)
            elif args.investigation_command == "list":
                result = list_investigations(args.database)
            elif args.investigation_command == "show":
                result = build_report(args.database, args.investigation_id)
            elif args.investigation_command == "timeline":
                result = build_timeline(args.database, args.investigation_id)
            else:
                result = set_investigation_status(
                    args.database, args.investigation_id, args.status
                )
        elif args.command == "observation":
            result = add_observation(
                args.database,
                args.investigation_id,
                args.title,
                args.content,
                args.source_reference,
                args.collection_basis,
                args.observed_at,
            )
        elif args.command == "intel":
            if args.intel_command == "kev":
                if args.kev_command == "refresh":
                    result = refresh_cisa_kev(args.database, force=args.force)
                elif args.kev_command == "status":
                    result = cached_status(args.database)
                else:
                    result = list_cached(
                        args.database, search=args.search, limit=args.limit
                    )
        elif args.command == "serve":
            parse_integer(args.port, "port", minimum=0, maximum=65535)
            if json_mode:
                _emit({"command": "serve", "port": args.port, "status": "starting"})
            serve(args.database, args.port)
            return 0
        elif args.command == "app":
            from .desktop import DesktopError, run as run_desktop

            parse_integer(args.port, "port", minimum=0, maximum=65535)
            if json_mode:
                _emit({"command": "app", "port": args.port, "status": "starting"})
            try:
                run_desktop(args.database, engine=args.engine, port=args.port)
            except DesktopError as exc:
                message = sanitize_log(exc)
                if json_mode:
                    _emit_error(exc, args, json_mode=True)
                else:
                    print(f"garbage app: {message}", file=sys.stderr)
                return 2
            return 0
        elif args.command == "forensics":
            analysis = hash_file(args.path)
            observation = add_observation(
                args.database,
                args.investigation_id,
                f"File hash: {analysis['file_name']}",
                (
                    f"SHA-256: {analysis['sha256']}\n"
                    f"Size bytes: {analysis['size_bytes']}\n"
                    f"Filesystem modified at: {analysis['modified_at']}"
                ),
                Path(analysis["path"]).as_uri(),
                "user-provided",
            )
            result = {"file_analysis": analysis, "observation": observation}
        elif args.command == "report":
            report = build_report(args.database, args.investigation_id)
            if args.format == "html":
                rendered = render_html_report(report)
            elif args.format == "csv":
                # Keep the CLI's original row-per-observation CSV contract;
                # the API/HTML exports keep the extra investigation row.
                rendered = render_csv_report(report, include_investigation_row=False)
            else:
                rendered = json.dumps(report, ensure_ascii=False, indent=2)
            if args.output is not None:
                try:
                    with args.output.open("x", encoding="utf-8", newline="") as destination:
                        destination.write(rendered)
                except FileExistsError as exc:
                    raise ValueError(f"output already exists: {args.output}") from exc
                _emit({"format": args.format, "output": str(args.output)})
            elif json_mode:
                _emit(
                    {
                        "format": args.format,
                        "report": report if args.format == "json" else rendered,
                    }
                )
            else:
                sys.stdout.write(rendered)
                if not rendered.endswith("\n"):
                    sys.stdout.write("\n")
            return 0
        else:
            raise ValueError(f"unsupported command: {args.command}")
    except (OSError, ValueError) as exc:
        _emit_error(exc, args, json_mode)
        return 2
    _emit(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
