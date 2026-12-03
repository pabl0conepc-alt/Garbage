"""Self-contained SQLite schema, migration and WAL audits.

The helpers here never change application runtime behaviour: they open
throwaway databases, inspect schema metadata and return JSON-serialisable
reports.  They are meant for diagnostics, CI checks and manual investigation,
not for use inside request handlers.
"""

from __future__ import annotations

import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import db

# Tables created by BASE_SCHEMA and by the additive migrations in db.py.
# Kept explicitly so the audit can flag a database whose SQL schema is older
# than the code that is supposed to have migrated it.
EXPECTED_TABLES = frozenset(
    {
        "activities",
        "ai_sessions",
        "application_settings",
        "assistant_conversations",
        "assistant_messages",
        "attack_meta",
        "attack_objects",
        "attack_relations",
        "attack_tactics",
        "attack_techniques",
        "board_connections",
        "board_elements",
        "boards",
        "case_techniques",
        "cti_pushes",
        "entities",
        "entity_aliases",
        "entity_sources",
        "evidence",
        "evidence_events",
        "evidence_notes",
        "file_analyses",
        "geo_points",
        "indicator_assessments",
        "intel_api_keys",
        "intel_cache",
        "intel_results",
        "intel_runs",
        "intel_source_status",
        "investigation_entities",
        "investigation_sources",
        "investigation_status_events",
        "investigations",
        "live_checks",
        "module_registry",
        "monitor_runs",
        "monitors",
        "notifications",
        "observations",
        "osint_files",
        "osint_investigations",
        "osint_notes",
        "osint_relation_history",
        "osint_relation_reviews",
        "osint_runs",
        "plugin_registry",
        "registry_auth",
        "registry_history",
        "registry_people",
        "relationships",
        "resolution_decisions",
        "schema_migrations",
        "search_index",
        "sigma_meta",
        "sigma_rules",
        "sniper_edges",
        "sniper_events",
        "sniper_findings",
        "sniper_nodes",
        "sniper_searches",
        "sniper_suppressed",
        "sources",
        "taxii_objects",
        "taxii_pulls",
        "taxii_servers",
        "transform_runs",
        "yara_rulesets",
    }
)

EXPECTED_INDEXES = frozenset(
    {
        "activities_investigation",
        "activities_time",
        "assistant_messages_conversation",
        "attack_relations_target",
        "board_connections_board",
        "board_elements_board",
        "entities_identifier",
        "entities_type_name",
        "entities_unique_identifier",
        "entity_aliases_entity",
        "evidence_events_evidence",
        "evidence_investigation",
        "evidence_notes_evidence",
        "evidence_sha256",
        "file_analyses_case_created",
        "geo_points_case",
        "intel_results_run",
        "intel_runs_started",
        "live_checks_url",
        "monitor_runs_monitor",
        "monitors_due",
        "notifications_unread",
        "observations_investigation_time",
        "osint_investigations_updated",
        "registry_history_person",
        "relationships_investigation",
        "relationships_source",
        "relationships_target",
        "relationships_unique_edge",
        "sniper_events_search",
        "sniper_findings_search",
        "sniper_searches_created",
        "sources_title",
        "taxii_objects_type",
        "transform_runs_entity",
    }
)

# FTS5 shadow tables are implementation details of a virtual table and must
# not be mistaken for missing or unexpected application tables.
FTS_TABLES = frozenset({"search_index"})
FTS_SHADOW_PREFIXES = tuple(f"{name}_" for name in FTS_TABLES)

# Fields the API layer exposes for each model.  This is an independent
# expectation: a schema change that drops or renames one of these columns is
# reported even when the reference database was generated from the same code.
API_MODELS: dict[str, tuple[str, tuple[str, ...]]] = {
    "investigation": (
        "investigations",
        (
            "id",
            "name",
            "description",
            "objective",
            "archived_at",
            "created_at",
            "updated_at",
            "status",
        ),
    ),
    "observation": (
        "observations",
        (
            "id",
            "investigation_id",
            "title",
            "content",
            "source_reference",
            "collection_basis",
            "observed_at",
            "recorded_at",
        ),
    ),
    "entity": (
        "entities",
        (
            "id",
            "entity_type",
            "name",
            "identifier",
            "description",
            "source_reference",
            "collection_basis",
            "confidence",
            "verification_status",
            "created_at",
            "updated_at",
        ),
    ),
    "relationship": (
        "relationships",
        (
            "id",
            "investigation_id",
            "source_entity_id",
            "target_entity_id",
            "relationship_type",
            "description",
            "source_reference",
            "confidence",
            "verification_status",
            "created_at",
            "updated_at",
        ),
    ),
    "source": (
        "sources",
        (
            "id",
            "title",
            "reference",
            "category",
            "description",
            "accessed_at",
            "verification_status",
            "created_at",
            "updated_at",
        ),
    ),
    "evidence": (
        "evidence",
        (
            "id",
            "investigation_id",
            "title",
            "evidence_type",
            "description",
            "source_reference",
            "original_name",
            "stored_name",
            "media_type",
            "size_bytes",
            "sha256",
            "acquired_at",
            "recorded_at",
            "integrity_status",
            "image_format",
            "image_width",
            "image_height",
        ),
    ),
    "file_analysis": (
        "file_analyses",
        (
            "id",
            "investigation_id",
            "file_name",
            "format",
            "media_type",
            "size_bytes",
            "sha256",
            "analysis_json",
            "created_at",
            "tlsh",
            "ssdeep",
        ),
    ),
    "board": (
        "boards",
        (
            "id",
            "investigation_id",
            "name",
            "viewport_x",
            "viewport_y",
            "zoom",
            "layers",
            "revision",
            "created_at",
            "updated_at",
        ),
    ),
    "board_element": (
        "board_elements",
        (
            "id",
            "board_id",
            "element_kind",
            "entity_id",
            "label",
            "content",
            "x",
            "y",
            "width",
            "height",
            "layer",
            "z_index",
            "created_at",
            "updated_at",
        ),
    ),
    "activity": (
        "activities",
        (
            "id",
            "investigation_id",
            "actor",
            "action",
            "target_type",
            "target_id",
            "summary",
            "created_at",
        ),
    ),
    "indicator_assessment": (
        "indicator_assessments",
        ("indicator_type", "value", "verification_status", "note", "updated_at"),
    ),
    "intel_run": (
        "intel_runs",
        (
            "id",
            "investigation_id",
            "query_type",
            "query_value",
            "status",
            "connector_count",
            "result_count",
            "started_at",
            "finished_at",
        ),
    ),
    "intel_result": (
        "intel_results",
        (
            "id",
            "run_id",
            "connector_id",
            "status",
            "cached",
            "result_type",
            "value",
            "data_json",
            "source_url",
            "response_sha256",
            "error",
            "elapsed_ms",
            "fetched_at",
        ),
    ),
    "intel_source_status": (
        "intel_source_status",
        (
            "connector_id",
            "last_status",
            "last_error",
            "last_latency_ms",
            "last_run_at",
            "success_count",
            "error_count",
            "total_latency_ms",
        ),
    ),
    "monitor": (
        "monitors",
        (
            "id",
            "name",
            "query_type",
            "query_value",
            "connectors_json",
            "interval_minutes",
            "investigation_id",
            "enabled",
            "created_at",
            "updated_at",
            "next_run_at",
            "last_run_at",
            "last_status",
        ),
    ),
    "monitor_run": (
        "monitor_runs",
        (
            "id",
            "monitor_id",
            "intel_run_id",
            "trigger",
            "status",
            "added_count",
            "removed_count",
            "diff_json",
            "error",
            "started_at",
            "finished_at",
        ),
    ),
    "notification": (
        "notifications",
        (
            "id",
            "kind",
            "monitor_id",
            "monitor_run_id",
            "title",
            "body",
            "created_at",
            "read_at",
        ),
    ),
    "assistant_conversation": (
        "assistant_conversations",
        ("id", "title", "model", "status", "error", "created_at", "updated_at"),
    ),
    "assistant_message": (
        "assistant_messages",
        (
            "id",
            "conversation_id",
            "role",
            "content",
            "tool_calls_json",
            "tool_call_id",
            "tool_name",
            "action_json",
            "created_at",
        ),
    ),
    "module": (
        "module_registry",
        ("module_id", "name", "description", "category", "version", "state", "updated_at"),
    ),
    "setting": ("application_settings", ("key", "value", "updated_at")),
    "geo_point": (
        "geo_points",
        (
            "id",
            "investigation_id",
            "label",
            "latitude",
            "longitude",
            "note",
            "source_reference",
            "observed_at",
            "created_at",
        ),
    ),
    "live_check": (
        "live_checks",
        (
            "id",
            "url",
            "final_url",
            "result_json",
            "screenshot",
            "investigation_id",
            "created_at",
        ),
    ),
    "sniper_search": (
        "sniper_searches",
        (
            "id",
            "investigation_id",
            "root_type",
            "root_value",
            "purpose",
            "legal_basis",
            "options_json",
            "status",
            "query_count",
            "finding_count",
            "error",
            "created_at",
            "finished_at",
        ),
    ),
    "taxii_server": (
        "taxii_servers",
        (
            "id",
            "name",
            "discovery_url",
            "username",
            "password",
            "created_at",
            "last_pull_at",
        ),
    ),
    "sigma_rule": (
        "sigma_rules",
        ("id", "title", "status", "level", "description", "tags", "raw"),
    ),
    "yara_ruleset": (
        "yara_rulesets",
        (
            "id",
            "name",
            "description",
            "source",
            "enabled",
            "rule_count",
            "rule_names",
            "created_at",
            "updated_at",
        ),
    ),
}


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


@contextmanager
def _readonly(path: Path) -> Iterator[sqlite3.Connection]:
    uri = f"{path.resolve().as_uri()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
    finally:
        connection.close()


def _is_shadow(name: str) -> bool:
    return name.startswith("sqlite_") or name.startswith(FTS_SHADOW_PREFIXES)


def _tables(connection: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
        if not _is_shadow(row[0])
    }


def _indexes(connection: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
        )
        if not _is_shadow(row[0])
    }


def _columns(connection: sqlite3.Connection) -> dict[str, list[str]]:
    return {
        table: [
            row[1]
            for row in connection.execute(f"PRAGMA table_info({_quote(table)})")
        ]
        for table in sorted(_tables(connection))
    }


def _snapshot(path: Path) -> dict[str, Any]:
    with _readonly(path) as connection:
        # Keep definitions, not just names: a migration that rewrites an
        # index/trigger/table in place is non-idempotent even though the set
        # of object names never changes.
        table_defs = sorted(
            (row[0], row[1])
            for row in connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'table'"
            )
            if not _is_shadow(row[0])
        )
        index_defs = sorted(
            (row[0], row[1])
            for row in connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'index'"
            )
            if not _is_shadow(row[0])
        )
        tables = [name for name, _ in table_defs]
        columns = {
            table: [
                [row[1], row[2], int(row[3]), row[4], int(row[5])]
                for row in connection.execute(
                    f"PRAGMA table_info({_quote(table)})"
                )
            ]
            for table in tables
        }
        trigger_defs = sorted(
            (row[0], row[1])
            for row in connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'trigger'"
            )
            if not _is_shadow(row[0])
        )
        migrations = (
            [
                [int(row["version"]), row["description"]]
                for row in connection.execute(
                    "SELECT version, description FROM schema_migrations"
                )
            ]
            if "schema_migrations" in tables
            else []
        )
        registry_counts = {}
        for table in ("module_registry", "application_settings"):
            if table in tables:
                registry_counts[table] = int(
                    connection.execute(
                        f"SELECT COUNT(*) FROM {_quote(table)}"
                    ).fetchone()[0]
                )
    migrations.sort()
    return {
        "tables": table_defs,
        "indexes": index_defs,
        "triggers": trigger_defs,
        "columns": columns,
        "migrations": migrations,
        "registry_counts": registry_counts,
    }


def _differences(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    changes: list[str] = []
    for key, label in (
        ("tables", "table"),
        ("indexes", "index"),
        ("triggers", "trigger"),
    ):
        old = {name: sql for name, sql in before[key]}
        new = {name: sql for name, sql in after[key]}
        changes.extend(f"{label} added: {name}" for name in sorted(new.keys() - old.keys()))
        changes.extend(f"{label} removed: {name}" for name in sorted(old.keys() - new.keys()))
        for name in sorted(old.keys() & new.keys()):
            if old[name] != new[name]:
                changes.append(f"{label} changed: {name}")

    old_columns = before["columns"]
    new_columns = after["columns"]
    for table in sorted(set(old_columns) | set(new_columns)):
        old_by_name = {column[0]: column for column in old_columns.get(table, [])}
        new_by_name = {column[0]: column for column in new_columns.get(table, [])}
        for column in sorted(set(new_by_name) - set(old_by_name)):
            changes.append(f"column added: {table}.{column}")
        for column in sorted(set(old_by_name) - set(new_by_name)):
            changes.append(f"column removed: {table}.{column}")
        for column in sorted(set(old_by_name) & set(new_by_name)):
            if old_by_name[column] != new_by_name[column]:
                changes.append(f"column changed: {table}.{column}")

    old_migrations = {tuple(item) for item in before["migrations"]}
    new_migrations = {tuple(item) for item in after["migrations"]}
    for version, description in sorted(new_migrations - old_migrations):
        changes.append(f"migration added: {version}:{description}")
    for version, description in sorted(old_migrations - new_migrations):
        changes.append(f"migration removed: {version}:{description}")

    for table in sorted(
        set(before["registry_counts"]) | set(after["registry_counts"])
    ):
        old_count = before["registry_counts"].get(table, 0)
        new_count = after["registry_counts"].get(table, 0)
        if old_count != new_count:
            changes.append(f"registry rows changed: {table} {old_count}->{new_count}")
    return sorted(changes)


def audit_schema(database: str | Path) -> dict[str, Any]:
    """Compare a database with the schema expected by the current SQL and API.

    A fresh reference database is built from :func:`garbage_intel.db.initialize`
    in a temporary directory.  Tables, indexes and columns are then compared
    against the target.  The target is opened read-only and is never modified.
    """
    path = Path(database)
    if str(database) == ":memory:" or not path.is_file():
        raise FileNotFoundError(f"database does not exist: {database}")

    with tempfile.TemporaryDirectory(prefix="garbage-schema-audit-") as directory:
        reference_path = Path(directory) / "reference.sqlite3"
        db.initialize(reference_path)

        with _readonly(path) as target, _readonly(reference_path) as reference:
            expected_tables = set(EXPECTED_TABLES)
            if not db.fts5_available(target):
                expected_tables.discard("search_index")

            actual_tables = _tables(target)
            actual_indexes = _indexes(target)
            expected_columns = _columns(reference)
            actual_columns = _columns(target)

            missing_tables = sorted(expected_tables - actual_tables)
            unexpected_tables = sorted(actual_tables - expected_tables)
            missing_indexes = sorted(EXPECTED_INDEXES - actual_indexes)
            unexpected_indexes = sorted(actual_indexes - EXPECTED_INDEXES)
            reference_missing = sorted(expected_tables - set(expected_columns))

            missing_columns: dict[str, list[str]] = {}
            for table in sorted(expected_tables & actual_tables):
                expected = set(expected_columns.get(table, ()))
                present = set(actual_columns.get(table, ()))
                absent = sorted(expected - present)
                if absent:
                    missing_columns[table] = absent

            api_model_issues: dict[str, dict[str, Any]] = {}
            for model, (table, fields) in sorted(API_MODELS.items()):
                present = set(actual_columns.get(table, ()))
                absent = sorted(set(fields) - present)
                if absent:
                    api_model_issues[model] = {
                        "table": table,
                        "missing_fields": absent,
                    }

    consistent = not (
        missing_tables
        or missing_indexes
        or missing_columns
        or api_model_issues
        or reference_missing
    )
    return {
        "database": str(database),
        "expected_tables": sorted(expected_tables),
        "actual_tables": sorted(actual_tables),
        "missing_tables": missing_tables,
        "unexpected_tables": unexpected_tables,
        "expected_indexes": sorted(EXPECTED_INDEXES),
        "actual_indexes": sorted(actual_indexes),
        "missing_indexes": missing_indexes,
        "unexpected_indexes": unexpected_indexes,
        "missing_columns": missing_columns,
        "reference_missing_tables": reference_missing,
        "api_model_issues": api_model_issues,
        "consistent": consistent,
    }


def check_idempotent_migrations(database: str | Path) -> dict[str, Any]:
    """Run ``db.initialize`` twice on an isolated copy and compare structures.

    The source database is copied with SQLite's backup API, so WAL contents are
    included and the original file is never written.  A non-existent path is
    treated as a fresh database.
    """
    source_path = Path(database)
    with tempfile.TemporaryDirectory(prefix="garbage-migration-check-") as directory:
        copy_path = Path(directory) / "copy.sqlite3"
        sqlite3.connect(copy_path).close()
        if str(database) != ":memory:" and source_path.is_file():
            with _readonly(source_path) as source:
                destination = sqlite3.connect(copy_path)
                try:
                    source.backup(destination)
                finally:
                    destination.close()

        before = _snapshot(copy_path)
        db.initialize(copy_path)
        after_first = _snapshot(copy_path)
        db.initialize(copy_path)
        after_second = _snapshot(copy_path)

    first_differences = _differences(before, after_first)
    second_differences = _differences(after_first, after_second)
    descriptions = [item[1] for item in after_second["migrations"]]
    duplicates = len(descriptions) - len(set(descriptions))
    return {
        "database": str(database),
        "isolated_copy": True,
        "runs": 2,
        "structure_before": before,
        "structure_after_first": after_first,
        "structure_after_second": after_second,
        "first_run_differences": first_differences,
        "second_run_differences": second_differences,
        "duplicate_migration_descriptions": duplicates,
        "tables": len(after_second["tables"]),
        "indexes": len(after_second["indexes"]),
        "migration_count": len(after_second["migrations"]),
        "consistent": not second_differences and duplicates == 0,
    }


def wal_report(database: str | Path) -> dict[str, Any]:
    """Report WAL mode, page usage, file sizes and a passive checkpoint.

    The checkpoint is only issued when the database is actually in WAL mode;
    PASSIVE never waits for readers and is safe to run for diagnostics.  WAL
    sizes are measured immediately before and after the checkpoint so a long
    session can be evaluated without another connection closing the WAL.
    """
    path = Path(database)
    in_memory = str(database) == ":memory:"
    if not in_memory and not path.is_file():
        raise FileNotFoundError(f"database does not exist: {database}")

    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    try:
        journal_mode = str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
        page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
        freelist_count = int(connection.execute("PRAGMA freelist_count").fetchone()[0])

        checkpoint: dict[str, Any] = {
            "mode": "PASSIVE",
            "performed": False,
            "reason": "journal_mode is not wal",
        }
        wal_path = Path(f"{path}-wal")
        shm_path = Path(f"{path}-shm")
        wal_before = wal_path.stat().st_size if not in_memory and wal_path.is_file() else 0

        if journal_mode == "wal":
            row = connection.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            checkpoint = {
                "mode": "PASSIVE",
                "performed": True,
                "busy": int(row[0]),
                "log_pages": int(row[1]),
                "checkpointed_pages": int(row[2]),
            }

        wal_after = wal_path.stat().st_size if not in_memory and wal_path.is_file() else 0
        shm_size = shm_path.stat().st_size if not in_memory and shm_path.is_file() else 0
    finally:
        connection.close()

    return {
        "database": str(database),
        "journal_mode": journal_mode,
        "page_size": page_size,
        "page_count": page_count,
        "freelist_count": freelist_count,
        "database_size_bytes": None if in_memory else path.stat().st_size,
        "wal_size_before_bytes": wal_before,
        "wal_size_after_bytes": wal_after,
        "shm_size_bytes": shm_size,
        "checkpoint": checkpoint,
    }
