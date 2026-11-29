"""Tests for the self-contained schema, migration and WAL audits (G-1166/67/72)."""

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import db, schema_audit


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class AuditSchemaTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_initialized_database_matches_expected_schema_and_api_models(self):
        database = self.directory / "case.sqlite3"
        db.initialize(database)

        report = schema_audit.audit_schema(database)

        self.assertTrue(report["consistent"])
        self.assertEqual(report["missing_tables"], [])
        self.assertEqual(report["missing_indexes"], [])
        self.assertEqual(report["missing_columns"], {})
        self.assertEqual(report["api_model_issues"], {})
        self.assertEqual(report["unexpected_tables"], [])
        self.assertIn("investigations", report["actual_tables"])
        self.assertIn("entities_unique_identifier", report["actual_indexes"])
        self.assertLessEqual(
            set(report["expected_tables"]), set(report["actual_tables"])
        )

    def test_audit_is_read_only(self):
        database = self.directory / "case.sqlite3"
        db.initialize(database)
        before = _digest(database)

        schema_audit.audit_schema(database)

        self.assertEqual(_digest(database), before)

    def test_legacy_database_reports_missing_structures_and_api_fields(self):
        database = self.directory / "legacy.sqlite3"
        connection = sqlite3.connect(database)
        try:
            connection.execute(
                "CREATE TABLE investigations (id TEXT PRIMARY KEY, name TEXT NOT NULL)"
            )
            connection.commit()
        finally:
            connection.close()

        report = schema_audit.audit_schema(database)

        self.assertFalse(report["consistent"])
        self.assertIn("investigations", report["actual_tables"])
        self.assertIn("observations", report["missing_tables"])
        self.assertIn("sources_title", report["missing_indexes"])
        self.assertIn("objective", report["missing_columns"]["investigations"])
        self.assertIn("status", report["missing_columns"]["investigations"])
        self.assertIn("investigation", report["api_model_issues"])
        self.assertIn(
            "objective",
            report["api_model_issues"]["investigation"]["missing_fields"],
        )

    def test_dropped_index_is_detected(self):
        database = self.directory / "case.sqlite3"
        db.initialize(database)
        connection = sqlite3.connect(database)
        try:
            connection.execute("DROP INDEX sources_title")
            connection.commit()
        finally:
            connection.close()

        report = schema_audit.audit_schema(database)

        self.assertFalse(report["consistent"])
        self.assertIn("sources_title", report["missing_indexes"])

    def test_missing_database_raises(self):
        with self.assertRaisesRegex(FileNotFoundError, "database does not exist"):
            schema_audit.audit_schema(self.directory / "absent.sqlite3")


class IdempotentMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_fresh_database_is_not_created_at_source_path(self):
        target = self.directory / "fresh.sqlite3"

        report = schema_audit.check_idempotent_migrations(target)

        self.assertTrue(report["consistent"])
        self.assertTrue(report["isolated_copy"])
        self.assertEqual(report["second_run_differences"], [])
        self.assertIn("column added: activities.action", report["first_run_differences"])
        self.assertEqual(report["migration_count"], len(db.MIGRATIONS))
        self.assertEqual(report["duplicate_migration_descriptions"], 0)
        self.assertGreater(report["tables"], 0)
        self.assertFalse(target.exists())

    def test_initialized_database_is_unchanged_by_the_check(self):
        database = self.directory / "case.sqlite3"
        db.initialize(database)
        connection = sqlite3.connect(database)
        try:
            connection.execute(
                """INSERT INTO investigations
                   (id, name, description, created_at, status, updated_at)
                   VALUES ('case-1', 'Existing case', 'kept',
                           '2026-01-01T00:00:00Z', 'open', '')"""
            )
            connection.commit()
        finally:
            connection.close()
        before = _digest(database)

        report = schema_audit.check_idempotent_migrations(database)

        self.assertEqual(_digest(database), before)
        self.assertTrue(report["consistent"])
        self.assertEqual(report["first_run_differences"], [])
        self.assertEqual(report["second_run_differences"], [])
        self.assertEqual(report["migration_count"], len(db.MIGRATIONS))

    def test_repeated_trigger_redefinition_is_detected(self):
        database = self.directory / "case.sqlite3"
        db.initialize(database)
        original = db.initialize
        counter = iter(range(10))

        def drifting_initialize(path):
            original(path)
            connection = sqlite3.connect(path)
            try:
                value = next(counter)
                connection.execute("DROP TRIGGER IF EXISTS audit_drift")
                connection.execute(
                    "CREATE TRIGGER audit_drift AFTER INSERT ON investigations "
                    f"BEGIN SELECT {value}; END"
                )
                connection.commit()
            finally:
                connection.close()

        with mock.patch.object(schema_audit.db, "initialize", side_effect=drifting_initialize):
            report = schema_audit.check_idempotent_migrations(database)

        self.assertFalse(report["consistent"])
        self.assertIn(
            "trigger changed: audit_drift", report["second_run_differences"]
        )

    def test_repeated_column_drift_is_detected(self):
        database = self.directory / "case.sqlite3"
        db.initialize(database)
        original = db.initialize
        counter = iter(range(10))

        def drifting_initialize(path):
            original(path)
            connection = sqlite3.connect(path)
            try:
                connection.execute(
                    f"ALTER TABLE investigations ADD COLUMN drift_{next(counter)} TEXT"
                )
            finally:
                connection.close()

        with mock.patch.object(schema_audit.db, "initialize", side_effect=drifting_initialize):
            report = schema_audit.check_idempotent_migrations(database)

        self.assertFalse(report["consistent"])
        self.assertTrue(
            any(
                difference.startswith("column added: investigations.drift_")
                for difference in report["second_run_differences"]
            )
        )


class WalReportTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_long_wal_session_reports_checkpoint_and_file_sizes(self):
        database = self.directory / "case.sqlite3"
        db.initialize(database)
        connection = sqlite3.connect(database)
        try:
            self.assertEqual(
                connection.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal"
            )
            connection.execute("BEGIN")
            connection.executemany(
                """INSERT INTO activities
                   (id, action, target_type, summary, created_at)
                   VALUES (?, 'stress', 'case', ?, '2026-01-01T00:00:00Z')""",
                [
                    (f"activity-{index}", "payload" * 80)
                    for index in range(400)
                ],
            )
            connection.commit()

            report = schema_audit.wal_report(database)

            self.assertEqual(report["journal_mode"], "wal")
            self.assertGreater(report["page_size"], 0)
            self.assertGreater(report["page_count"], 0)
            self.assertGreaterEqual(report["freelist_count"], 0)
            self.assertGreater(report["database_size_bytes"], 0)
            self.assertGreater(report["wal_size_before_bytes"], 0)
            self.assertGreaterEqual(report["wal_size_after_bytes"], 0)
            checkpoint = report["checkpoint"]
            self.assertEqual(checkpoint["mode"], "PASSIVE")
            self.assertTrue(checkpoint["performed"])
            self.assertGreaterEqual(checkpoint["busy"], 0)
            self.assertGreater(checkpoint["log_pages"], 0)
            self.assertEqual(
                checkpoint["checkpointed_pages"], checkpoint["log_pages"]
            )
            # The session is still usable after the diagnostic checkpoint.
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM activities").fetchone()[0],
                400,
            )
        finally:
            connection.close()

    def test_non_wal_database_skips_checkpoint(self):
        database = self.directory / "case.sqlite3"
        db.initialize(database)

        report = schema_audit.wal_report(database)

        self.assertEqual(report["journal_mode"], "delete")
        self.assertGreater(report["database_size_bytes"], 0)
        self.assertEqual(report["wal_size_before_bytes"], 0)
        self.assertEqual(report["wal_size_after_bytes"], 0)
        self.assertFalse(report["checkpoint"]["performed"])
        self.assertEqual(report["checkpoint"]["reason"], "journal_mode is not wal")

    def test_freelist_matches_database_pragma(self):
        database = self.directory / "case.sqlite3"
        connection = sqlite3.connect(database)
        try:
            connection.execute("CREATE TABLE churn (id INTEGER, blob TEXT)")
            connection.executemany(
                "INSERT INTO churn VALUES (?, ?)",
                [(index, "x" * 400) for index in range(200)],
            )
            connection.commit()
            connection.execute("DELETE FROM churn")
            connection.commit()
            expected = connection.execute("PRAGMA freelist_count").fetchone()[0]
        finally:
            connection.close()

        report = schema_audit.wal_report(database)

        self.assertIsInstance(report["freelist_count"], int)
        self.assertEqual(report["freelist_count"], expected)
        self.assertGreater(expected, 0)

    def test_missing_database_raises(self):
        with self.assertRaisesRegex(FileNotFoundError, "database does not exist"):
            schema_audit.wal_report(self.directory / "absent.sqlite3")


if __name__ == "__main__":
    unittest.main()
