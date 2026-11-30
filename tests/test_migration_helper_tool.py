"""Tests for the migration helper CLI (check / plan / backup / verify)."""

import contextlib
import hashlib
import importlib.util
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import db

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "migration_helper.py"


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_tool():
    spec = importlib.util.spec_from_file_location("migration_helper_tool", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MigrationHelperToolTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.database = self.directory / "case.sqlite3"

    def tearDown(self):
        self.temp_dir.cleanup()

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), *(str(arg) for arg in args)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def _output(self, result) -> dict:
        return json.loads(result.stdout)

    def test_check_accepts_initialized_database_without_writing_to_it(self):
        db.initialize(self.database)
        before = _digest(self.database)

        result = self._run("check", "--database", self.database)

        self.assertEqual(result.returncode, 0, result.stderr)
        report = self._output(result)
        self.assertTrue(report["ok"])
        self.assertTrue(report["consistent"])
        self.assertTrue(report["idempotent"])
        self.assertEqual(report["schema"]["missing_tables"], [])
        self.assertEqual(report["idempotency"]["second_run_differences"], [])
        self.assertEqual(report["idempotency"]["duplicate_migration_descriptions"], 0)
        self.assertTrue(report["idempotency"]["isolated_copy"])
        self.assertEqual(_digest(self.database), before)

    def test_check_flags_legacy_database_without_modifying_it(self):
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "CREATE TABLE investigations (id TEXT PRIMARY KEY, name TEXT NOT NULL)"
            )
            connection.commit()
        finally:
            connection.close()
        before = _digest(self.database)

        result = self._run("check", "--database", self.database)

        self.assertEqual(result.returncode, 1, result.stderr)
        report = self._output(result)
        self.assertFalse(report["ok"])
        self.assertFalse(report["consistent"])
        self.assertIn("observations", report["schema"]["missing_tables"])
        self.assertIn("objective", report["schema"]["missing_columns"]["investigations"])
        self.assertEqual(_digest(self.database), before)

    def test_check_refuses_missing_database(self):
        result = self._run("check", "--database", self.database)

        self.assertEqual(result.returncode, 2)
        self.assertIn("error", json.loads(result.stderr))
        self.assertEqual(result.stdout, "")

    def test_plan_lists_every_migration_for_fresh_database(self):
        result = self._run("plan", "--database", self.database)

        self.assertEqual(result.returncode, 0, result.stderr)
        report = self._output(result)
        self.assertFalse(report["database_exists"])
        self.assertEqual(report["defined_count"], len(db.MIGRATIONS))
        self.assertEqual(report["pending_count"], len(db.MIGRATIONS))
        self.assertFalse(report["up_to_date"])
        self.assertEqual(
            [item["description"] for item in report["pending"]],
            [description for _version, description, _apply in db.MIGRATIONS],
        )
        self.assertFalse(self.database.exists())

    def test_plan_tracks_partial_duplicate_and_unknown_records(self):
        db.initialize(self.database)
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "DELETE FROM schema_migrations WHERE description = ?",
                (db.MIGRATIONS[4][1],),
            )
            connection.execute(
                "INSERT INTO schema_migrations (version, description, applied_at) "
                "VALUES (?, ?, ?)",
                (999, db.MIGRATIONS[0][1], "2026-01-01T00:00:00+00:00"),
            )
            connection.execute(
                "INSERT INTO schema_migrations (version, description, applied_at) "
                "VALUES (?, ?, ?)",
                (1000, "Branch-local migration", "2026-01-01T00:00:00+00:00"),
            )
            connection.commit()
        finally:
            connection.close()
        before = _digest(self.database)

        result = self._run("plan", "--database", self.database)

        self.assertEqual(result.returncode, 0, result.stderr)
        report = self._output(result)
        self.assertTrue(report["database_exists"])
        self.assertEqual(
            [item["description"] for item in report["pending"]], [db.MIGRATIONS[4][1]]
        )
        self.assertEqual(report["pending_count"], 1)
        self.assertEqual(
            report["duplicate_descriptions"], [db.MIGRATIONS[0][1]]
        )
        self.assertEqual(
            [item["description"] for item in report["unknown"]], ["Branch-local migration"]
        )
        self.assertEqual(_digest(self.database), before)

    def test_plan_reports_up_to_date_database(self):
        db.initialize(self.database)

        result = self._run("plan", "--database", self.database)

        self.assertEqual(result.returncode, 0, result.stderr)
        report = self._output(result)
        self.assertTrue(report["up_to_date"])
        self.assertEqual(report["pending"], [])
        self.assertEqual(report["applied_count"], len(db.MIGRATIONS))
        self.assertEqual(report["duplicate_descriptions"], [])

    def test_backup_includes_wal_content_and_leaves_source_untouched(self):
        db.initialize(self.database)
        writer = sqlite3.connect(self.database)
        try:
            writer.execute("PRAGMA journal_mode = wal")
            writer.execute(
                "INSERT INTO investigations (id, name, created_at) VALUES (?, ?, ?)",
                ("case-1", "WAL case", "2026-01-01T00:00:00+00:00"),
            )
            writer.commit()
            backup_path = self.directory / "backup.sqlite3"
            before = _digest(self.database)

            result = self._run(
                "backup", "--database", self.database, "--output", backup_path
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = self._output(result)
            self.assertTrue(report["created"])
            self.assertFalse(report["overwritten"])
            self.assertEqual(report["method"], "sqlite3.Connection.backup")
            self.assertEqual(report["sha256"], _digest(backup_path))
            self.assertEqual(_digest(self.database), before)

            reader = sqlite3.connect(f"{backup_path.as_uri()}?mode=ro", uri=True)
            try:
                row = reader.execute(
                    "SELECT name FROM investigations WHERE id = ?", ("case-1",)
                ).fetchone()
                self.assertEqual(row, ("WAL case",))
                self.assertEqual(reader.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            finally:
                reader.close()
        finally:
            writer.close()

    def test_backup_refuses_existing_destination_without_confirmation(self):
        db.initialize(self.database)
        destination = self.directory / "existing.sqlite3"
        destination.write_bytes(b"keep this content")
        before = _digest(self.database)

        result = self._run(
            "backup", "--database", self.database, "--output", destination
        )

        self.assertEqual(result.returncode, 2)
        self.assertIn("--force", json.loads(result.stderr)["error"])
        self.assertEqual(destination.read_bytes(), b"keep this content")
        self.assertEqual(_digest(self.database), before)

    def test_backup_force_confirms_replacement_and_same_source_is_refused(self):
        db.initialize(self.database)
        destination = self.directory / "existing.sqlite3"
        destination.write_bytes(b"old content")
        before = _digest(self.database)

        overwritten = self._run(
            "backup", "--database", self.database, "--output", destination, "--force"
        )
        self.assertEqual(overwritten.returncode, 0, overwritten.stderr)
        self.assertTrue(self._output(overwritten)["overwritten"])
        self.assertNotEqual(destination.read_bytes(), b"old content")
        self.assertTrue(_is_sqlite_file(destination))

        same_path = self._run(
            "backup", "--database", self.database, "--output", self.database, "--force"
        )
        self.assertEqual(same_path.returncode, 2)
        self.assertIn("differ", json.loads(same_path.stderr)["error"])
        self.assertEqual(_digest(self.database), before)

    def test_backup_asks_for_interactive_confirmation_before_overwriting(self):
        tool = _load_tool()
        db.initialize(self.database)
        destination = self.directory / "existing.sqlite3"
        destination.write_bytes(b"unchanged")

        with (
            mock.patch("sys.stdin.isatty", return_value=True),
            mock.patch("builtins.input", return_value="no"),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = tool.main(
                [
                    "backup",
                    "--database",
                    str(self.database),
                    "--output",
                    str(destination),
                    "--force",
                ]
            )
        self.assertEqual(code, 2)
        self.assertEqual(destination.read_bytes(), b"unchanged")

        with (
            mock.patch("sys.stdin.isatty", return_value=True),
            mock.patch("builtins.input", return_value="yes"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = tool.main(
                [
                    "backup",
                    "--database",
                    str(self.database),
                    "--output",
                    str(destination),
                    "--force",
                ]
            )
        self.assertEqual(code, 0)
        self.assertTrue(_is_sqlite_file(destination))

    def test_verify_hashes_backup_and_compares_expected_digest(self):
        db.initialize(self.database)
        destination = self.directory / "backup.sqlite3"
        created = self._run(
            "backup", "--database", self.database, "--output", destination
        )
        self.assertEqual(created.returncode, 0, created.stderr)
        expected = self._output(created)["sha256"]

        verified = self._run("verify", "--backup", destination)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        report = self._output(verified)
        self.assertEqual(report["algorithm"], "sha256")
        self.assertEqual(report["sha256"], expected)
        self.assertEqual(report["sha256"], _digest(destination))
        self.assertTrue(report["is_sqlite"])
        self.assertTrue(report["ok"])

        matched = self._run(
            "verify", "--backup", destination, "--expect", f"sha256:{expected}"
        )
        self.assertEqual(matched.returncode, 0, matched.stderr)
        self.assertTrue(self._output(matched)["matches_expected"])

        destination.write_bytes(destination.read_bytes() + b"tampered")
        mismatched = self._run(
            "verify", "--backup", destination, "--expect", expected
        )
        self.assertEqual(mismatched.returncode, 1)
        self.assertFalse(self._output(mismatched)["matches_expected"])
        self.assertNotEqual(self._output(mismatched)["sha256"], expected)

    def test_verify_rejects_bad_input(self):
        missing = self._run("verify", "--backup", self.directory / "nope.sqlite3")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("error", json.loads(missing.stderr))

        db.initialize(self.database)
        invalid = self._run(
            "verify", "--backup", self.database, "--expect", "not-a-digest"
        )
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("SHA-256", json.loads(invalid.stderr)["error"])


def _is_sqlite_file(path: Path) -> bool:
    return path.read_bytes()[:16] == b"SQLite format 3\x00"


if __name__ == "__main__":
    unittest.main()
