"""Guard the diagnostic schema version against the applied migration list."""

import contextlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from garbage_intel import db, workspace


class SchemaVersionTests(unittest.TestCase):
    def test_schema_version_matches_migration_count(self):
        self.assertEqual(db.SCHEMA_VERSION, len(db.MIGRATIONS))

    def test_system_reports_the_same_version_as_the_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            database = str(Path(directory) / "case.sqlite3")
            db.initialize(database)

            info = workspace.system_info(database)

            self.assertEqual(info["schema_version"], db.SCHEMA_VERSION)
            self.assertEqual(info["schema_version"], len(db.MIGRATIONS))
            self.assertEqual(len(info["migrations"]), len(db.MIGRATIONS))
            with contextlib.closing(sqlite3.connect(database)) as connection, connection:
                applied = connection.execute(
                    "SELECT COUNT(*) FROM schema_migrations"
                ).fetchone()[0]
            self.assertEqual(applied, db.SCHEMA_VERSION)


if __name__ == "__main__":
    unittest.main()
