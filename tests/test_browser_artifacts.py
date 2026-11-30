import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from garbage_intel.browser_artifacts import (
    RECORD_FIELDS,
    _connect_read_only,
    browser_downloads,
    chromium_history,
    firefox_places,
    validate_schema,
)
from garbage_intel.errors import ValidationError

UNIX = datetime(1970, 1, 1, tzinfo=timezone.utc)
CHROMIUM = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _microseconds(moment, epoch):
    delta = moment - epoch
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _chrome_us(moment):
    return _microseconds(moment, CHROMIUM)


def _unix_us(moment):
    return _microseconds(moment, UNIX)


class BrowserArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def database(self, name, script):
        path = self.directory / name
        with closing(sqlite3.connect(path)) as connection:
            with connection:
                connection.executescript(script)
        return path

    def test_validate_schema_reports_present_tables(self):
        path = self.database(
            "history.sqlite",
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);"
            "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER);",
        )
        report = validate_schema(path, ["urls", "visits"])
        self.assertTrue(report["valid"])
        self.assertEqual(report["present"], ["urls", "visits"])
        self.assertEqual(report["missing"], [])
        self.assertEqual(report["tables"], ["urls", "visits"])

    def test_validate_schema_raises_for_missing_table(self):
        path = self.database("history.sqlite", "CREATE TABLE urls (url TEXT);")
        with self.assertRaisesRegex(ValidationError, "missing expected table"):
            validate_schema(path, ["urls", "visits"])

    def test_validate_schema_rejects_malformed_expected_tables(self):
        path = self.database("history.sqlite", "CREATE TABLE urls (url TEXT);")
        with self.assertRaisesRegex(ValidationError, "iterable"):
            validate_schema(path, "urls")
        with self.assertRaisesRegex(ValidationError, "non-empty strings"):
            validate_schema(path, ["urls", ""])

    def test_validate_schema_rejects_missing_file(self):
        with self.assertRaisesRegex(ValidationError, "regular file"):
            validate_schema(self.directory / "absent.sqlite", ["urls"])

    def test_chromium_history_normalizes_visits(self):
        visited = datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        path = self.database(
            "History",
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT,"
            " visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER,"
            " hidden INTEGER);"
            "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER,"
            " visit_time INTEGER, transition INTEGER, visit_duration INTEGER);"
            "INSERT INTO urls VALUES (7, 'https://example.org/a', 'Example A',"
            f" 3, 1, {_chrome_us(visited)}, 0);"
            "INSERT INTO visits VALUES (11, 7,"
            f" {_chrome_us(visited)}, 1, 1250000);",
        )
        records = chromium_history(path)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(tuple(record), RECORD_FIELDS)
        self.assertEqual(record["source"], "chromium")
        self.assertEqual(record["artifact"], "history")
        self.assertEqual(record["id"], 11)
        self.assertEqual(record["url_id"], 7)
        self.assertEqual(record["visit_id"], 11)
        self.assertEqual(record["url"], "https://example.org/a")
        self.assertEqual(record["time"], "2024-01-02T03:04:05Z")
        self.assertEqual(record["start_time"], "2024-01-02T03:04:05Z")
        self.assertEqual(record["transition"], "typed")
        self.assertEqual(record["visit_count"], 3)
        self.assertEqual(record["typed_count"], 1)
        self.assertEqual(record["duration_us"], 1250000)

    def test_chromium_history_falls_back_to_urls_without_visits(self):
        visited = datetime(2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc)
        path = self.database(
            "History",
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT,"
            " visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);"
            f"INSERT INTO urls VALUES (1, 'https://example.org/', 'Home', 2, 1, {_chrome_us(visited)});",
        )
        records = chromium_history(path)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["time"], "2024-02-03T04:05:06Z")
        self.assertEqual(records[0]["visit_count"], 2)
        self.assertIsNone(records[0]["visit_id"])

    def test_chromium_history_rejects_wrong_database(self):
        path = self.database("places.sqlite", "CREATE TABLE moz_places (url TEXT);")
        with self.assertRaisesRegex(ValidationError, "not a Chromium History"):
            chromium_history(path)

    def test_firefox_places_normalizes_visits(self):
        visited = datetime(2024, 3, 4, 5, 6, 7, tzinfo=timezone.utc)
        path = self.database(
            "places.sqlite",
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT,"
            " visit_count INTEGER, typed INTEGER, last_visit_date INTEGER, hidden INTEGER);"
            "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER,"
            " visit_date INTEGER, visit_type INTEGER, session INTEGER);"
            "INSERT INTO moz_places VALUES (4, 'https://example.net/x', 'Net', 5, 1,"
            f" {_unix_us(visited)}, 0);"
            "INSERT INTO moz_historyvisits VALUES (9, 4,"
            f" {_unix_us(visited)}, 2, 700000);",
        )
        records = firefox_places(path)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(tuple(record), RECORD_FIELDS)
        self.assertEqual(record["source"], "firefox")
        self.assertEqual(record["artifact"], "history")
        self.assertEqual(record["id"], 9)
        self.assertEqual(record["url_id"], 4)
        self.assertEqual(record["url"], "https://example.net/x")
        self.assertEqual(record["time"], "2024-03-04T05:06:07Z")
        self.assertEqual(record["visit_type"], "typed")
        self.assertIsNone(record["duration_us"])
        self.assertEqual(record["session_id"], 700000)

    def test_firefox_places_rejects_wrong_database(self):
        path = self.database("History", "CREATE TABLE urls (url TEXT);")
        with self.assertRaisesRegex(ValidationError, "not a Firefox places"):
            firefox_places(path)

    def test_browser_downloads_chromium(self):
        started = datetime(2024, 4, 5, 6, 7, 8, tzinfo=timezone.utc)
        ended = datetime(2024, 4, 5, 6, 8, 8, tzinfo=timezone.utc)
        path = self.database(
            "History",
            "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT,"
            " tab_url TEXT, tab_referrer_url TEXT, start_time INTEGER, end_time INTEGER,"
            " received_bytes INTEGER, total_bytes INTEGER, state INTEGER);"
            "INSERT INTO downloads VALUES (3, 'C:/Users/owner/Documents/report.pdf',"
            " 'https://example.org/page', 'https://example.org/',"
            f" {_chrome_us(started)}, {_chrome_us(ended)}, 2048, 4096, 1);",
        )
        records = browser_downloads(path)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(tuple(record), RECORD_FIELDS)
        self.assertEqual(record["source"], "chromium")
        self.assertEqual(record["artifact"], "downloads")
        self.assertEqual(record["state"], "complete")
        self.assertEqual(record["target_path"], "C:/Users/owner/Documents/report.pdf")
        self.assertEqual(record["title"], "report.pdf")
        self.assertEqual(record["url"], "https://example.org/page")
        self.assertEqual(record["referrer"], "https://example.org/")
        self.assertEqual(record["time"], "2024-04-05T06:07:08Z")
        self.assertEqual(record["end_time"], "2024-04-05T06:08:08Z")
        self.assertEqual(record["received_bytes"], 2048)
        self.assertEqual(record["total_bytes"], 4096)

    def test_browser_downloads_firefox_modern_seconds(self):
        started = datetime(2024, 5, 6, 7, 8, 9, tzinfo=timezone.utc)
        path = self.database(
            "places.sqlite",
            "CREATE TABLE moz_downloads (id INTEGER PRIMARY KEY, source TEXT,"
            " target TEXT, tm_begin_seconds INTEGER, tm_end_seconds INTEGER,"
            " curr_bytes INTEGER, max_bytes INTEGER, state INTEGER);"
            "INSERT INTO moz_downloads VALUES (2, 'https://example.net/file.zip',"
            f" 'file:///home/owner/Downloads/file.zip', {int(started.timestamp())},"
            f" {int(started.timestamp()) + 30}, 100, 200, 2);",
        )
        records = browser_downloads(path)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["source"], "firefox")
        self.assertEqual(record["state"], "failed")
        self.assertEqual(record["url"], "https://example.net/file.zip")
        self.assertEqual(record["target_path"], "file:///home/owner/Downloads/file.zip")
        self.assertEqual(record["title"], "file.zip")
        self.assertEqual(record["time"], "2024-05-06T07:08:09Z")
        self.assertEqual(record["end_time"], "2024-05-06T07:08:39Z")
        self.assertEqual(record["total_bytes"], 200)

    def test_browser_downloads_firefox_legacy_microseconds(self):
        started = datetime(2024, 6, 7, 8, 9, 10, tzinfo=timezone.utc)
        path = self.database(
            "places.sqlite",
            "CREATE TABLE moz_downloads (id INTEGER PRIMARY KEY, source TEXT,"
            " target TEXT, start_time INTEGER, end_time INTEGER, curr_bytes INTEGER,"
            " max_bytes INTEGER, state INTEGER);"
            f"INSERT INTO moz_downloads VALUES (1, 'https://example.org/a.bin',"
            f" '/tmp/a.bin', {_unix_us(started)}, {_unix_us(started)}, 5, 5, 4);",
        )
        records = browser_downloads(path)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["source"], "firefox")
        self.assertEqual(records[0]["state"], "paused")
        self.assertEqual(records[0]["time"], "2024-06-07T08:09:10Z")

    def test_browser_downloads_rejects_unknown_and_ambiguous_schemas(self):
        path = self.database("other.sqlite", "CREATE TABLE notes (text TEXT);")
        with self.assertRaisesRegex(ValidationError, "no browser download table"):
            browser_downloads(path)

        ambiguous = self.database(
            "both.sqlite",
            "CREATE TABLE downloads (target_path TEXT);"
            "CREATE TABLE moz_downloads (target TEXT);",
        )
        with self.assertRaisesRegex(ValidationError, "ambiguous"):
            browser_downloads(ambiguous)

    def test_limit_and_invalid_limit(self):
        path = self.database(
            "History",
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, last_visit_time INTEGER);"
            "INSERT INTO urls VALUES (1, 'https://a.example/', 1);"
            "INSERT INTO urls VALUES (2, 'https://b.example/', 2);",
        )
        self.assertEqual(len(chromium_history(path, limit=1)), 1)
        with self.assertRaisesRegex(ValidationError, "positive integer"):
            chromium_history(path, limit=0)

    def test_null_timestamps_and_unknown_states_do_not_crash(self):
        path = self.database(
            "History",
            "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT,"
            " start_time INTEGER, state INTEGER);"
            "INSERT INTO downloads VALUES (1, NULL, -1, 42);",
        )
        record = browser_downloads(path)[0]
        self.assertEqual(record["time"], "")
        self.assertEqual(record["target_path"], "")
        self.assertEqual(record["state"], "unknown:42")

    def test_connection_refuses_writes(self):
        path = self.database("History", "CREATE TABLE urls (url TEXT);")
        before = path.read_bytes()
        with closing(_connect_read_only(path)) as connection:
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("INSERT INTO urls VALUES ('https://example.org/')")
        self.assertEqual(path.read_bytes(), before)

    def test_source_database_is_never_modified(self):
        path = self.database(
            "History",
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, last_visit_time INTEGER);"
            "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);"
            "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT,"
            " start_time INTEGER, state INTEGER);"
            f"INSERT INTO urls VALUES (1, 'https://example.org/', {_chrome_us(UNIX)});"
            f"INSERT INTO visits VALUES (1, 1, {_chrome_us(UNIX)});"
            f"INSERT INTO downloads VALUES (1, '/tmp/a', {_chrome_us(UNIX)}, 1);",
        )
        before = path.read_bytes()
        digest = hashlib.sha256(before).hexdigest()
        stat_before = path.stat()

        validate_schema(path, ["urls", "visits", "downloads"])
        chromium_history(path)
        browser_downloads(path)
        firefox_places_attempt = False
        try:
            firefox_places(path)
        except ValidationError:
            firefox_places_attempt = True
        self.assertTrue(firefox_places_attempt)

        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        after = path.stat()
        self.assertEqual(after.st_size, stat_before.st_size)
        self.assertEqual(after.st_mtime_ns, stat_before.st_mtime_ns)
        names = sorted(item.name for item in self.directory.iterdir())
        self.assertEqual(names, ["History"])


if __name__ == "__main__":
    unittest.main()
