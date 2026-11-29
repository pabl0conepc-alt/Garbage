"""Testes de G-0285 a G-0300 (garbage_intel.local_app_artifacts)."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from garbage_intel.errors import ValidationError
from garbage_intel.local_app_artifacts import (
    ADAPTERS,
    DEFAULT_WINDOW,
    CHROMIUM_ADAPTER,
    ELECTRON_ADAPTER,
    FIREFOX_ADAPTER,
    WEBKIT_ADAPTER,
    ImportWindow,
    NavigationMaskPolicy,
    aggregate_report,
    analyze,
    build_statistics,
    clock_skew_report,
    detect_family,
    parse_email_failure_log,
    parse_git_log,
    parse_package_cache,
    parse_proxy_export,
    parse_sync_log,
    read_browser_history,
    read_sqlite_rows,
    relevant_apps_report,
    sqlite_integrity,
    sqlite_schema_info,
    write_fixture_profile,
)

FIXTURE_TIME = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
SECRET = "SECRET123"


def _digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class WindowTests(unittest.TestCase):
    def test_window_validates_bounds_and_filters(self):
        window = ImportWindow(
            start="2026-01-15T12:00:00Z",
            end="2026-01-15T12:05:00Z",
            max_rows=10,
        )
        self.assertTrue(window.accepts("2026-01-15T12:02:00Z"))
        self.assertFalse(window.accepts("2026-01-15T11:59:59Z"))
        self.assertFalse(window.accepts("2026-01-15T12:06:00Z"))
        self.assertTrue(window.accepts("sem timestamp"))
        self.assertEqual(window.as_dict()["max_rows"], 10)
        with self.assertRaises(ValidationError):
            ImportWindow(start="não é data")
        with self.assertRaises(ValidationError):
            ImportWindow(start="2026-02-01", end="2026-01-01")
        with self.assertRaises(ValidationError):
            ImportWindow(max_rows=0)
        self.assertEqual(DEFAULT_WINDOW.max_rows, 1000)


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_fixture_profiles_for_all_families(self):
        expected = {
            "chromium": ("chromium", "chromium_us"),
            "firefox": ("firefox", "unix_us"),
            "webkit": ("webkit", "cocoa_s"),
            "electron": ("electron", "chromium_us"),
        }
        for family, (detected, epoch) in expected.items():
            with self.subTest(family=family):
                target = self.directory / family
                paths = write_fixture_profile(target, family=family)
                self.assertEqual(detect_family(paths["history"]), detected)
                report = read_browser_history(paths["history"])
                self.assertEqual(len(report["records"]), 1)
                record = report["records"][0]
                self.assertEqual(record["epoch"], epoch)
                self.assertEqual(record["timestamp"], "2026-01-15T12:00:00Z")
                self.assertEqual(record["family"], detected)
        self.assertTrue((self.directory / "electron" / "Preferences").is_file())

    def test_unknown_family_is_rejected(self):
        with self.assertRaises(ValidationError):
            write_fixture_profile(self.directory / "bad", family="safari")


class SyncLogTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.paths = write_fixture_profile(self.directory)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_status_errors_and_version_conflicts(self):
        report = parse_sync_log(self.paths["sync_log"])
        self.assertEqual(report["source"], "sync")
        self.assertEqual(report["summary"]["total"], 4)
        statuses = report["summary"]["by_status"]
        self.assertEqual(statuses["synced"], 1)
        self.assertEqual(statuses["syncing"], 1)
        self.assertEqual(statuses["error"], 1)
        self.assertEqual(statuses["version_conflict"], 1)
        self.assertEqual(report["summary"]["error_count"], 2)
        self.assertEqual(len(report["conflicts"]), 1)
        self.assertEqual(report["conflicts"][0]["kind"], "version_conflict")
        payload = json.dumps(report, ensure_ascii=False)
        self.assertNotIn(SECRET, payload)
        self.assertNotIn("/home/analyst", payload)
        self.assertIn("/home/~/", payload)

    def test_window_and_row_limit(self):
        limited = parse_sync_log(
            self.paths["sync_log"], window=ImportWindow(max_rows=2)
        )
        self.assertEqual(len(limited["records"]), 2)
        self.assertTrue(limited["read"]["truncated"])
        outside = parse_sync_log(
            self.paths["sync_log"],
            window=ImportWindow(start="2026-02-01T00:00:00Z"),
        )
        self.assertEqual(outside["summary"]["total"], 0)


class GitLogTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.paths = write_fixture_profile(self.directory)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_reflog_operations_without_author(self):
        report = parse_git_log(self.paths["git_log"])
        self.assertEqual(report["summary"]["total"], 2)
        commit = report["records"][0]
        self.assertEqual(commit["operation"], "commit")
        self.assertEqual(commit["timestamp"], "2026-01-15T12:00:00Z")
        self.assertEqual(len(commit["old_oid"]), 40)
        self.assertEqual(commit["new_oid"], "2" * 40)
        payload = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("Analista Ficticio", payload)
        self.assertNotIn("analyst@example.invalid", payload)
        self.assertEqual(report["records"][1]["operation"], "checkout")
        self.assertIn("/home/~/", report["records"][1]["repository"])


class PackageCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_json_export(self):
        paths = write_fixture_profile(self.directory)
        report = parse_package_cache(paths["package_cache"])
        self.assertEqual(report["source"], "json")
        self.assertEqual(report["summary"]["package_count"], 2)
        self.assertEqual(report["summary"]["index_versions"], ["5"])

    def test_directory_cache_names(self):
        cache = self.directory / "cache"
        cache.mkdir()
        (cache / "fixture-lib-1.2.3-py3-none-any.whl").write_bytes(b"x")
        (cache / "index-v5.json").write_text("{}", encoding="utf-8")
        report = parse_package_cache(cache, window=ImportWindow(max_rows=10))
        self.assertEqual(report["source"], "directory")
        packages = {p["name"]: p["version"] for p in report["packages"]}
        self.assertEqual(packages.get("fixture-lib"), "1.2.3")
        self.assertEqual(report["indexes"][0]["version"], "5")
        self.assertEqual(report["summary"]["by_ecosystem"]["whl"], 1)


class ProxyExportTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_credentials_are_masked(self):
        paths = write_fixture_profile(self.directory)
        report = parse_proxy_export(paths["proxy_export"])
        self.assertEqual(report["summary"]["credentials_masked"], 1)
        https = [s for s in report["settings"] if s["scope"] == "https"][0]
        self.assertEqual(https["host"], "proxy.example.invalid")
        self.assertEqual(https["port"], 8080)
        self.assertTrue(https["credential_present"])
        self.assertNotIn(SECRET, https["value"])
        self.assertNotIn("user@", https["value"])
        self.assertNotIn(SECRET, json.dumps(report, ensure_ascii=False))
        self.assertEqual(report["settings"][1]["scope"], "no_proxy")


class EmailFailureTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_phases_codes_and_masked_addresses(self):
        paths = write_fixture_profile(self.directory)
        report = parse_email_failure_log(paths["email_log"])
        self.assertEqual(report["summary"]["total"], 2)
        self.assertEqual(report["summary"]["by_phase"]["smtp"], 1)
        self.assertEqual(report["summary"]["by_phase"]["imap"], 1)
        self.assertEqual(report["summary"]["by_code"]["550"], 1)
        self.assertEqual(report["summary"]["addresses_masked"], 1)
        self.assertNotIn("analyst@example.invalid", json.dumps(report, ensure_ascii=False))
        self.assertNotIn(SECRET, json.dumps(report, ensure_ascii=False))


class ClockSkewTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_epoch_inference_and_divergence(self):
        for family, epoch in (("chromium", "chromium_us"), ("firefox", "unix_us"), ("webkit", "cocoa_s")):
            with self.subTest(family=family):
                paths = write_fixture_profile(self.directory / family, family=family)
                aligned = clock_skew_report(paths["history"], reference=FIXTURE_TIME)
                self.assertEqual(aligned["epoch"], epoch)
                self.assertEqual(aligned["skew_seconds"]["mean"], 0.0)
                self.assertFalse(aligned["divergent"])
                shifted = clock_skew_report(
                    paths["history"], reference=FIXTURE_TIME + timedelta(minutes=10)
                )
                self.assertTrue(shifted["divergent"])
                self.assertAlmostEqual(shifted["skew_seconds"]["mean"], -600.0, places=2)


class RelevantAppsTests(unittest.TestCase):
    def test_inventory_without_content(self):
        with tempfile.TemporaryDirectory() as directory:
            write_fixture_profile(directory)
            report = relevant_apps_report(directory)
            self.assertEqual(report["summary"]["total"], 2)
            self.assertEqual(report["summary"]["by_app"]["chromium"], 1)
            self.assertEqual(report["summary"]["by_app"]["sync_client"], 1)
            payload = json.dumps(report, ensure_ascii=False)
            self.assertNotIn(SECRET, payload)
            with self.assertRaises(ValidationError):
                relevant_apps_report(Path(directory) / "missing")


class MaskPolicyTests(unittest.TestCase):
    def test_url_masking_and_record_counting(self):
        policy = NavigationMaskPolicy()
        url = (
            "https://user:SECRET123@example.invalid/token/abcdefgh12345678?q=SECRET123#frag"
        )
        masked = policy.apply(url)
        self.assertNotIn(SECRET, masked)
        self.assertNotIn("user:", masked)
        self.assertIn("example.invalid", masked)
        self.assertIn("***", masked)
        records, count = policy.apply_records([{"url": url, "referrer": url}])
        self.assertEqual(count, 2)
        self.assertNotIn(SECRET, json.dumps(records))
        self.assertEqual(policy.apply("/home/analyst/notes.txt"), "/home/~/notes.txt")


class SqliteAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.paths = write_fixture_profile(self.directory)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_schema_version_and_family(self):
        info = sqlite_schema_info(self.paths["history"])
        self.assertEqual(info["family"], "chromium")
        self.assertEqual(info["user_version"], 3)
        self.assertIn("urls", info["tables"])
        plain = self.directory / "plain.sqlite"
        with closing(sqlite3.connect(plain)) as connection:
            connection.execute("CREATE TABLE other (id INTEGER)")
        self.assertEqual(sqlite_schema_info(plain)["family"], "unknown")

    def test_integrity_flags_corruption_and_wal_copies(self):
        healthy = sqlite_integrity(self.paths["history"])
        self.assertTrue(healthy["ok"])
        self.assertFalse(healthy["inconsistent_copy"])
        wal = Path(str(self.paths["history"]) + "-wal")
        wal.write_bytes(b"wal-bytes" * 16)
        flagged = sqlite_integrity(self.paths["history"])
        self.assertTrue(flagged["wal_present"])
        self.assertGreater(flagged["wal_bytes"], 0)
        self.assertTrue(flagged["inconsistent_copy"])
        broken = self.directory / "broken.sqlite"
        broken.write_bytes(b"not a sqlite database")
        report = sqlite_integrity(broken)
        self.assertFalse(report["ok"])
        self.assertTrue(report["issues"] or report["errors"])

    def test_query_trace_is_auditable_and_bounded(self):
        result = read_sqlite_rows(
            self.paths["history"],
            "SELECT ? AS url, visit_time FROM visits",
            params=("token=SECRET123",),
            window=ImportWindow(max_rows=1),
        )
        self.assertIn("SELECT", result["query"])
        self.assertTrue(result["query"].endswith("LIMIT 2"))
        self.assertEqual(result["params"], ["token=***"])
        self.assertEqual(len(result["rows"]), 1)
        self.assertFalse(result["truncated"])
        for forbidden in ("INSERT INTO visits VALUES (1)", "SELECT url FROM visits LIMIT 1"):
            with self.assertRaises(ValidationError):
                read_sqlite_rows(self.paths["history"], forbidden)

    def test_readers_do_not_modify_sources(self):
        before = {
            key: _digest(path)
            for key, path in self.paths.items()
            if key != "directory" and Path(path).is_file()
        }
        parse_sync_log(self.paths["sync_log"])
        read_browser_history(self.paths["history"])
        clock_skew_report(self.paths["history"], reference=FIXTURE_TIME)
        sqlite_integrity(self.paths["history"])
        after = {
            key: _digest(path)
            for key, path in self.paths.items()
            if key in before
        }
        self.assertEqual(before, after)
        self.assertFalse(Path(str(self.paths["history"]) + "-wal").exists())
        self.assertFalse(Path(str(self.paths["history"]) + "-shm").exists())


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_each_adapter_uses_its_own_schema_and_epoch(self):
        cases = (
            ("chromium", CHROMIUM_ADAPTER, "urls", "chromium_us", 3),
            ("firefox", FIREFOX_ADAPTER, "moz_places", "unix_us", 9),
            ("webkit", WEBKIT_ADAPTER, "history_items", "cocoa_s", 1),
            ("electron", ELECTRON_ADAPTER, "urls", "chromium_us", 3),
        )
        for family, adapter, table, epoch, version in cases:
            with self.subTest(family=family):
                paths = write_fixture_profile(self.directory / family, family=family)
                self.assertIs(ADAPTERS[adapter.family], adapter)
                self.assertIn(table, adapter.sql())
                report = adapter.read(paths["history"])
                self.assertEqual(report["family"], family)
                self.assertEqual(report["records"][0]["epoch"], epoch)
                self.assertEqual(report["schema_version"]["user_version"], version)
                self.assertTrue(report["read"]["query"].startswith("SELECT"))

    def test_unknown_family_is_rejected(self):
        plain = self.directory / "plain.sqlite"
        with closing(sqlite3.connect(plain)) as connection:
            connection.execute("CREATE TABLE other (id INTEGER)")
        self.assertEqual(detect_family(plain), "unknown")
        with self.assertRaises(ValidationError):
            read_browser_history(plain)


class AggregateAndDispatchTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.paths = write_fixture_profile(self.directory)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_statistics_drop_content(self):
        report = parse_sync_log(self.paths["sync_log"])
        stats = build_statistics(report)
        self.assertEqual(stats["total"], 4)
        self.assertEqual(stats["by_day"]["2026-01-15"], 4)
        compact = aggregate_report(report)
        self.assertTrue(compact["content_discarded"])
        self.assertNotIn("records", compact)
        self.assertNotIn("conflicts", compact)
        self.assertEqual(compact["statistics"]["total"], 4)
        self.assertIn("by_status", compact["summary"])

    def test_analyze_dispatches_every_kind(self):
        expectations = {
            "sync_log": "sync",
            "git_log": "git",
            "package_cache": "package",
            "proxy_export": "proxy",
            "email_log": "email",
            "history": "browser",
        }
        for key, kind in expectations.items():
            with self.subTest(kind=kind):
                report = analyze(self.paths[key])
                self.assertEqual(report["requested_kind"], kind)
        browser = analyze(
            self.paths["history"], policy=NavigationMaskPolicy()
        )
        self.assertNotIn(SECRET, json.dumps(browser, ensure_ascii=False))
        compact = analyze(self.paths["sync_log"], aggregate_only=True)
        self.assertNotIn("records", compact)
        self.assertEqual(compact["statistics"]["total"], 4)
        with self.assertRaises(ValidationError):
            analyze(self.directory / "no-such-file.log")


if __name__ == "__main__":
    unittest.main()
