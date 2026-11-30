"""Tests for the wave-3 browser-local artifact module (G-0254..G-0267).

All fixtures are synthetic and live in a temporary directory. Only this test
module is run by the owning worktree.
"""

import hashlib
import json
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from garbage_intel.browser_local_artifacts import (
    cache_storage,
    certificate_preferences,
    compare_extension_permissions,
    discover_profiles,
    enterprise_policies,
    extension_manifest_divergence,
    indexeddb_databases,
    installed_extensions,
    origin_permissions,
    profile_visits,
    proxy_configuration,
    redirect_chains,
    secure_dns,
    service_workers,
    storage_metadata,
)
from garbage_intel.errors import ValidationError

UNIX = datetime(1970, 1, 1, tzinfo=timezone.utc)
CHROMIUM_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _us(moment, epoch):
    delta = moment - epoch
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _chrome_us(moment):
    return _us(moment, CHROMIUM_EPOCH)


def _unix_us(moment):
    return _us(moment, UNIX)


class BrowserLocalArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def database(self, relative, script):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as connection:
            with connection:
                connection.executescript(script)
        return path

    def write_json(self, relative, payload):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def write_text(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def chromium_history(self, relative="Default/History"):
        visited = datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        return self.database(
            relative,
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT,"
            " visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER,"
            " hidden INTEGER);"
            "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER,"
            " visit_time INTEGER, transition INTEGER, visit_duration INTEGER);"
            f"INSERT INTO urls VALUES (7, 'https://example.org/a', 'Private Title',"
            f" 3, 1, {_chrome_us(visited)}, 0);"
            f"INSERT INTO visits VALUES (11, 7, {_chrome_us(visited)}, 1, 0);",
        )

    def firefox_places(self, relative="Profile/places.sqlite"):
        first = datetime(2024, 1, 3, tzinfo=timezone.utc)
        second = first + timedelta(seconds=1)
        third = second + timedelta(seconds=1)
        return self.database(
            relative,
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT,"
            " visit_count INTEGER, typed INTEGER, last_visit_date INTEGER, hidden INTEGER);"
            "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER,"
            " visit_date INTEGER, from_visit INTEGER, visit_type INTEGER, session INTEGER);"
            f"INSERT INTO moz_places VALUES (1, 'https://a.example.org/', '', 1, 0, {_unix_us(first)}, 0);"
            f"INSERT INTO moz_places VALUES (2, 'https://b.example.org/', '', 1, 0, {_unix_us(second)}, 0);"
            f"INSERT INTO moz_places VALUES (3, 'https://c.example.org/', '', 1, 0, {_unix_us(third)}, 0);"
            f"INSERT INTO moz_historyvisits VALUES (1, 1, {_unix_us(first)}, 0, 1, 5);"
            f"INSERT INTO moz_historyvisits VALUES (2, 2, {_unix_us(second)}, 1, 5, 5);"
            f"INSERT INTO moz_historyvisits VALUES (3, 3, {_unix_us(third)}, 2, 5, 5);",
        )

    # -- discovery and visit grouping (G-0254) -----------------------------

    def test_discover_profiles_uses_relative_labels_and_prunes_caches(self):
        self.chromium_history("Default/History")
        self.firefox_places("profile.default-release/places.sqlite")
        (self.root / "Default" / "Cache" / "History").parent.mkdir(parents=True, exist_ok=True)
        (self.root / "Default" / "Cache" / "History").write_text("no", encoding="utf-8")
        report = discover_profiles(self.root)
        self.assertEqual(report["artifact"], "profiles")
        pairs = {(item["profile"], item["browser"]) for item in report["profiles"]}
        self.assertIn(("Default", "chromium"), pairs)
        self.assertIn(("profile.default-release", "firefox"), pairs)
        self.assertNotIn(("Default/Cache", "chromium"), pairs)
        self.assertTrue(all("/home/" not in item["profile"] for item in report["profiles"]))

    def test_profile_visits_groups_by_profile_without_titles(self):
        self.chromium_history("Default/History")
        self.firefox_places("Profile/places.sqlite")
        report = profile_visits({"C": self.root / "Default/History", "F": self.root / "Profile/places.sqlite"})
        self.assertEqual(report["artifact"], "profile_visits")
        self.assertEqual(report["profile_count"], 2)
        self.assertEqual(report["visit_count"], 4)
        chromium = next(item for item in report["profiles"] if item["profile"] == "C")
        firefox = next(item for item in report["profiles"] if item["profile"] == "F")
        self.assertEqual(chromium["browser"], "chromium")
        self.assertEqual(firefox["browser"], "firefox")
        self.assertEqual(chromium["visits"][0]["time"], "2024-01-02T03:04:05Z")
        self.assertTrue(all("title" not in visit for visit in chromium["visits"]))
        with_titles = profile_visits({"C": self.root / "Default/History"}, include_titles=True)
        self.assertEqual(with_titles["profiles"][0]["visits"][0]["title"], "Private Title")

    # -- recorded redirect chains (G-0255) ---------------------------------

    def test_redirect_chains_firefox_uses_recorded_parent_links(self):
        path = self.firefox_places()
        report = redirect_chains({"FF": path})
        chain = report["profiles"][0]["chains"][0]
        self.assertEqual(report["chain_count"], 1)
        self.assertEqual(chain["evidence"], "moz_historyvisits.from_visit")
        self.assertEqual(chain["explicit_edges"], 2)
        self.assertEqual(
            [node["url"] for node in chain["nodes"]],
            ["https://a.example.org/", "https://b.example.org/", "https://c.example.org/"],
        )

    def test_redirect_chromium_flags_are_marked_partial(self):
        moment = datetime(2024, 3, 4, tzinfo=timezone.utc)
        path = self.database(
            "History",
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);"
            "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);"
            f"INSERT INTO urls VALUES (1, 'https://start.example.org/');"
            f"INSERT INTO urls VALUES (2, 'https://middle.example.org/');"
            f"INSERT INTO urls VALUES (3, 'https://end.example.org/');"
            f"INSERT INTO visits VALUES (1, 1, {_chrome_us(moment)}, {0x00800000});"
            f"INSERT INTO visits VALUES (2, 2, {_chrome_us(moment + timedelta(seconds=1))}, 0);"
            f"INSERT INTO visits VALUES (3, 3, {_chrome_us(moment + timedelta(seconds=2))}, {0x01000000});",
        )
        report = redirect_chains({"CR": path})
        chain = report["profiles"][0]["chains"][0]
        self.assertEqual(len(chain["nodes"]), 3)
        self.assertEqual(chain["evidence"], "chromium_transition_chain_flags")
        self.assertTrue(chain["partial"])
        self.assertEqual(chain["explicit_edges"], 0)
        self.assertTrue(any("flag-anchored" in item for item in report["warnings"]))

    # -- extensions (G-0256, G-0257, G-0262) -------------------------------

    def _chromium_preferences(self):
        return self.write_json(
            "Default/Preferences",
            {
                "profile": {
                    "content_settings": {
                        "exceptions": {
                            "media_stream_camera": {"https://cam.example.org:443,*": {"setting": 1}},
                            "geolocation": {"https://geo.example.org,*": {"setting": 2}},
                            "notifications": {"https://notify.example.org,*": {"setting": 3}},
                            "ssl_cert_decisions": {"https://bad.example.org": {"setting": 2}},
                        }
                    }
                },
                "dns_over_https": {
                    "mode": "secure",
                    "templates": ["https://dns.example.org/dns-query?token=SECRET"],
                },
                "extensions": {
                    "settings": {
                        "ext-aaa": {
                            "state": 1,
                            "location": 4,
                            "path": "/home/alice/Extensions/ext-aaa",
                            "manifest": {
                                "version": "1.0",
                                "name": "Alice's Personal Notes",
                                "permissions": ["storage"],
                                "optional_permissions": ["tabs"],
                                "manifest_version": 3,
                            },
                        }
                    }
                },
            },
        )

    def test_installed_extensions_chromium_hides_names_and_paths(self):
        self._chromium_preferences()
        report = installed_extensions({"CR": self.root / "Default"}, include_names=False)
        item = report["extensions"][0]
        self.assertEqual(item["id"], "ext-aaa")
        self.assertEqual(item["version"], "1.0")
        self.assertEqual(item["permissions"], ["storage"])
        self.assertEqual(item["optional_permissions"], ["tabs"])
        self.assertEqual(item["state"], "enabled")
        self.assertEqual(item["name"], "")
        self.assertEqual(item["package"], "ext-aaa")
        self.assertNotIn("alice", json.dumps(report))

    def test_installed_extensions_firefox_reads_active_version(self):
        self.write_json(
            "FF/extensions.json",
            {"addons": [{
                "id": "addon-1",
                "type": "extension",
                "userDisabled": False,
                "permissions": ["bookmarks"],
                "sourceURI": "file:///home/alice/addon-1.xpi",
                "versions": [{"version": "1.0", "active": False}, {"version": "2.0", "active": True}],
            }]},
        )
        report = installed_extensions({"FF": self.root / "FF"})
        item = report["extensions"][0]
        self.assertEqual(item["browser"], "firefox")
        self.assertEqual(item["version"], "2.0")
        self.assertEqual(item["permissions"], ["bookmarks"])
        self.assertNotIn("alice", json.dumps(report))

    def test_compare_extension_permissions_reports_added_and_removed(self):
        inventories = [{
            "extensions": [
                {"id": "ext-1", "version": "1.0", "profile": "A", "permissions": ["storage", "old"],
                 "optional_permissions": [], "host_permissions": []},
                {"id": "ext-1", "version": "2.0", "profile": "B", "permissions": ["storage", "tabs"],
                 "optional_permissions": ["downloads"], "host_permissions": []},
                {"id": "ext-2", "version": "1.0", "profile": "A", "permissions": ["storage"],
                 "optional_permissions": [], "host_permissions": []},
            ]
        }]
        report = compare_extension_permissions(inventories)
        comparison = report["comparisons"][0]
        self.assertEqual(comparison["id"], "ext-1")
        self.assertEqual(comparison["baseline_version"], "1.0")
        self.assertEqual(comparison["added"]["permissions"], ["tabs"])
        self.assertEqual(comparison["removed"]["permissions"], ["old"])
        self.assertEqual(comparison["added"]["optional_permissions"], ["downloads"])
        self.assertEqual(report["skipped_single_version"], ["ext-2"])

    def test_manifest_divergence_detects_chromium_mismatch(self):
        self._chromium_preferences()
        self.write_json(
            "Default/Extensions/ext-aaa/1.0/manifest.json",
            {"version": "0.9", "permissions": ["storage", "tabs"]},
        )
        report = extension_manifest_divergence({"CR": self.root / "Default"})
        comparison = report["profiles"][0]["comparisons"][0]
        self.assertEqual(comparison["status"], "divergent")
        fields = {item["field"] for item in comparison["differences"]}
        self.assertIn("version", fields)
        self.assertIn("permissions", fields)

    def test_manifest_divergence_reads_firefox_xpi_read_only(self):
        self.write_json(
            "FF/extensions.json",
            {"addons": [{
                "id": "addon-1",
                "versions": [{"version": "2.0", "active": True}],
                "permissions": ["bookmarks"],
            }]},
        )
        package = self.root / "FF" / "extensions" / "addon-1.xpi"
        package.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr("manifest.json", json.dumps({"version": "2.0", "permissions": ["bookmarks"]}))
        report = extension_manifest_divergence({"FF": self.root / "FF"})
        self.assertEqual(report["profiles"][0]["comparisons"][0]["status"], "match")
        self.assertEqual(package.stat().st_size > 0, True)

    def test_manifest_divergence_uses_manifest_of_installed_version(self):
        # Regression (G-0262): with several version directories, comparing the
        # installed 2.0 against the first (1.0) manifest fabricates a divergence.
        self.write_json("Default/Preferences", {"extensions": {"settings": {
            "ext-aaa": {
                "state": 1,
                "manifest": {"version": "2.0", "permissions": ["tabs"]},
            },
        }}})
        self.write_json(
            "Default/Extensions/ext-aaa/1.0/manifest.json",
            {"version": "1.0", "permissions": ["storage"]},
        )
        self.write_json(
            "Default/Extensions/ext-aaa/2.0/manifest.json",
            {"version": "2.0", "permissions": ["tabs"]},
        )
        report = extension_manifest_divergence({"CR": self.root / "Default"})
        comparison = report["profiles"][0]["comparisons"][0]
        self.assertEqual(comparison["status"], "match")
        self.assertEqual(comparison["manifest_version"], "2.0")

    def test_manifest_divergence_without_matching_version_is_unavailable(self):
        self.write_json("Default/Preferences", {"extensions": {"settings": {
            "ext-aaa": {"state": 1, "manifest": {"version": "3.0", "permissions": []}},
        }}})
        self.write_json(
            "Default/Extensions/ext-aaa/1.0/manifest.json",
            {"version": "1.0", "permissions": []},
        )
        self.write_json(
            "Default/Extensions/ext-aaa/2.0/manifest.json",
            {"version": "2.0", "permissions": []},
        )
        report = extension_manifest_divergence({"CR": self.root / "Default"})
        self.assertEqual(
            report["profiles"][0]["comparisons"][0]["status"], "manifest_unavailable"
        )
        self.assertTrue(any("no local manifest matches" in item for item in report["warnings"]))

    # -- service workers and Cache Storage (G-0258, G-0259) -----------------

    def test_service_workers_firefox_registrar_and_chromium_indicator(self):
        self.write_text(
            "FF/ServiceWorkerRegistrar",
            "2 0 https://sw.example.org https://sw.example.org/scope https://sw.example.org/sw.js 0\n"
            "invalid line\n",
        )
        database = self.root / "CR" / "Service Worker" / "Database"
        database.mkdir(parents=True, exist_ok=True)
        (database / "000005.log").write_bytes(
            b"\x00\x10https://chromium-sw.example.org/sw.js\x00\x01"
        )
        report = service_workers({"FF": self.root / "FF", "CR": self.root / "CR"})
        ff = next(item for item in report["profiles"] if item["profile"] == "FF")
        cr = next(item for item in report["profiles"] if item["profile"] == "CR")
        self.assertEqual(ff["registrations"], [{
            "origin": "https://sw.example.org",
            "scope": "https://sw.example.org/scope",
            "script": "https://sw.example.org/sw.js",
            "source": "ServiceWorkerRegistrar",
        }])
        self.assertTrue(any(
            item["origin"] == "https://chromium-sw.example.org"
            and item["source"] == "leveldb_string_indicator"
            for item in cr["registrations"]
        ))

    def test_cache_storage_reports_stats_without_content(self):
        for relative in ("CR/CacheStorage", "FF/cache2/entries"):
            directory = self.root / relative
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "payload.bin").write_bytes(b"secret-response-body")
        report = cache_storage({"CR": self.root / "CR", "FF": self.root / "FF"})
        self.assertEqual(report["profiles"][0]["content_read"], False)
        self.assertEqual(report["profiles"][0]["private_session_reconstruction"], False)
        self.assertEqual(report["profiles"][0]["origins"], [])
        self.assertEqual(report["profiles"][0]["stores"][0]["file_count"], 1)
        self.assertGreater(report["profiles"][1]["stores"][0]["total_bytes"], 0)

    # -- IndexedDB and Web Storage (G-0260, G-0261) -------------------------

    def test_indexeddb_versions_and_origins(self):
        leveldb = self.root / "CR" / "IndexedDB" / "https_example.org_0.indexeddb.leveldb"
        leveldb.mkdir(parents=True, exist_ok=True)
        (leveldb / "CURRENT").write_text("MANIFEST-000001\n", encoding="utf-8")
        self.database(
            "FF/storage2/permanent/abc.sqlite",
            "CREATE TABLE database (id INTEGER PRIMARY KEY, name TEXT, version INTEGER);"
            "INSERT INTO database VALUES (1, 'app', 7);",
        )
        report = indexeddb_databases({"CR": self.root / "CR", "FF": self.root / "FF"})
        chromium = next(item for item in report["profiles"] if item["profile"] == "CR")["databases"][0]
        firefox = next(item for item in report["profiles"] if item["profile"] == "FF")["databases"][0]
        self.assertEqual(chromium["origin"], "https://example.org")
        self.assertIsNone(chromium["schema_version"])
        self.assertEqual(chromium["schema_version_source"], "not_available_in_leveldb")
        self.assertEqual(firefox["schema_version"], 7)

    def test_storage_metadata_never_emits_values_or_keys_by_default(self):
        local = self.root / "CR" / "Local Storage" / "leveldb"
        local.mkdir(parents=True, exist_ok=True)
        (local / "000003.log").write_bytes(b"\x00https://ls.example.org\x00theme=dark\x00token=SECRET")
        self.database(
            "FF/storage2/permanent/webappsstore2.sqlite",
            "CREATE TABLE webappsstore2 (key TEXT, value TEXT);"
            "INSERT INTO webappsstore2 VALUES ('token', 'SECRET');"
            "INSERT INTO webappsstore2 VALUES ('theme', 'dark');",
        )
        report = storage_metadata({"CR": self.root / "CR", "FF": self.root / "FF"})
        cr = next(item for item in report["profiles"] if item["profile"] == "CR")["stores"][0]
        ff = next(item for item in report["profiles"] if item["profile"] == "FF")["stores"][0]
        self.assertEqual(cr["origin_indicators"], ["https://ls.example.org"])
        self.assertFalse(cr["values_read"])
        self.assertEqual(ff["key_count"], 2)
        self.assertFalse(ff["keys_exposed"])
        self.assertNotIn("keys", ff)
        self.assertNotIn("SECRET", json.dumps(report))
        with_keys = storage_metadata({"FF": self.root / "FF"}, include_keys=True)
        ff_with_keys = with_keys["profiles"][0]["stores"][0]
        self.assertEqual(ff_with_keys["keys"], ["theme", "token"])

    # -- policies, permissions, TLS, DNS and proxy (G-0263..G-0267) ---------

    def test_enterprise_policies_hide_values_by_default(self):
        self.write_json(
            "collection/managed.json",
            {"policies": {"ExtensionInstallBlocklist": ["*"], "HomepageLocation": "https://example.org"}},
        )
        names = enterprise_policies([self.root / "collection"])
        self.assertEqual(names["policy_names"], ["ExtensionInstallBlocklist", "HomepageLocation"])
        self.assertNotIn("values", names["sources"][0])
        values = enterprise_policies(self.root / "collection/managed.json", include_values=True)
        self.assertEqual(values["sources"][0]["values"]["HomepageLocation"], "https://example.org")

    def test_enterprise_policies_redact_personal_values(self):
        self.write_json("collection/policies.json", {"policies": {"Contact": "alice@example.org"}})
        report = enterprise_policies(self.root / "collection", include_values=True)
        self.assertEqual(report["sources"][0]["values"]["Contact"], "[redacted]")

    def test_origin_permissions_from_both_browsers(self):
        self._chromium_preferences()
        self.database(
            "FF/permissions.sqlite",
            "CREATE TABLE moz_perms (id INTEGER PRIMARY KEY, origin TEXT, type TEXT, capability INTEGER);"
            "INSERT INTO moz_perms VALUES (1, 'https://ff.example.org', 'camera', 1);"
            "INSERT INTO moz_perms VALUES (2, 'https://ff.example.org', 'geo', 2);",
        )
        report = origin_permissions({"CR": self.root / "Default", "FF": self.root / "FF"})
        cr = next(item for item in report["profiles"] if item["profile"] == "CR")["origins"]
        ff = next(item for item in report["profiles"] if item["profile"] == "FF")["origins"]
        by_origin = {item["origin"]: item for item in cr}
        self.assertEqual(by_origin["https://cam.example.org:443"]["camera"], "allow")
        self.assertEqual(by_origin["https://geo.example.org"]["location"], "block")
        self.assertEqual(by_origin["https://notify.example.org"]["notifications"], "ask")
        self.assertEqual(ff[0]["camera"], "allow")
        self.assertEqual(ff[0]["location"], "block")
        self.assertEqual(report["permission_types"], ["camera", "microphone", "location", "notifications"])

    def test_origin_permissions_firefox_prompt_capability_is_ask(self):
        # Regression (G-0264): moz_perms capability 3 is PROMPT, i.e. "ask".
        self.database(
            "FF/permissions.sqlite",
            "CREATE TABLE moz_perms (id INTEGER PRIMARY KEY, origin TEXT, type TEXT, capability INTEGER);"
            "INSERT INTO moz_perms VALUES (1, 'https://prompt.example.org', 'microphone', 3);"
            "INSERT INTO moz_perms VALUES (2, 'https://unknown.example.org', 'camera', 99);",
        )
        report = origin_permissions({"FF": self.root / "FF"})
        by_origin = {item["origin"]: item for item in report["profiles"][0]["origins"]}
        self.assertEqual(by_origin["https://prompt.example.org"]["microphone"], "ask")
        self.assertEqual(by_origin["https://unknown.example.org"]["camera"], "unknown")

    def test_certificate_preferences_excludes_certificate_blob(self):
        self._chromium_preferences()
        self.write_text(
            "FF/cert_override.txt",
            "bad.example.org:8443\tMIIBIG9CERTBLOB==\n",
        )
        self.write_text(
            "FF/prefs.js",
            'user_pref("security.tls.version.min", 3);\n'
            'user_pref("security.tls.version.max", 4);\n'
            'user_pref("network.http.sendRefererHeader", 2);\n',
        )
        report = certificate_preferences({"CR": self.root / "Default", "FF": self.root / "FF"})
        cr = next(item for item in report["profiles"] if item["profile"] == "CR")
        ff = next(item for item in report["profiles"] if item["profile"] == "FF")
        self.assertEqual(cr["exceptions"][0]["origin"], "https://bad.example.org")
        self.assertEqual(cr["exceptions"][0]["decision"], "block")
        self.assertTrue(ff["exceptions"][0]["certificate_excluded"])
        self.assertEqual(ff["exceptions"][0]["port"], 8443)
        self.assertNotIn("MIIBIG9CERTBLOB", json.dumps(report))
        self.assertTrue(any(item["field"] == "security.tls.version.min" and item["value"] == 3
                            for item in ff["tls_preferences"]))

    def test_secure_dns_compares_profiles_without_resolving(self):
        self.write_json("CR/Preferences", {"dns_over_https": {
            "mode": "secure", "templates": ["https://dns.example.org/dns-query?token=SECRET"]}})
        self.write_text("FF/prefs.js", 'user_pref("network.trr.mode", 2);\n'
                        'user_pref("network.trr.uri", "https://trr.example.org/dns-query");\n')
        report = secure_dns({"CR": self.root / "CR", "FF": self.root / "FF"})
        self.assertTrue(report["divergent"])
        self.assertEqual(len(report["configurations"]), 2)
        self.assertEqual(report["network_access"], False)
        self.assertNotIn("SECRET", json.dumps(report))
        self.assertEqual(
            next(item for item in report["profiles"] if item["profile"] == "CR")["templates"],
            ["https://dns.example.org/dns-query"],
        )

    def test_secure_dns_configuration_exposes_every_divergence_dimension(self):
        # Regression (G-0266): two profiles differing only by bootstrap address
        # were flagged divergent but emitted identical configurations.
        for label, address in (("A", "192.0.2.1"), ("B", "192.0.2.2")):
            self.write_text(
                f"{label}/prefs.js",
                'user_pref("network.trr.mode", 2);\n'
                'user_pref("network.trr.uri", "https://trr.example.org/dns-query");\n'
                f'user_pref("network.trr.bootstrapAddress", "{address}");\n',
            )
        report = secure_dns({"A": self.root / "A", "B": self.root / "B"})
        self.assertTrue(report["divergent"])
        self.assertEqual(len(report["configurations"]), 2)
        self.assertEqual(
            {item["bootstrap"] for item in report["configurations"]},
            {"192.0.2.1", "192.0.2.2"},
        )
        self.assertTrue(all(
            item["firefox_trr_mode"] == 2 for item in report["configurations"]
        ))

    def test_proxy_configuration_combines_profile_and_system_sources(self):
        self.write_text(
            "FF/prefs.js",
            'user_pref("network.proxy.type", 1);\n'
            'user_pref("network.proxy.http", "http://user:pass@proxy.example.org:8080");\n'
            'user_pref("network.proxy.http_port", 8080);\n',
        )
        env = self.write_text(
            "collection/proxy.env",
            "http_proxy=http://user:secret@proxy.sys.example:3128\nno_proxy=localhost\n",
        )
        report = proxy_configuration({"FF": self.root / "FF"}, system_paths=[env])
        values = {item["field"]: item["value"] for item in report["profiles"][0]["settings"]}
        self.assertEqual(values["network.proxy.type"], 1)
        self.assertEqual(values["network.proxy.http"], "http://[redacted]@proxy.example.org:8080")
        system = {item["field"]: item["value"] for item in report["system"]}
        self.assertEqual(system["http_proxy"], "http://[redacted]@proxy.sys.example:3128")
        self.assertEqual(system["no_proxy"], "localhost")
        self.assertNotIn("secret", json.dumps(report))

    # -- read-only guarantee and input validation --------------------------

    def test_sources_are_never_modified_and_no_sidecars_are_created(self):
        chromium = self.chromium_history()
        firefox = self.firefox_places()
        before = {
            path: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (chromium, firefox)
        }
        profile_visits({"CR": chromium, "FF": firefox})
        redirect_chains({"CR": chromium, "FF": firefox})
        origin_permissions({"CR": chromium.parent, "FF": firefox.parent})
        after = {
            path: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (chromium, firefox)
        }
        self.assertEqual(before, after)
        for suffix in ("-wal", "-shm", "-journal"):
            self.assertFalse(Path(str(chromium) + suffix).exists())
            self.assertFalse(Path(str(firefox) + suffix).exists())

    def test_all_sqlite_readers_leave_sources_unchanged(self):
        # Regression: the documented guarantee covers every reader, not only
        # history/downloads (G-0260, G-0261, G-0262, G-0264).
        self.database(
            "FF/storage2/permanent/abc.sqlite",
            "CREATE TABLE database (id INTEGER PRIMARY KEY, name TEXT, version INTEGER);"
            "INSERT INTO database VALUES (1, 'app', 7);",
        )
        self.database(
            "FF/permissions.sqlite",
            "CREATE TABLE moz_perms (id INTEGER PRIMARY KEY, origin TEXT, type TEXT, capability INTEGER);"
            "INSERT INTO moz_perms VALUES (1, 'https://ff.example.org', 'camera', 1);",
        )
        databases = sorted(self.root.rglob("*.sqlite"))
        before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in databases}
        indexeddb_databases({"FF": self.root / "FF"})
        storage_metadata({"FF": self.root / "FF"})
        origin_permissions({"FF": self.root / "FF"})
        extension_manifest_divergence({"FF": self.root / "FF"})
        after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in databases}
        self.assertEqual(before, after)
        for path in databases:
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(str(path) + suffix).exists())

    def test_input_validation_rejects_bad_parameters(self):
        with self.assertRaises(ValidationError):
            profile_visits({}, limit=0)
        with self.assertRaises(ValidationError):
            redirect_chains({}, max_hops=1)
        with self.assertRaises(ValidationError):
            storage_metadata({}, include_keys="yes")
        with self.assertRaises(ValidationError):
            enterprise_policies([], include_values=1)
        with self.assertRaises(ValidationError):
            profile_visits(["not-a-pair"])
        with self.assertRaises(ValidationError):
            compare_extension_permissions(object())


if __name__ == "__main__":
    unittest.main()
