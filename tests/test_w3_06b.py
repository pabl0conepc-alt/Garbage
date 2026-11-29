"""Tests for ``garbage_intel.browser_profile_artifacts`` (G-0268..G-0284).

Every fixture is synthetic and lives in a temporary directory. No real browser
profile, credential store, VPN configuration or log is read.
"""

from __future__ import annotations

import hashlib
import json
import plistlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from garbage_intel.browser_profile_artifacts import (
    autofill_presence,
    browser_update_history,
    compare_favicon_inventories,
    encrypted_credential_stores,
    favicon_origins,
    import_browser_diagnostics,
    password_entries,
    portable_profiles,
    profile_integrity,
    protocol_handlers,
    schema_migrations,
    session_files,
    synced_session_metadata,
    vpn_config_profile,
    vpn_connection_logs,
    wal_shm_state,
    web_data_schema,
)
from garbage_intel.errors import ValidationError


class BrowserProfileArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def database(self, name, script):
        path = self.root / name
        with closing(sqlite3.connect(path)) as connection:
            connection.executescript(script)
            connection.commit()
        return path

    def write(self, name, content, *, binary=False):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if binary:
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    @staticmethod
    def digest(path: Path) -> tuple[str, int]:
        return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_size

    # G-0268
    def test_g0268_autofill_reports_schema_without_values(self):
        path = self.database(
            "Web Data",
            "PRAGMA user_version = 85;"
            "CREATE TABLE autofill_profiles (id INTEGER PRIMARY KEY, company TEXT);"
            "CREATE TABLE credit_cards (id INTEGER PRIMARY KEY, card_number TEXT);"
            "INSERT INTO autofill_profiles VALUES (1, 'SECRET-COMPANY');"
            "INSERT INTO credit_cards VALUES (1, 'SECRET-CARD-NUMBER');",
        )
        before = self.digest(path)
        report = autofill_presence(path)
        dump = json.dumps(report, ensure_ascii=False)
        self.assertEqual(report["source"], "chromium")
        self.assertEqual(report["records_total"], 2)
        self.assertFalse(report["values_read"])
        by_name = {item["name"]: item for item in report["tables"]}
        self.assertEqual(by_name["autofill_profiles"]["columns"], ["company", "id"])
        self.assertEqual(by_name["credit_cards"]["rows"], 1)
        self.assertIn("autofill", report["missing"])
        self.assertNotIn("SECRET-COMPANY", dump)
        self.assertNotIn("SECRET-CARD-NUMBER", dump)
        self.assertEqual(before, self.digest(path))

    def test_g0268_autofill_detects_firefox_form_history(self):
        path = self.database(
            "formhistory.sqlite",
            "CREATE TABLE moz_formhistory (id INTEGER PRIMARY KEY, fieldname TEXT, value TEXT);"
            "INSERT INTO moz_formhistory VALUES (1, 'field', 'SECRET-VALUE');",
        )
        report = autofill_presence(path)
        self.assertEqual(report["source"], "firefox")
        self.assertEqual(report["records_total"], 1)
        self.assertNotIn("SECRET-VALUE", json.dumps(report))

    # G-0269
    def test_g0269_password_counts_never_read_secrets(self):
        login_db = self.database(
            "Login Data",
            "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB);"
            "INSERT INTO logins VALUES ('https://a.example', 'alice', X'535543524554');"
            "INSERT INTO logins VALUES ('https://b.example', 'bob', X'535543524554');",
        )
        logins = self.write(
            "logins.json",
            json.dumps(
                {
                    "logins": [
                        {"encryptedUsername": "SECRET-U1", "encryptedPassword": "SECRET-P1"},
                        {"encryptedUsername": "SECRET-U2", "encryptedPassword": "SECRET-P2"},
                        {"encryptedUsername": "SECRET-U3", "encryptedPassword": "SECRET-P3"},
                    ]
                }
            ),
        )
        report = password_entries(login_database=login_db, logins_json=logins)
        self.assertEqual(report["chromium_count"], 2)
        self.assertEqual(report["firefox_count"], 3)
        self.assertFalse(report["secrets_read"])
        dump = json.dumps(report)
        for secret in ("SECRET-U1", "SECRET-P3", "alice", "https://a.example"):
            self.assertNotIn(secret, dump)
        with self.assertRaises(ValidationError):
            password_entries()

    # G-0270
    def test_g0270_encrypted_stores_are_not_opened(self):
        (self.root / "profile").mkdir()
        (self.root / "profile" / "Login Data").write_bytes(b"SECRET-LOGIN-BLOB")
        (self.root / "profile" / "key4.db").write_bytes(b"SECRET-KEY-BLOB")
        (self.root / "profile" / "logins.json").write_text('{"logins": []}', encoding="utf-8")
        (self.root / "profile" / "bookmarks").write_text("harmless", encoding="utf-8")
        report = encrypted_credential_stores(self.root)
        kinds = {item["name"]: item["kind"] for item in report["stores"]}
        self.assertEqual(kinds["Login Data"], "chromium_login_database")
        self.assertEqual(kinds["key4.db"], "firefox_nss_key_database")
        self.assertEqual(kinds["logins.json"], "firefox_encrypted_logins")
        self.assertEqual(len(report["stores"]), 3)
        self.assertTrue(all(item["encrypted"] and not item["opened"] for item in report["stores"]))
        self.assertEqual(report["opened_count"], 0)
        self.assertNotIn("SECRET", json.dumps(report))
        self.assertEqual(
            (self.root / "profile" / "Login Data").read_bytes(), b"SECRET-LOGIN-BLOB"
        )

    # G-0271
    def test_g0271_portable_profiles_and_outside_default(self):
        (self.root / "portable" / "User Data" / "Default").mkdir(parents=True)
        self.write("portable/User Data/chrome.exe", "binary", binary=False)
        self.write("portable/User Data/Default/portable", "")
        (self.root / "other").mkdir()
        self.write("other/FirefoxPortable.ini", "")
        outside = portable_profiles(self.root, default_roots=[self.root / "system"])
        self.assertTrue(outside["profiles"])
        self.assertTrue(all(item["outside_default"] for item in outside["profiles"]))
        self.assertTrue(any(item["browser"] == "firefox" for item in outside["profiles"]))
        self.assertTrue(any(item["browser"] == "chromium" for item in outside["profiles"]))
        self.assertTrue(any(item["portable"] for item in outside["profiles"]))
        self.assertTrue(all(not item["content_read"] for item in outside["profiles"]))
        inside = portable_profiles(self.root, default_roots=[self.root])
        self.assertTrue(all(not item["outside_default"] for item in inside["profiles"]))
        self.assertIsNone(portable_profiles(self.root)["profiles"][0]["outside_default"])

    # G-0272
    def test_g0272_session_files_are_catalogued_without_content(self):
        self.write(
            "Sessions/Session_1",
            b"\xec\xbe\xfa\x0fVISIT=https://secret.example/path",
            binary=True,
        )
        self.write(
            "sessionstore.jsonlz4",
            b"mozLz40\x00VISIT=https://secret.example/path",
            binary=True,
        )
        self.write("Notes.txt", b"not a session", binary=True)
        report = session_files(self.root)
        self.assertEqual(len(report["files"]), 2)
        by_name = {item["name"]: item for item in report["files"]}
        self.assertEqual(by_name["Session_1"]["format"], "snss")
        self.assertEqual(by_name["Session_1"]["role"], "active")
        self.assertEqual(by_name["sessionstore.jsonlz4"]["format"], "jsonlz4")
        self.assertTrue(all(item["tabs"] is None for item in report["files"]))
        self.assertTrue(all(not item["external_content_opened"] for item in report["files"]))
        self.assertTrue(all(item["bytes_read"] <= 8 for item in report["files"]))
        self.assertNotIn("secret.example", json.dumps(report))

    # G-0273
    def test_g0273_synced_sessions_differ_from_local(self):
        self.write("Sync Data/LevelDB/CURRENT", b"opaque", binary=True)
        self.write("Sessions/Session_1", b"\xec\xbe\xfa\x0f", binary=True)
        self.write("sessionstore-synced.jsonlz4", b"mozLz40\x00opaque", binary=True)
        report = synced_session_metadata(self.root)
        self.assertEqual(len(report["synced"]), 2)
        self.assertEqual(len(report["local"]), 1)
        self.assertTrue(all(item["kind"] == "local_session" for item in report["local"]))
        self.assertFalse(report["content_read"])
        self.assertTrue(all(not item["content_read"] for item in report["synced"]))
        self.assertTrue(all(item["differentiated_from_local"] for item in report["synced"]))

    # G-0274
    def test_g0274_web_data_schema_reports_versions_and_structure(self):
        path = self.database(
            "Web Data",
            "PRAGMA user_version = 85;"
            "CREATE TABLE autofill (id INTEGER PRIMARY KEY, value TEXT);"
            "CREATE TABLE keywords (id INTEGER PRIMARY KEY, short_name TEXT);"
            "PRAGMA schema_version = 7;"
            "INSERT INTO autofill VALUES (1, 'SECRET-AUTOFILL-VALUE');",
        )
        report = web_data_schema(path)
        self.assertEqual(report["user_version"], 85)
        self.assertEqual(report["schema_version"], 7)
        self.assertEqual(report["source"], "chromium")
        self.assertEqual(set(report["known_tables"]), {"autofill", "keywords"})
        self.assertEqual(report["tables"]["autofill"]["columns"], ["id", "value"])
        self.assertEqual(report["tables"]["autofill"]["rows"], 1)
        self.assertFalse(report["values_read"])
        self.assertNotIn("SECRET-AUTOFILL-VALUE", json.dumps(report))

    # G-0275
    def test_g0275_imports_native_diagnostic_reports(self):
        support = self.write(
            "about-support.txt",
            "Application Basics\n  Version: 141.0\n  Build ID: 2026010203\n"
            "  Profile Directory: /home/alice/.firefox/profile\n",
        )
        version = self.write(
            "chrome-version.txt",
            "chrome://version\nGoogle Chrome\nCommand Line: --user-data-dir=/home/alice\n"
            "Revision: abc123\nOS Type: Linux\n",
        )
        payload = self.write(
            "diagnostic.json",
            json.dumps({"version": "1.2.3", "build_id": "42", "credentials": "SECRET"}),
        )
        reports = import_browser_diagnostics(support, version, payload)
        by_name = {item["name"]: item for item in reports}
        self.assertEqual(by_name["about-support.txt"]["kind"], "firefox-about-support")
        self.assertEqual(by_name["about-support.txt"]["fields"]["version"], "141.0")
        self.assertEqual(by_name["chrome-version.txt"]["kind"], "chromium-version")
        self.assertEqual(by_name["chrome-version.txt"]["fields"]["revision"], "abc123")
        self.assertEqual(by_name["diagnostic.json"]["kind"], "json-diagnostic")
        dump = json.dumps(reports)
        self.assertNotIn("/home/alice", dump)
        self.assertNotIn("SECRET", dump)

    # G-0276
    def test_g0276_favicon_inventory_keeps_origins_only(self):
        path = self.database(
            "Favicons",
            "CREATE TABLE icon_mapping (icon_id INTEGER, page_url TEXT);"
            "CREATE TABLE favicons (id INTEGER, url TEXT);"
            "CREATE TABLE favicon_bitmaps (icon_id INTEGER, width INTEGER, height INTEGER);"
            "INSERT INTO icon_mapping VALUES (1, 'https://site.example.org/a?token=SECRET');"
            "INSERT INTO icon_mapping VALUES (1, 'https://site.example.org/b');"
            "INSERT INTO icon_mapping VALUES (2, 'http://admin.internal:8080/x');"
            "INSERT INTO favicon_bitmaps VALUES (1, 16, 16);"
            "INSERT INTO favicon_bitmaps VALUES (2, 32, 32);",
        )
        report = favicon_origins(path)
        self.assertEqual(report["source"], "chromium")
        self.assertEqual(report["mapping_count"], 3)
        self.assertEqual(
            [item["origin"] for item in report["origins"]],
            ["http://admin.internal:8080", "https://site.example.org"],
        )
        self.assertEqual(report["icon_count"], 2)
        self.assertEqual(report["sizes"][0]["width"], 16)
        dump = json.dumps(report)
        self.assertNotIn("SECRET", dump)
        self.assertNotIn("token=SECRET", dump)
        self.assertNotIn("site.example.org/a", dump)

    def test_g0276_firefox_favicon_origin_table(self):
        path = self.database(
            "favicons.sqlite",
            "CREATE TABLE moz_icons (id INTEGER, width INTEGER, height INTEGER);"
            "CREATE TABLE moz_icon_origin (icon_id INTEGER, origin TEXT);"
            "INSERT INTO moz_icons VALUES (1, 64, 64);"
            "INSERT INTO moz_icon_origin VALUES (1, 'https://firefox.example');",
        )
        report = favicon_origins(path)
        self.assertEqual(report["source"], "firefox")
        self.assertEqual(report["origins"][0]["origin"], "https://firefox.example")
        self.assertEqual(report["sizes"][0]["count"], 1)

    # G-0277
    def test_g0277_compares_favicon_inventories_without_people(self):
        first = {
            "origins": [
                {"origin": "https://a.example", "mappings": 2, "icons": 1},
                {"origin": "https://b.example", "mappings": 1, "icons": 1},
            ]
        }
        second = {
            "origins": [
                {"origin": "https://a.example", "mappings": 5, "icons": 2},
                {"origin": "https://c.example", "mappings": 1, "icons": 1},
            ]
        }
        result = compare_favicon_inventories(first, second)
        self.assertEqual(result["added"], ["https://c.example"])
        self.assertEqual(result["removed"], ["https://b.example"])
        self.assertEqual(result["common"], ["https://a.example"])
        self.assertEqual(
            {item["field"]: item["delta"] for item in result["changed"]},
            {"mappings": 3, "icons": 1},
        )
        self.assertFalse(result["people_classified"])
        simple = compare_favicon_inventories({"https://x.example": 1}, {"https://x.example": 4})
        self.assertEqual(simple["changed"][0]["delta"], 3)

    # G-0278
    def test_g0278_reports_corrupt_database_without_values(self):
        path = self.database(
            "History",
            "CREATE TABLE urls (id INTEGER, url TEXT);"
            "INSERT INTO urls VALUES (1, 'https://secret.example');",
        )
        report = profile_integrity(path)
        self.assertTrue(report["opened"])
        self.assertEqual(report["quick_check"], "ok")
        self.assertEqual(report["readable_tables"], 1)
        self.assertFalse(report["values_read"])
        self.assertNotIn("secret.example", json.dumps(report))

        broken = self.write("broken.sqlite", b"not a database at all", binary=True)
        broken_report = profile_integrity(broken)
        self.assertEqual(broken_report["quick_check"], "error")
        self.assertIsNotNone(broken_report["error"])
        self.assertEqual(broken_report["readable_tables"], 0)

    # G-0279
    def test_g0279_migrations_from_metadata_only(self):
        first = {
            "user_version": 80,
            "schema_version": 5,
            "tables": {"autofill": {"columns": ["id", "value"]}},
        }
        second = {
            "user_version": 85,
            "schema_version": 7,
            "tables": {
                "autofill": {"columns": ["id", "value", "date_created"]},
                "keywords": {"columns": ["id"]},
            },
        }
        report = schema_migrations(first, second)
        self.assertEqual(report["user_version"]["change"], "upgrade")
        self.assertEqual(report["schema_version"]["change"], "upgrade")
        self.assertEqual(report["new_tables"], ["keywords"])
        self.assertEqual(report["columns_added"], [
            {"table": "autofill", "column": "date_created"}
        ])
        self.assertIsNone(report["known_transition"])
        self.assertFalse(report["inferred"])
        labelled = schema_migrations(
            first, second, known_versions={80: "v130", 85: "v131"}
        )
        self.assertEqual(labelled["known_transition"], {"from": "v130", "to": "v131"})
        self.assertTrue(labelled["inferred"])
        downgrade = schema_migrations(second, first)
        self.assertEqual(downgrade["user_version"]["change"], "downgrade")
        self.assertEqual(downgrade["removed_tables"], ["keywords"])

    # G-0280
    def test_g0280_wal_shm_presence_without_opening_sidecars(self):
        path = self.database("Web Data", "CREATE TABLE autofill (id INTEGER);")
        wal = self.write("Web Data-wal", b"SECRET-WAL-BYTES", binary=True)
        shm = self.write("Web Data-shm", b"SECRET-SHM-BYTES", binary=True)
        before = (self.digest(wal), self.digest(shm))
        report = wal_shm_state(path)
        self.assertTrue(report["wal"]["present"])
        self.assertTrue(report["shm"]["present"])
        self.assertEqual(report["wal"]["size"], len(b"SECRET-WAL-BYTES"))
        self.assertFalse(report["shm"]["opened"] if "opened" in report["shm"] else False)
        self.assertFalse(report["sidecars_opened"])
        self.assertNotIn("SECRET", json.dumps(report))
        self.assertEqual(before, (self.digest(wal), self.digest(shm)))
        empty = wal_shm_state(self.database("History", "CREATE TABLE urls (id INTEGER);"))
        self.assertFalse(empty["wal"]["present"])
        self.assertFalse(empty["shm"]["present"])

    # G-0281
    def test_g0281_separates_update_attempts_from_results(self):
        log = self.write(
            "debug.log",
            "2026-01-02T03:04:05Z INFO Checking for updates... version 131.0.0.0\n"
            "2026-01-02T03:05:00Z INFO Downloading update 131.0.0.0\n"
            "2026-01-03T04:00:00Z INFO Update successfully installed 131.0.0.0\n"
            "2026-01-04 INFO Update failed for user alice@example.org\n",
        )
        report = browser_update_history(log)
        states = [event["state"] for event in report["events"]]
        self.assertEqual(states, ["attempted", "attempted", "established", "failed"])
        self.assertEqual(report["events"][2]["version"], "131.0.0.0")
        self.assertTrue(report["events"][0]["time"].startswith("2026-01-02T03:04:05"))
        dump = json.dumps(report)
        self.assertNotIn("alice@example.org", dump)

    # G-0282
    def test_g0282_inventories_registered_protocol_handlers(self):
        self.write(
            "mimeapps.list",
            "[Default Applications]\n"
            "x-scheme-handler/https=firefox.desktop;\n"
            "x-scheme-handler/mailto=thunderbird.desktop;\n",
        )
        self.write(
            "custom.desktop",
            "[Desktop Entry]\nName=Custom\nMimeType=x-scheme-handler/ftp;x-scheme-handler/irc;\n",
        )
        self.write(
            "handlers.reg",
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_CLASSES_ROOT\\myapp\\shell\\open\\command]\n"
            '@="C:\\\\Program Files\\\\Acme\\\\acme.exe" "%1"\n',
        )
        plist_path = self.root / "com.apple.launchservices.secure.plist"
        with plist_path.open("wb") as handle:
            plistlib.dump(
                {"LSHandlers": [
                    {"LSHandlerURLScheme": "mailto", "LSHandlerRoleAll": "com.example.mail"}
                ]},
                handle,
            )
        records = protocol_handlers([self.root])
        by_scheme: dict[str, set[str]] = {}
        for item in records:
            by_scheme.setdefault(item["scheme"], set()).add(item["handler"])
        self.assertEqual(by_scheme["https"], {"firefox.desktop"})
        self.assertIn("com.example.mail", by_scheme["mailto"])
        self.assertEqual(by_scheme["ftp"], {"custom"})
        self.assertEqual(by_scheme["myapp"], {"acme.exe"})
        dump = json.dumps(records)
        self.assertNotIn("Program Files", dump)
        self.assertTrue(all(not item["raw_command_stored"] for item in records))

    # G-0283
    def test_g0283_vpn_config_hides_secrets(self):
        config = self.write(
            "client.ovpn",
            "client\nremote vpn.example.org 1194 udp\nproto udp\ndev tun\n"
            "cipher AES-256-GCM\ndhcp-option DNS 10.0.0.53\nroute 10.0.0.0 255.255.255.0\n"
            "<ca>\nSECRET-CA-CONTENT\n</ca>\n<key>\nSECRET-PRIVATE-KEY\n</key>\n"
            "tls-auth SECRET-TLS-AUTH-KEY 1\n",
        )
        report = vpn_config_profile(config)
        self.assertEqual(report["kind"], "openvpn")
        self.assertEqual(report["remotes"][0]["host"], "vpn.example.org")
        self.assertEqual(report["remotes"][0]["port"], 1194)
        self.assertEqual(report["dns"], ["10.0.0.53"])
        self.assertEqual(report["routes"], ["10.0.0.0"])
        self.assertIn("key", report["redacted_fields"])
        self.assertIn("tls_auth", report["redacted_fields"])
        self.assertFalse(report["secrets_exposed"])
        dump = json.dumps(report)
        for secret in ("SECRET-CA-CONTENT", "SECRET-PRIVATE-KEY", "SECRET-TLS-AUTH-KEY"):
            self.assertNotIn(secret, dump)

    def test_g0283_wireguard_and_cisco_credentials_are_redacted(self):
        wireguard = self.write(
            "wg0.conf",
            "[Interface]\nPrivateKey = SECRET-WG-KEY\nAddress = 10.7.0.2/32\nDNS = 10.7.0.1\n"
            "[Peer]\nPublicKey = PUBLIC-KEY-VALUE\nEndpoint = vpn.example.net:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\nPresharedKey = SECRET-PSK\n",
        )
        report = vpn_config_profile(wireguard)
        self.assertEqual(report["kind"], "wireguard")
        self.assertEqual(report["public_keys_present"], 1)
        self.assertEqual(report["peers"], ["vpn.example.net:51820"])
        self.assertEqual(len(report["allowed_ips"]), 2)
        dump = json.dumps(report)
        self.assertNotIn("SECRET-WG-KEY", dump)
        self.assertNotIn("SECRET-PSK", dump)

        cisco = self.write(
            "profile.pcf",
            "Host=10.1.1.1\nUsername=alice-person\nPassword=SECRET-PASSWORD\nGroupName=CorpVPN\n",
        )
        cisco_report = vpn_config_profile(cisco)
        self.assertEqual(cisco_report["kind"], "cisco-pcf")
        self.assertEqual(cisco_report["settings"]["group"], "CorpVPN")
        self.assertNotIn("alice-person", json.dumps(cisco_report))
        self.assertNotIn("SECRET-PASSWORD", json.dumps(cisco_report))

    # G-0284
    def test_g0284_vpn_logs_separate_attempted_and_established(self):
        log = self.write(
            "vpn.log",
            "2026-01-02 03:00:00 OpenVPN: Connection initiated with vpn.example.org\n"
            "2026-01-02 03:00:05 OpenVPN: TCP connection established with 10.0.0.1\n"
            "2026-01-02 03:00:06 OpenVPN: Initialization Sequence Completed\n"
            "2026-01-02 03:01:00 wireguard: Sending handshake initiation to peer alice\n"
            "2026-01-02 03:01:01 wireguard: Handshake completed\n"
            "2026-01-02 03:02:00 OpenVPN: AUTHENTICATION FAILED for user bob\n"
            "2026-01-02 03:03:00 OpenVPN: Connection reset\n",
        )
        report = vpn_connection_logs(log)
        states = [event["state"] for event in report["events"]]
        self.assertEqual(
            states,
            ["attempted", "established", "established", "attempted", "established", "failed", "terminated"],
        )
        self.assertEqual(report["events"][3]["client"], "wireguard")
        self.assertTrue(report["events"][0]["time"].startswith("2026-01-02T03:00:00"))
        dump = json.dumps(report)
        self.assertNotIn("alice", dump)
        self.assertNotIn("bob", dump)
        self.assertNotIn("vpn.example.org", dump)

    def test_invalid_inputs_are_rejected(self):
        with self.assertRaises(ValidationError):
            autofill_presence(self.root / "missing.sqlite")
        with self.assertRaises(ValidationError):
            favicon_origins(self.database("empty.sqlite", "CREATE TABLE t (id INTEGER);"))
        with self.assertRaises(ValidationError):
            session_files(self.root / "missing", max_files=0)
        with self.assertRaises(ValidationError):
            protocol_handlers("mimeapps.list")


if __name__ == "__main__":
    unittest.main()
