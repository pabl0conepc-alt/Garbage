"""Offline tests for the macOS extra analyzers (G-0204..G-0225, W3-05A)."""

import json
import plistlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from garbage_intel.macos_forensics_extra import (
    SPOTLIGHT_ATTRIBUTES,
    analyze_diagnostic_reports,
    compare_filevault_policies,
    compare_launch_items,
    compare_tm_snapshots,
    correlate_fsevents,
    extract_spotlight_attributes,
    group_crash_reports,
    inspect_spotlight_store,
    inspect_sqlite_artifacts,
    inventory_configuration_profiles,
    parse_extension_log,
    parse_gatekeeper_assessment,
    parse_launch_item,
    parse_notarization_report,
    parse_pkg_install_log,
    parse_pkg_receipts,
    parse_plist_document,
    parse_quarantine_attribute,
    parse_quarantine_events,
    parse_softwareupdate_log,
    parse_system_profiler_report,
    parse_timemachine_metadata,
    read_filevault_status,
    read_launch_items,
)


class G0204CorrelationTests(unittest.TestCase):
    def test_paths_are_matched_against_exported_apfs_inventory(self):
        events = [
            {"path": "/Applications/App.app", "is_dir": True, "event_id": 2},
            {"path": "/Applications/App.app/Contents/Info.plist", "is_dir": False},
            {"path": "/Users/alice/Private", "is_dir": True},
        ]
        inventory = "/Applications/App.app\n/Applications/App.app/Contents\n/Volumes/Data\n"

        result = correlate_fsevents(events, inventory)

        self.assertEqual([item["status"] for item in result["items"]],
                         ["present", "parent_present", "absent"])
        self.assertNotIn("alice", json.dumps(result))
        self.assertEqual(result["matched"], 2)
        self.assertEqual(result["unmatched"], 1)
        self.assertEqual(result["inventory_paths"], 3)


class G0205G0206SpotlightTests(unittest.TestCase):
    def test_schema_and_allowlisted_attributes_are_read_readonly(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "store.sqlite"
            connection = sqlite3.connect(target)
            connection.execute(
                "CREATE TABLE metadata (kMDItemContentType TEXT, "
                "kMDItemFSSize INTEGER, kMDItemTextContent TEXT)"
            )
            connection.execute(
                "INSERT INTO metadata VALUES (?, ?, ?)",
                ("public.data", 4096, "private document body"),
            )
            connection.commit()
            connection.close()

            schema = inspect_spotlight_store(target)
            names = [table["name"] for table in schema["tables"]]
            self.assertIn("metadata", names)
            columns = schema["tables"][names.index("metadata")]["columns"]
            self.assertIn("kMDItemContentType", columns)
            self.assertFalse(schema["sidecars"]["wal"])

            extracted = extract_spotlight_attributes(target)
            self.assertEqual(extracted["requested"], list(SPOTLIGHT_ATTRIBUTES))
            self.assertEqual(extracted["content_indexed"], False)
            self.assertEqual(extracted["rows_examined"], 1)
            values = list(extracted["rows"].values())[0]
            self.assertEqual(values["kMDItemContentType"], "public.data")
            self.assertNotIn("kMDItemTextContent", values)

            refused = extract_spotlight_attributes(target, ["kMDItemTextContent"])
            self.assertEqual(refused["requested"], [])
            self.assertEqual(refused["refused"], ["kMDItemTextContent"])
            self.assertEqual(refused["rows"], {})


class G0207QuarantineTests(unittest.TestCase):
    def test_attribute_fields_and_flags_are_decoded(self):
        parsed = parse_quarantine_attribute("0181;5f8a2b3c;Safari;ABC-123;com.example.app")

        self.assertEqual(parsed["flags"], 0x181)
        self.assertIn("Download", parsed["flag_names"])
        self.assertIn("Quarantine", parsed["flag_names"])
        self.assertEqual(parsed["timestamp"], "5f8a2b3c")
        self.assertTrue(parsed["timestamp_utc"].endswith("Z"))
        self.assertEqual(parsed["agent"], "Safari")
        self.assertEqual(parsed["origin"], "com.example.app")

    def test_events_from_text_are_grouped_without_home_paths(self):
        source = (
            "/Users/alice/Downloads/a.zip | 0081;5f8a2b3c;Safari;ABC-123\n"
            "/Users/alice/Downloads/b.zip | 0002;5f8a2b3d;Safari;ABC-124\n"
        )

        result = parse_quarantine_events(source)

        self.assertEqual(result["count"], 2)
        self.assertEqual(result["by_agent"], {"Safari": 2})
        self.assertIn("Download", result["by_flag"])
        self.assertNotIn("alice", json.dumps(result))


class G0208G0209LaunchItemsTests(unittest.TestCase):
    def _plist(self, label, program):
        return plistlib.dumps(
            {
                "Label": label,
                "ProgramArguments": [program, "--serve"],
                "RunAtLoad": True,
                "KeepAlive": False,
                "StartInterval": 3600,
                "WatchPaths": ["/Library/LaunchAgents"],
            }
        )

    def test_structural_validation_and_snapshot_diff(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            agents = root / "LaunchAgents"
            agents.mkdir()
            (agents / "one.plist").write_bytes(self._plist("com.example.one", "/usr/bin/tool"))
            (agents / "broken.plist").write_bytes(plistlib.dumps({"RunAtLoad": "maybe"}))

            before = read_launch_items(root)
            self.assertEqual(before["labels"], ["com.example.one"])
            item = next(x for x in before["items"] if x["label"] == "com.example.one")
            self.assertEqual(item["session"], "LaunchAgents")
            self.assertEqual(item["program_arguments"], ["/usr/bin/tool", "--serve"])
            self.assertEqual(item["start_interval"], 3600)
            self.assertEqual(item["issues"], [])

            broken = parse_launch_item(plistlib.dumps({"RunAtLoad": "maybe"}), name="broken.plist")
            self.assertIn("missing or invalid Label", broken["issues"])
            self.assertIn("RunAtLoad is not a boolean", broken["issues"])

            after_root = root / "after"
            after_agents = after_root / "LaunchAgents"
            after_agents.mkdir(parents=True)
            (after_agents / "one.plist").write_bytes(
                self._plist("com.example.one", "/usr/bin/other")
            )
            (after_agents / "two.plist").write_bytes(self._plist("com.example.two", "/usr/bin/new"))
            after = read_launch_items(after_root)

            diff = compare_launch_items(before, after)
            self.assertEqual([entry["label"] for entry in diff["added"]], ["com.example.two"])
            self.assertEqual([entry["label"] for entry in diff["removed"]], [])
            self.assertEqual([entry["label"] for entry in diff["changed"]], ["com.example.one"])
            self.assertEqual(
                diff["changed"][0]["fields"]["program_arguments"]["after"],
                ["/usr/bin/other", "--serve"],
            )


class G0210G0211PackageTests(unittest.TestCase):
    def test_install_log_and_receipts(self):
        log = (
            "2025-03-01 12:00:00 +0000 installer[42]: com.example.app version 1.2 installed\n"
            "2025-03-01 12:05:00 +0000 installer[42]: com.example.bad version 2.0 failed\n"
            "garbage line\n"
        )
        parsed = parse_pkg_install_log(log)
        self.assertEqual(parsed["count"], 2)
        self.assertEqual(parsed["by_result"], {"failed": 1, "installed": 1})
        self.assertEqual(parsed["items"][0]["package_id"], "com.example.app")
        self.assertGreaterEqual(parsed["skipped"], 1)

        receipts = parse_pkg_receipts(
            json.dumps(
                {
                    "package_id": "com.example.app",
                    "version": "1.2",
                    "install_location": "/Applications/App.app",
                    "files": ["/Applications/App.app/Contents/Info.plist", "relative"],
                }
            )
        )
        self.assertEqual(receipts["package_ids"], ["com.example.app"])
        self.assertEqual(receipts["file_count"], 1)
        self.assertEqual(receipts["receipts"][0]["install_location"], "/Applications/App.app")


class G0212G0213AssessmentTests(unittest.TestCase):
    def test_gatekeeper_text_and_notarization_json(self):
        assessment = parse_gatekeeper_assessment(
            "/Applications/App.app: accepted, source=Notarized Developer ID"
        )
        self.assertEqual(assessment["items"][0]["verdict"], "accepted")
        self.assertIn("Notarized", assessment["items"][0]["source"])
        self.assertEqual(assessment["re_evaluated"], False)

        result = parse_notarization_report(
            json.dumps(
                {
                    "status": "valid",
                    "source": "Notarized Developer ID",
                    "ticket": True,
                    "bundleID": "com.example.app",
                    "teamIdentifier": "ABCDE12345",
                }
            )
        )
        self.assertEqual(result["notarized"], 1)
        self.assertTrue(result["items"][0]["notarized"])
        self.assertFalse(result["network_used"])


class G0214G0215TimeMachineTests(unittest.TestCase):
    def test_metadata_and_snapshot_comparison(self):
        data = plistlib.dumps(
            {
                "LastBackupDate": "2025-04-01T10:00:00Z",
                "Destinations": [{"VolumeUUID": "1234-ABCD"}],
                "Snapshots": [
                    {"SnapshotName": "com.apple.TimeMachine.2025-04-01", "Date": "2025-04-01T10:00:00Z", "Encrypted": True}
                ],
            }
        )
        metadata = parse_timemachine_metadata(data)
        self.assertEqual(metadata["properties"]["last_backup"], "2025-04-01T10:00:00Z")
        self.assertEqual(len(metadata["snapshots"]), 1)
        self.assertEqual(metadata["destinations"][0]["value"], "1234-ABCD")

        before = "/Applications/App.app/Info.plist|1024|aaaa|1.0\n/Applications/Old.app|10|bbbb|1.0\n"
        after = "/Applications/App.app/Info.plist|2048|cccc|1.1\n/Applications/New.app|20|dddd|1.0\n"
        diff = compare_tm_snapshots(before, after)
        self.assertEqual([item["path"] for item in diff["added"]], ["/Applications/New.app"])
        self.assertEqual([item["path"] for item in diff["removed"]], ["/Applications/Old.app"])
        self.assertEqual(diff["modified"][0]["hash_after"], "cccc")
        self.assertEqual(diff["unchanged"], 0)


class G0216PlistTests(unittest.TestCase):
    def test_xml_values_are_preserved_and_binary_is_supported(self):
        xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>\n'
            b"<plist><dict>"
            b"<key>CreationDate</key><date>2025-02-03T10:11:12Z</date>"
            b"<key>Mode</key><integer>0008</integer>"
            b"<key>Label</key><string>com.example.app</string>"
            b"</dict></plist>"
        )
        parsed = parse_plist_document(xml)
        self.assertEqual(parsed["format"], "xml")
        self.assertEqual(parsed["raw_values"]["Mode"]["text"], "0008")
        self.assertEqual(parsed["raw_values"]["CreationDate"]["text"], "2025-02-03T10:11:12Z")
        self.assertEqual(parsed["root"]["Label"], "com.example.app")

        binary = parse_plist_document(
            plistlib.dumps({"Label": "com.example.app", "N": 7}, fmt=plistlib.FMT_BINARY)
        )
        self.assertEqual(binary["format"], "binary")
        self.assertEqual(binary["root"]["N"], 7)
        self.assertEqual(binary["raw_values"], {})


class G0217SQLiteArtifactTests(unittest.TestCase):
    def test_headers_and_sidecars_are_reported(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "app.sqlite"
            connection = sqlite3.connect(target)
            connection.execute("CREATE TABLE t (id INTEGER)")
            connection.close()
            (root / "app.sqlite-wal").write_bytes(b"")
            (root / "app.sqlite-shm").write_bytes(b"")
            (root / "notes.txt").write_text("not a database")

            result = inspect_sqlite_artifacts(root)
            self.assertEqual(result["sqlite_files"], 1)
            self.assertEqual(result["with_wal"], 1)
            self.assertEqual(result["with_shm"], 1)
            entry = result["files"][0]
            self.assertGreater(entry["header"]["page_size"], 0)
            self.assertTrue(entry["modified_utc"].endswith("Z"))


class G0218ExtensionTests(unittest.TestCase):
    def test_extension_log_states(self):
        source = (
            "2025-03-02 10:00:00 systemextensionsctl[10]: com.example.ext 1.2 activated "
            "teamid=ABCDE12345\n"
            "2025-03-02 10:01:00 kernel[0]: com.example.kext 3.0 failed\n"
        )
        result = parse_extension_log(source)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["by_state"], {"activated": 1, "failed": 1})
        self.assertEqual(result["items"][0]["team_id"], "ABCDE12345")
        self.assertEqual(result["items"][1]["kind"], "kernel")


class G0219ProfileTests(unittest.TestCase):
    def test_payload_types_are_inventoried_and_secrets_redacted(self):
        data = plistlib.dumps(
            {
                "ProfileIdentifier": "com.example.profile",
                "ProfileDisplayName": "Example settings",
                "Organization": "Example Org",
                "RemovalAllowed": True,
                "PayloadContent": [
                    {
                        "PayloadType": "com.apple.ManagedClient.preferences",
                        "PayloadIdentifier": "com.example.prefs",
                        "PayloadVersion": 1,
                        "PayloadContent": {"Password": "top-secret", "Enabled": True},
                    }
                ],
                "MasterPassword": "secret-value",
            }
        )
        result = inventory_configuration_profiles(data)
        self.assertEqual(result["payload_types"], {"com.apple.ManagedClient.preferences": 1})
        self.assertEqual(result["profiles"][0]["payload_count"], 1)
        self.assertIn("Password", result["redacted_fields"])
        self.assertIn("MasterPassword", result["redacted_fields"])
        self.assertNotIn("top-secret", json.dumps(result))
        self.assertIn("Enabled", result["profiles"][0]["payloads"][0]["content_keys"])


class G0220G0221FileVaultTests(unittest.TestCase):
    def test_only_state_is_recorded_and_policy_diffs_are_declared(self):
        status = read_filevault_status("FileVault is On.\nCore Storage: disk0s2\n")
        self.assertEqual(status["state"], "on")
        self.assertEqual(status["crypto_material_accessed"], False)

        before = plistlib.dumps(
            {"Enabled": True, "Deferred": True, "RecoveryKeyFormat": 1, "MasterPassword": "x"}
        )
        after = plistlib.dumps(
            {"Enabled": True, "Deferred": False, "RecoveryKeyFormat": 2, "MasterPassword": "y"}
        )
        diff = compare_filevault_policies(before, after)
        fields = [item["field"] for item in diff["changes"]]
        self.assertIn("deferred", fields)
        self.assertIn("recovery_key_format", fields)
        self.assertNotIn("masterpassword", fields)
        self.assertNotIn("x", json.dumps(diff))


class G0222ProfilerTests(unittest.TestCase):
    def test_only_technical_keys_are_emitted(self):
        report = json.dumps(
            {
                "SPHardwareDataType": [
                    {
                        "model_name": "MacBook Pro",
                        "chip": "Apple M2",
                        "memory": "16 GB",
                        "user_name": "alice",
                        "serial_number": "C02ABC",
                    }
                ]
            }
        )
        result = parse_system_profiler_report(report)
        values = result["sections"]["SPHardwareDataType"][0]
        self.assertEqual(values["chip"], "Apple M2")
        self.assertEqual(values["serial_number"], "C02ABC")
        self.assertNotIn("user_name", values)
        self.assertIn("user_name", result["ignored_keys"])


class G0223G0224CrashTests(unittest.TestCase):
    def test_ips_json_and_crash_text_are_grouped(self):
        ips = json.dumps(
            {
                "app_name": "App",
                "bundleID": "com.example.app",
                "version": "1.2",
                "timestamp": "2025-05-01 10:00:00",
                "exceptionType": "EXC_BAD_ACCESS",
            }
        )
        crash = (
            "Process:               App [123]\n"
            "Identifier:            com.example.app\n"
            "Version:               1.2\n"
            "Date/Time:             2025-05-02 11:00:00\n"
            "Exception Type:        EXC_BAD_ACCESS\n"
            "Termination Reason:    Namespace SIGNAL\n"
            "OS Version:            macOS 14.5\n"
            "Bug Type:              309\n"
        )
        grouped = group_crash_reports([ips, crash])
        self.assertEqual(len(grouped["groups"]), 1)
        group = grouped["groups"][0]
        self.assertEqual(group["bundle_id"], "com.example.app")
        self.assertEqual(group["count"], 2)
        self.assertEqual(group["exception_types"], {"EXC_BAD_ACCESS": 2})

        diagnostics = analyze_diagnostic_reports([ips, crash])
        self.assertEqual(diagnostics["by_bundle"][0]["count"], 2)
        self.assertEqual(diagnostics["by_bug_type"], {"309": 1})


class G0225SoftwareUpdateTests(unittest.TestCase):
    def test_history_text_and_catalog_plist(self):
        log = (
            "2025-06-01 08:00:00 softwareupdated[10]: Downloaded macOS 14.5 (23F79)\n"
            "2025-06-01 09:00:00 softwareupdated[10]: Installed macOS 14.5\n"
        )
        parsed = parse_softwareupdate_log(log)
        self.assertEqual(parsed["by_result"], {"downloaded": 1, "installed": 1})
        self.assertEqual(parsed["entries"][0]["version"], "14.5")

        catalog = plistlib.dumps(
            {
                "Products": {
                    "macOS14.5-23F79": {
                        "ProductVersion": "14.5",
                        "DisplayName": "macOS 14.5",
                        "UpdateType": "OSUpdate",
                    }
                }
            }
        )
        from_catalog = parse_softwareupdate_log(catalog)
        self.assertEqual(from_catalog["catalog"][0]["product_id"], "macOS14.5-23F79")
        self.assertEqual(from_catalog["catalog"][0]["update_type"], "OSUpdate")


class EdgeCaseTests(unittest.TestCase):
    def test_correlation_accepts_a_parsed_fsevents_result(self):
        result = correlate_fsevents(
            {"events": [{"path": "/Applications/App.app", "is_dir": True}]},
            ["/Applications/App.app"],
        )
        self.assertEqual(result["items"][0]["status"], "present")
        self.assertEqual(result["matched"], 1)

    def test_duplicate_xml_keys_and_broken_json_are_reported(self):
        xml = (
            b'<plist><dict><key>Label</key><string>one</string>'
            b"<key>Label</key><string>two</string></dict></plist>"
        )
        parsed = parse_plist_document(xml)
        self.assertTrue(any("duplicate key" in note for note in parsed["warnings"]))
        self.assertEqual(parsed["root"]["Label"], "two")

        missing = parse_quarantine_attribute("")
        self.assertEqual(missing["warnings"], ["empty quarantine attribute"])

    def test_filevault_decryption_state_does_not_expose_keys(self):
        status = read_filevault_status(
            "FileVault is On.\nDecrypting: 42%\nRecoveryKey: ABCDEF\n"
        )
        self.assertEqual(status["state"], "decrypting")
        self.assertEqual(status["encrypted_percent"], 42)
        self.assertNotIn("ABCDEF", json.dumps(status))

    def test_gatekeeper_json_array_is_accepted(self):
        result = parse_gatekeeper_assessment(
            json.dumps(
                [
                    {"assessment": "rejected", "source": "Unsigned", "bundleID": "com.example.x"},
                    {"assessment": "accepted", "source": "Notarized Developer ID"},
                ]
            )
        )
        self.assertEqual(result["by_verdict"], {"accepted": 1, "rejected": 1})
        self.assertEqual(result["items"][0]["bundle_id"], "com.example.x")


class OfflineSafetyTests(unittest.TestCase):
    def test_module_uses_only_offline_standard_library_imports(self):
        source = Path("garbage_intel/macos_forensics_extra.py").read_text()
        for forbidden in ("subprocess", "urllib", "socket", "requests", "os.system", "Popen"):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
