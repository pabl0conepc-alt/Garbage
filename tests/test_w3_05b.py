"""Synthetic tests for macOS inventory artifacts G-0226..G-0250 (W3_05B).

Only this module is run for the wave-3 validation. All fixtures are created in
memory: no disk, network, subprocess or system tool is used by the parsers.
"""

import hashlib
import json
import plistlib
import struct
import unittest
from datetime import datetime

from garbage_intel import macos_inventory as mi


class FirmwareTests(unittest.TestCase):
    def test_firmware_versions_are_compared_without_hardware_lookups(self):
        before = "Boot ROM Version: 1.2.3\nController: rev 2.0\nFirmware Same: 5.1"
        after = "Boot ROM Version: 1.3.0\nFirmware New: 4.5\nFirmware Same: 5.1"
        result = mi.compare_firmware_inventories(before, after)
        self.assertEqual(result["changed"][0]["component"], "Boot ROM Version")
        self.assertEqual(result["changed"][0]["direction"], "upgrade")
        self.assertEqual(result["added"][0]["component"], "Firmware New")
        self.assertEqual(result["removed"][0]["component"], "Controller")
        self.assertEqual(result["unchanged"], ["Firmware Same"])
        self.assertEqual(result["summary"], {"changed": 1, "added": 1, "removed": 1})

    def test_downgrade_and_json_inventory(self):
        left = [{"component": "Firmware Bluetooth", "version": "3.2"}]
        right = [{"component": "Firmware Bluetooth", "version": "3.1"}]
        result = mi.compare_firmware_inventories(json.dumps(left), json.dumps(right))
        self.assertEqual(result["changed"][0]["direction"], "downgrade")
        self.assertEqual(mi.compare_firmware_inventories("", "")["summary"]["changed"], 0)


class AppleDoubleTests(unittest.TestCase):
    def _container(self, entry_id=2):
        header = mi._APPLEDOUBLE_MAGIC if hasattr(mi, "_APPLEDOUBLE_MAGIC") else b"\x00\x05\x16\x07"
        return (
            header
            + struct.pack(">I", 0x00020000)
            + b"\x00" * 16
            + struct.pack(">H", 1)
            + struct.pack(">III", entry_id, 26, 8)
            + b"PAYLOAD!"
        )

    def test_appledouble_entries_are_decoded_without_payload(self):
        result = mi.parse_appledouble(self._container())
        self.assertEqual(result["format"], "appledouble")
        self.assertEqual(result["version"], "0x00020000")
        self.assertEqual(result["entries"][0]["name"], "resource_fork")
        self.assertEqual(result["resource_fork"]["length"], 8)
        self.assertTrue(result["resource_fork"]["complete"])
        self.assertNotIn("PAYLOAD", str(result))

    def test_resource_fork_and_bad_input(self):
        data = b"\x00\x05\x16\x07" + struct.pack(">I", 0x00010000) + b"\x00" * 16 + struct.pack(">H", 0)
        self.assertEqual(mi.parse_appledouble(data)["format"], "resource_fork")
        self.assertEqual(mi.parse_appledouble(b"not metadata")["format"], "unknown")
        self.assertTrue(mi.parse_appledouble(b"not metadata")["warnings"])
        self.assertEqual(mi.classify_metadata_name("/Users/alice/._file")["kind"], "appledouble")
        self.assertEqual(mi.classify_metadata_name("/Volumes/D/.rsrc")["kind"], "resource_fork")
        self.assertEqual(mi.classify_metadata_name("plain.txt")["kind"], "unclassified")
        with self.assertRaises(TypeError):
            mi.parse_appledouble("text")


class XattrTests(unittest.TestCase):
    def test_origins_are_reported_and_personal_paths_are_masked(self):
        result = mi.parse_xattr_export("/Users/alice/Invoice.pdf\tcom.apple.quarantine\t0081;abc")
        item = result["attributes"][0]
        self.assertEqual(item["origin"], "Quarantine service")
        self.assertEqual(item["path"], "/Users/<redacted>/Invoice.pdf")
        self.assertEqual(result["by_origin"]["Quarantine service"], 1)
        self.assertFalse(item["value_redacted"])

    def test_secret_values_and_unknown_keys(self):
        result = mi.parse_xattr_export(json.dumps([{"path": "/tmp/f", "key": "com.example.key", "value": "s3cr3t"}]))
        self.assertEqual(result["attributes"][0]["value"], mi.REDACTED)
        self.assertTrue(result["attributes"][0]["value_redacted"])
        self.assertEqual(result["attributes"][0]["origin"], "unclassified")
        self.assertTrue(mi.parse_xattr_export("garbage")["warnings"])


class ACLTests(unittest.TestCase):
    def test_nfsv4_acl_does_not_expose_user_principals(self):
        source = (
            "0: user:alice@example.com allow read,write:file_inherit\n"
            "1: everyone@ deny delete\n"
            "2: group:staff allow read:no_prop_inherit\n"
        )
        result = mi.parse_nfsv4_acl(source)
        self.assertEqual(result["aces"][0]["principal"], "user:" + mi.REDACTED)
        self.assertNotIn("alice", str(result))
        self.assertEqual(result["aces"][0]["permissions"], ["read", "write"])
        self.assertTrue(result["aces"][0]["inherits_to_children"])
        self.assertFalse(result["aces"][2]["inherits_to_children"])
        self.assertEqual(result["aces"][1]["principal_type"], "everyone")
        self.assertEqual(result["aces"][2]["principal"], "group:staff")
        self.assertEqual(result["summary"], {"allow": 2, "deny": 1, "inherited": 2})
        self.assertTrue(mi.parse_nfsv4_acl("nonsense")["warnings"])


class NetworkTests(unittest.TestCase):
    def test_exported_network_state_needs_no_connections(self):
        source = (
            "en0: flags=8863<UP,BROADCAST>\n"
            "\tinet 192.168.1.5 netmask 0xffffff00\n"
            "tcp4 *:22 LISTEN\n"
            "default via 192.168.1.1 dev en0\n"
            "Packets received: 42\n"
        )
        result = mi.parse_network_export(source)
        self.assertEqual(result["interfaces"][0]["flags"], "8863<UP,BROADCAST>")
        self.assertEqual(result["interfaces"][0]["addresses"][0]["address"], "192.168.1.5")
        self.assertEqual(result["listeners"][0]["port"], "22")
        self.assertEqual(result["routes"][0]["gateway"], "192.168.1.1")
        self.assertEqual(result["stats"]["packets received"], 42)
        self.assertEqual(result["connections_initiated"], 0)
        self.assertEqual(mi.parse_network_export("")["interfaces"], [])


class WifiTests(unittest.TestCase):
    def test_wifi_report_masks_device_and_identity_values(self):
        source = "SSID: alice@example.com\nBSSID: aa:bb:cc:11:22:33\nKnown Networks:\n- Guest\n"
        result = mi.parse_wifi_diagnostic(source)
        self.assertEqual(result["report"]["ssid"], "<redacted>@example.com")
        self.assertEqual(result["report"]["bssid_masked"], "aa:bb:cc:**:**:**")
        self.assertEqual(result["networks"][0]["ssid"], "Guest")
        self.assertIn("no activity is inferred", result["note"])


class VPNTests(unittest.TestCase):
    def test_section_text_hides_secrets_and_keeps_type(self):
        source = "[Corp]\ntype=IKEv2\nserver=vpn.example.com\npassword=hunter2\nsharedSecret=s3cr3t\n"
        result = mi.parse_vpn_configs(source)
        config = result["configs"][0]
        self.assertEqual(config["name"], "Corp")
        self.assertEqual(config["type"], "IKEv2")
        self.assertEqual(config["server"], "vpn.example.com")
        self.assertEqual(config["fields"]["password"], mi.REDACTED)
        self.assertEqual(config["fields"]["sharedSecret"], mi.REDACTED)
        self.assertEqual(result["secret_count"], 2)
        self.assertNotIn("hunter2", str(result))

    def test_nested_json_secrets_are_redacted_recursively(self):
        data = [
            {
                "name": "Personal",
                "type": "IPSec",
                "server": "vpn.example.net",
                "auth": {"username": "alice", "password": "secret-value", "psk": "shared"},
            }
        ]
        result = mi.parse_vpn_configs(json.dumps(data))
        self.assertEqual(result["configs"][0]["fields"]["auth"]["password"], mi.REDACTED)
        self.assertEqual(result["configs"][0]["fields"]["auth"]["psk"], mi.REDACTED)
        self.assertNotIn("secret-value", str(result))


class BrowserExtensionTests(unittest.TestCase):
    def test_extensions_are_grouped_per_profile(self):
        source = "Chrome\tDefault\tabc123\tDemo\t1.2\ttrue\nSafari\talice@example.com\tdef456\tOther\t2\tfalse\n"
        result = mi.parse_browser_extensions(source)
        self.assertEqual(result["by_profile"]["Chrome/Default"], 1)
        self.assertTrue(result["extensions"][0]["enabled"])
        self.assertFalse(result["extensions"][1]["enabled"])
        self.assertNotIn("alice@", str(result))
        self.assertTrue(mi.parse_browser_extensions("too-short")["warnings"])


class TCCTests(unittest.TestCase):
    def test_tcc_states_are_recorded_not_inferred(self):
        source = "kTCCServiceCamera|com.example.app|2|2025-02-03T10:00:00Z\nkTCCServiceMicrophone|com.example.other|0\n"
        result = mi.parse_tcc_export(source)
        self.assertEqual(result["entries"][0]["auth_label"], "allowed")
        self.assertEqual(result["entries"][0]["timestamp"], "2025-02-03T10:00:00Z")
        self.assertEqual(result["entries"][1]["auth_label"], "denied")
        self.assertEqual(result["by_service"]["kTCCServiceCamera"], 1)
        self.assertIn("no activity is inferred", result["note"])

    def test_snapshot_comparison_reports_added_removed_and_changed(self):
        before = "Camera|com.example.app|0\nCamera|com.example.old|2\nPhotos|com.example.app|2"
        after = "Camera|com.example.app|2\nCamera|com.example.new|0\nPhotos|com.example.app|2"
        result = mi.compare_tcc_snapshots(before, after)
        self.assertEqual(result["changed"][0]["before"], "denied")
        self.assertEqual(result["changed"][0]["after"], "allowed")
        self.assertEqual(result["added"][0]["client"], "com.example.new")
        self.assertEqual(result["removed"][0]["client"], "com.example.old")
        self.assertEqual(result["unchanged"], 1)


class LoginItemTests(unittest.TestCase):
    def test_text_and_plist_login_items(self):
        source = "Launch Agent: com.example.helper = /Users/alice/Library/LaunchAgents/a.plist\nLogin Item: DemoApp\n"
        result = mi.parse_login_items(source)
        self.assertEqual(result["by_type"], {"launch_agent": 1, "login_item": 1})
        self.assertEqual(result["items"][0]["program"], "/Users/<redacted>/Library/LaunchAgents/a.plist")
        data = plistlib.dumps(
            [{"label": "com.example.daemon", "type": "launch_daemon", "runAtLoad": True, "keepAlive": False}]
        )
        plist_result = mi.parse_login_items(data)
        self.assertTrue(plist_result["items"][0]["run_at_load"])
        self.assertFalse(plist_result["items"][0]["keep_alive"])


class RosettaTests(unittest.TestCase):
    def test_markers_are_deduplicated_and_not_treated_as_execution(self):
        data = [{"name": "Rosetta 2", "path": "/Library/Apple/usr/libexec/oah", "other": "nothing"}]
        result = mi.detect_rosetta_artifacts(data)
        self.assertTrue(result["present"])
        self.assertEqual([item["marker"] for item in result["matches"]], ["rosetta 2", "/library/apple/usr/libexec/oah"])
        self.assertIn("execution is not inferred", result["note"])
        self.assertFalse(mi.detect_rosetta_artifacts([{"name": "none"}])["present"])


class MachOTests(unittest.TestCase):
    def test_fat_binary_lists_both_architectures(self):
        header = struct.pack(">II", 0xCAFEBABE, 2)
        header += struct.pack(">IIIII", 0x01000007, 3, 40, 100, 14)
        header += struct.pack(">IIIII", 0x0100000C, 0, 200, 100, 14)
        result = mi.parse_macho_architectures(header + b"\x00" * 300)
        self.assertEqual(result["format"], "fat")
        self.assertTrue(result["universal"])
        self.assertEqual([item["name"] for item in result["architectures"]], ["x86_64h", "arm64"])
        self.assertEqual(result["architectures"][1]["slice_offset"], 200)

    def test_thin_and_invalid_headers(self):
        thin = struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 1, 0) + b"\x00" * 32
        result = mi.parse_macho_architectures(thin)
        self.assertEqual(result["format"], "thin")
        self.assertFalse(result["universal"])
        self.assertEqual(result["architectures"][0]["name"], "arm64e")
        self.assertEqual(result["architectures"][0]["bits"], 64)
        fat64 = struct.pack(">II", 0xCAFEBABF, 1)
        fat64 += struct.pack(">IIQQI", 0x01000007, 3, 64, 128, 14)
        parsed64 = mi.parse_macho_architectures(fat64 + b"\x00" * 200)
        self.assertEqual(parsed64["bits"], 64)
        self.assertEqual(parsed64["architectures"][0]["name"], "x86_64h")
        self.assertEqual(mi.parse_macho_architectures(b"junk")["format"], "unknown")
        java_like = struct.pack(">II", 0xCAFEBABE, 500) + b"\x00" * 20
        self.assertEqual(mi.parse_macho_architectures(java_like)["format"], "unknown")
        with self.assertRaises(TypeError):
            mi.parse_macho_architectures("bytes expected")


class SignatureTests(unittest.TestCase):
    CODESIGN = (
        "Executable=/Applications/Demo.app/Contents/MacOS/Demo\n"
        "Identifier=com.example.demo\n"
        "Format=Mach-O universal (x86_64 arm64)\n"
        "TeamIdentifier=ABCDE12345\n"
        "Authority=Apple Development: Maria Silva (ABCDE12345)\n"
        "Signature=adhoc\n"
    )

    def test_codesign_output_keeps_team_but_hides_person_name(self):
        result = mi.parse_signature_report(self.CODESIGN)
        self.assertEqual(result["tool"], "codesign")
        self.assertEqual(result["identifier"], "com.example.demo")
        self.assertEqual(result["team_identifier"], "ABCDE12345")
        self.assertEqual(result["signature_format"], "Mach-O universal (x86_64 arm64)")
        self.assertEqual(result["authorities"][0]["role"], "Apple Development")
        self.assertEqual(result["authorities"][0]["display"], "Apple Development: " + mi.REDACTED + " (ABCDE12345)")
        self.assertNotIn("Maria", str(result))

    def test_spctl_output_and_copy_comparison(self):
        spctl = mi.parse_signature_report("/Applications/Demo.app: rejected\nsource=Unnotarized Developer ID", tool="spctl")
        self.assertEqual(spctl["assessment"]["status"], "rejected")
        self.assertEqual(spctl["format"], "spctl")
        other = self.CODESIGN.replace("ABCDE12345", "ZZZZZ99999").replace("Maria Silva", "Joao Souza")
        comparison = mi.compare_code_signatures(self.CODESIGN, other)
        self.assertEqual(comparison["verdict"], "different")
        self.assertIn("team_identifier", comparison["changed_fields"])
        self.assertIn("authorities", comparison["changed_fields"])
        self.assertEqual(mi.compare_code_signatures(self.CODESIGN, self.CODESIGN)["verdict"], "same")


class APFSTests(unittest.TestCase):
    def test_volume_roles_and_filevault_state(self):
        source = (
            "Container disk1\n"
            "    Volume disk1s1\n"
            "        Role: System\n"
            "        Mount Point: /\n"
            "    Volume disk1s5\n"
            "        Role: Data\n"
            "        FileVault: Yes (Locked)\n"
            "        Encrypted: Yes\n"
        )
        result = mi.parse_apfs_volumes(source)
        self.assertEqual(result["volume_count"], 2)
        self.assertEqual(result["containers"][0]["volumes"][0]["roles"], ["system"])
        data_volume = result["containers"][0]["volumes"][1]
        self.assertEqual(data_volume["roles"], ["data"])
        self.assertTrue(data_volume["filevault"]["locked"])
        self.assertTrue(data_volume["encrypted"])

    def test_json_volume_inventory(self):
        payload = {
            "Volumes": [
                {
                    "device": "disk3s1",
                    "roles": "System,Data",
                    "mountPoint": "/Users/Shared/Data",
                    "encrypted": False,
                    "fileVault": {"enabled": False, "locked": False},
                }
            ]
        }
        result = mi.parse_apfs_volumes(json.dumps(payload))
        volume = result["containers"][0]["volumes"][0]
        self.assertEqual(volume["roles"], ["system", "data"])
        self.assertEqual(volume["mount_point"], "/Users/Shared/Data")
        self.assertFalse(volume["filevault"]["enabled"])

    def test_snapshot_readability_comes_only_from_exported_flags(self):
        source = (
            "Snapshots for disk1s5:\n"
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE\n"
            "    Name: com.apple.TimeMachine.2025-02-03\n"
            "    XID: 123\n"
            "    Encrypted: Yes\n"
            "    Locked: No\n"
        )
        result = mi.parse_apfs_snapshots(source)
        snapshot = result["snapshots"][0]
        self.assertEqual(result["volume"], "disk1s5")
        self.assertEqual(snapshot["xid"], "123")
        self.assertIsNone(snapshot["readable"])
        self.assertTrue(snapshot["read_limitation"])
        locked = mi.parse_apfs_snapshots("UUID: AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE\nLocked: Yes\nEncrypted: Yes")
        self.assertFalse(locked["snapshots"][0]["readable"])
        plain = mi.parse_apfs_snapshots("UUID: AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE\nLocked: No\nEncrypted: No")
        self.assertTrue(plain["snapshots"][0]["readable"])
        self.assertIn("no snapshot was mounted", result["note"])


class BootTests(unittest.TestCase):
    def test_boot_indicators_are_labelled_evidence(self):
        source = "booting from /Volumes/External/System\nroot device: disk2s1\nno relevant line\n"
        result = mi.analyze_boot_indicators(source)
        self.assertEqual([item["label"] for item in result["indicators"]], ["boot_from", "root_device"])
        self.assertEqual(result["indicators"][0]["line"], 1)
        self.assertIsNone(result["conclusion"])
        self.assertEqual(result["by_label"]["boot_from"], 1)
        self.assertEqual(mi.analyze_boot_indicators("")["indicators"], [])


class MDMTests(unittest.TestCase):
    def test_user_fields_are_dropped_and_device_ids_masked(self):
        record = {
            "deviceId": "ABCD1234EFGH",
            "serialNumber": "C02ABC123XYZ",
            "model": "MacBookPro",
            "osVersion": "15.2",
            "userName": "alice@example.com",
            "userEmail": "alice@example.com",
            "password": "hunter2",
            "enrolled": True,
        }
        result = mi.parse_mdm_inventory([record])
        device = result["devices"][0]
        self.assertEqual(device["device_id"], "********EFGH")
        self.assertEqual(device["serial"], "********3XYZ")
        self.assertTrue(device["enrolled"])
        self.assertEqual(result["redacted_fields"], ["password", "userEmail", "userName"])
        self.assertNotIn("alice", str(result))
        self.assertNotIn("hunter2", str(result))


class FileSharingTests(unittest.TestCase):
    def test_two_states_are_compared(self):
        before = "SMB: On\nAFP: Off\nGuest: Off\nSharedFolders: /Users/Shared"
        after = "SMB: On\nAFP: On\nGuest: Off\nSharedFolders: /Users/Shared, /Volumes/Data/Share"
        result = mi.compare_file_sharing(before, after)
        self.assertEqual(result["changes"][0]["setting"], "afp")
        self.assertTrue(result["changes"][0]["after"])
        self.assertEqual(result["changes"][1]["setting"], "folder:/Volumes/Data/Share")
        self.assertIn("/Users/Shared", result["before"]["shared_folders"])
        self.assertEqual(mi.compare_file_sharing(before, before)["changes"], [])


class CUPTests(unittest.TestCase):
    def test_print_records_hide_users_and_count_pages(self):
        source = "printerA alice 12 [03/Feb/2025:10:11:12 +0000] 2\nprinterB bob 13 [03/Feb/2025:11:11:12 +0000] 1\n"
        result = mi.parse_cups_records(source)
        self.assertEqual(result["totals"], {"jobs": 2, "pages": 3})
        self.assertEqual(result["jobs"][0]["user"], mi.REDACTED)
        self.assertEqual(result["by_printer"], {"printerA": 1, "printerB": 1})
        self.assertNotIn("alice", str(result))


class CompletenessTests(unittest.TestCase):
    def test_not_observed_is_not_an_absence_conclusion(self):
        result = mi.artifact_completeness_profile(["unified_log", "fsevents", "tcc"], version="15")
        statuses = {item["artifact"]: item["status"] for item in result["by_artifact"]}
        self.assertEqual(statuses["unified_log"], "observed")
        self.assertEqual(statuses["quarantine"], "not_observed")
        self.assertEqual(set(result["missing"]), {"quarantine", "codesign", "apfs_snapshots", "rosetta"})
        self.assertIn("not an absence conclusion", result["note"])
        self.assertAlmostEqual(result["coverage"], 3 / 7, places=3)
        self.assertTrue(mi.artifact_completeness_profile([], version="99")["warnings"])


class FindingTests(unittest.TestCase):
    def test_evidence_backed_conclusions_and_absence_hypotheses(self):
        findings = [
            {"statement": "app launched", "evidence": ["log line"], "kind": "log"},
            {"statement": "no launch recorded", "kind": "absence"},
            "free text claim",
        ]
        result = mi.classify_findings(findings)
        self.assertEqual(result["conclusions"][0]["statement"], "app launched")
        self.assertEqual(len(result["hypotheses"]), 2)
        self.assertTrue(all(not item["evidence"] for item in result["hypotheses"]))
        self.assertIn("no log record", result["hypotheses"][0]["reason"])
        self.assertEqual(result["counts"], {"conclusions": 1, "hypotheses": 2})


class FixtureTests(unittest.TestCase):
    def test_manifest_describes_synthetic_fixtures(self):
        manifest = mi.fixture_manifest()
        self.assertEqual(set(manifest), {"plist", "fsevents", "unified_log"})
        for name, item in manifest.items():
            self.assertTrue(item["synthetic"])
            self.assertEqual(item["sha256"], hashlib.sha256(mi.synthetic_fixture(name)).hexdigest())
            self.assertEqual(item["size_bytes"], len(mi.synthetic_fixture(name)))
        self.assertTrue(mi.validate_synthetic_fixtures()["all_ok"])
        plistlib.loads(mi.synthetic_fixture("plist"))
        self.assertEqual(mi.synthetic_fixture("plist").decode().count("<date>"), 2)
        with self.assertRaises(KeyError):
            mi.synthetic_fixture("missing")


class CompatibilityTests(unittest.TestCase):
    def test_report_is_static_and_filterable(self):
        result = mi.parser_compatibility_report(
            versions=["11", "15", "99"], parsers=["rosetta", "unified_log", "bogus"]
        )
        self.assertEqual(result["parsers"], ["rosetta", "unified_log"])
        self.assertEqual(result["matrix"][0]["versions"]["11"]["status"], "supported")
        self.assertEqual(result["matrix"][0]["versions"]["15"]["status"], "supported")
        self.assertIn("undeclared", " ".join(result["warnings"]))
        self.assertIn("static declarations", result["note"])
        full = mi.parser_compatibility_report()
        self.assertIn("not_applicable", full["summary"])


class CrossCuttingTests(unittest.TestCase):
    def test_every_public_parser_accepts_empty_input(self):
        parsers = [
            lambda: mi.compare_firmware_inventories("", ""),
            lambda: mi.parse_xattr_export(""),
            lambda: mi.parse_nfsv4_acl(""),
            lambda: mi.parse_network_export(""),
            lambda: mi.parse_wifi_diagnostic(""),
            lambda: mi.parse_vpn_configs(""),
            lambda: mi.parse_browser_extensions(""),
            lambda: mi.parse_tcc_export(""),
            lambda: mi.compare_tcc_snapshots("", ""),
            lambda: mi.parse_login_items(""),
            lambda: mi.detect_rosetta_artifacts(""),
            lambda: mi.parse_signature_report(""),
            lambda: mi.compare_code_signatures("", ""),
            lambda: mi.parse_apfs_volumes(""),
            lambda: mi.parse_apfs_snapshots(""),
            lambda: mi.analyze_boot_indicators(""),
            lambda: mi.parse_mdm_inventory(""),
            lambda: mi.compare_file_sharing("", ""),
            lambda: mi.parse_cups_records(""),
            lambda: mi.artifact_completeness_profile([]),
            lambda: mi.classify_findings([]),
            lambda: mi.parser_compatibility_report([]),
        ]
        for parser in parsers:
            with self.subTest(parser=parser):
                self.assertIsInstance(parser(), dict)

    def test_inputs_are_not_mutated_and_output_is_deterministic(self):
        source = [{"service": "Camera", "client": "com.example.app", "auth_value": 2}]
        original = json.dumps(source)
        first = mi.parse_tcc_export(source)
        self.assertEqual(json.dumps(source), original)
        self.assertEqual(first, mi.parse_tcc_export(source))

    def test_module_is_offline_and_uses_only_stdlib(self):
        with open(mi.__file__, "r", encoding="utf-8") as handle:
            source = handle.read()
        for forbidden in ("import socket", "import subprocess", "import urllib", "requests", "socket.create_connection"):
            self.assertNotIn(forbidden, source)
        for name in ("plistlib", "json", "struct", "hashlib", "re"):
            self.assertIn(f"import {name}", source)

    def test_truncation_is_reported(self):
        source = "\n".join(
            f"kTCCServiceCamera|com.example.app{i}|2" for i in range(5)
        )
        result = mi.parse_tcc_export(source, max_items=2)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["entries"]), 2)

    def test_utc_plist_dates_are_not_shifted(self):
        data = mi.synthetic_fixture("plist")
        loaded = plistlib.loads(data)
        self.assertEqual(loaded["StartDate"], datetime(2025, 2, 3, 10, 11, 12))


if __name__ == "__main__":
    unittest.main()
