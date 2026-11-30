"""W10 gap audit regressions for G-0226 -- G-0250 (W3-05B block).

The original W3-05B suite exercised the parsers but did not assert the five
verification dimensions required by the W10 audit: per-ID documentation,
offline/stdlib boundary, no duplicate implementation of neighbouring macOS
blocks, a verifiable non-goal for every implemented ID, and the six concrete
defects found by the audit. All fixtures are synthetic and built in memory.

Regression targets:
* G-0231 -- BSSIDs must be masked in structured exports and Known Networks;
* G-0232 -- dotted/suffixed key and certificate names must not leak secrets;
* G-0234 -- textual TCC authorization values must be preserved;
* G-0236 -- an explicit ``enabled`` must not be overwritten by ``disabled``;
* G-0244 -- nested user fields and raw device ids must not be emitted;
* G-0250 -- undeclared versions must warn but stay out of the matrix.
"""

import ast
import pathlib
import struct
import unittest

from garbage_intel import macos_forensics_extra, macos_inventory as mi

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "garbage_intel" / "macos_inventory.py").read_text(encoding="utf-8")
W3_DOC = (ROOT / "docs" / "W3_05B.md").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_05B.md"

IDS = [f"G-{number:04d}" for number in range(226, 251)]


def apple_double(payload: bytes = b"PAYLOAD!") -> bytes:
    return (
        b"\x00\x05\x16\x07"
        + struct.pack(">I", 0x00020000)
        + b"\x00" * 16
        + struct.pack(">H", 1)
        + struct.pack(">III", 2, 26, len(payload))
        + payload
    )


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_are_documented(self):
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)

    def test_audit_document_covers_all_ids(self):
        self.assertTrue(AUDIT_DOC.is_file())
        text = AUDIT_DOC.read_text(encoding="utf-8")
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, text)


class NoDuplicateModuleTests(unittest.TestCase):
    def test_g0238_does_not_duplicate_embedded_scan(self):
        self.assertIn("parse_macho_architectures", mi.__all__)
        embedded = (ROOT / "garbage_intel" / "modules" / "embedded_scan.py").read_text(encoding="utf-8")
        self.assertNotIn("parse_macho_architectures", embedded)

    def test_no_function_overlap_with_the_adjacent_macos_block(self):
        ours = {name for name in mi.__all__ if name[:1].islower()}
        theirs = {name for name in macos_forensics_extra.__all__ if name[:1].islower()}
        self.assertFalse(ours & theirs)
        self.assertEqual(len(IDS), 25)


class OfflineBoundaryTests(unittest.TestCase):
    def test_imports_are_standard_library_only(self):
        allowed = {
            "__future__", "hashlib", "json", "plistlib", "re", "struct",
            "collections.abc", "datetime", "typing",
        }
        tree = ast.parse(SOURCE)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertTrue(imported)
        self.assertLessEqual(imported, allowed)

    def test_no_files_network_or_processes(self):
        forbidden_calls = {"open", "urlopen", "system", "popen", "Popen", "run", "check_output"}
        forbidden_names = {"socket", "subprocess", "urllib", "requests", "shutil", "pathlib", "os"}
        tree = ast.parse(SOURCE)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                function = node.func
                name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
                self.assertNotIn(name, forbidden_calls, f"forbidden call at line {node.lineno}")
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, forbidden_names, f"forbidden name at line {node.lineno}")


class NonGoalByIDTests(unittest.TestCase):
    def test_each_id_has_a_verifiable_non_goal(self):
        codesign = (
            "Identifier=com.example.demo\n"
            "Authority=Apple Development: Maria Silva (ABCDE12345)\n"
        )
        expectations = {
            "G-0226": (
                mi.compare_firmware_inventories("Boot ROM Version: 1.2\n", "Boot ROM Version: 1.3\n"),
                lambda r: r["before"] == {"Boot ROM Version": "1.2"},
            ),
            "G-0227": (
                mi.parse_appledouble(apple_double()),
                lambda r: "PAYLOAD" not in str(r) and r["entries"][0]["name"] == "resource_fork",
            ),
            "G-0228": (
                mi.parse_xattr_export("/Users/alice/f\tcom.example.key\ts3cr3t"),
                lambda r: "/Users/alice" not in str(r) and "s3cr3t" not in str(r),
            ),
            "G-0229": (
                mi.parse_nfsv4_acl("0: user:alice@example.com allow read"),
                lambda r: "alice" not in str(r) and r["aces"][0]["principal"] == "user:" + mi.REDACTED,
            ),
            "G-0230": (
                mi.parse_network_export("en0: flags=1\n"),
                lambda r: r["connections_initiated"] == 0 and "no socket" in r["note"],
            ),
            "G-0231": (
                mi.parse_wifi_diagnostic(
                    "SSID: alice@example.com\nBSSID: aa:bb:cc:11:22:33\nKnown Networks:\n- Guest\n"
                ),
                lambda r: "alice@" not in str(r)
                and r["report"]["bssid_masked"].endswith("**:**:**")
                and "no activity is inferred" in r["note"],
            ),
            "G-0232": (
                mi.parse_vpn_configs("[Corp]\npassword=hunter2\ncom.example.key=s3cr3t\n"),
                lambda r: "hunter2" not in str(r) and "s3cr3t" not in str(r),
            ),
            "G-0233": (
                mi.parse_browser_extensions("Chrome\talice@example.com\tabc\n"),
                lambda r: "alice@" not in str(r) and r["extensions"][0]["profile"] != "alice@example.com",
            ),
            "G-0234": (
                mi.parse_tcc_export("Camera|com.example.app|2"),
                lambda r: "no activity is inferred" in r["note"] and r["entries"][0]["auth_label"] == "allowed",
            ),
            "G-0235": (
                mi.compare_tcc_snapshots("Camera|com.app|0\n", "Camera|com.app|2\n"),
                lambda r: (r["changed"][0]["before"], r["changed"][0]["after"]) == ("denied", "allowed"),
            ),
            "G-0236": (
                mi.parse_login_items("Launch Agent: x = /Users/alice/a.plist\n"),
                lambda r: "/Users/alice" not in str(r),
            ),
            "G-0237": (
                mi.detect_rosetta_artifacts([{"name": "Rosetta 2"}]),
                lambda r: "execution is not inferred" in r["note"],
            ),
            "G-0238": (
                mi.parse_macho_architectures(struct.pack(">II", 0xCAFEBABE, 500) + b"\x00" * 20),
                lambda r: r["format"] == "unknown" and any("ambiguous" in w for w in r["warnings"]),
            ),
            "G-0239": (
                mi.compare_code_signatures(codesign, codesign),
                lambda r: "Maria" not in str(r) and r["verdict"] == "same",
            ),
            "G-0240": (
                mi.parse_signature_report(codesign),
                lambda r: "authority names are redacted" in r["note"] and "Maria" not in str(r),
            ),
            "G-0241": (
                mi.parse_apfs_volumes("Volume disk1s1\n Mount Point: /Users/alice/Data\n"),
                lambda r: "/Users/alice" not in str(r),
            ),
            "G-0242": (
                mi.parse_apfs_snapshots(""),
                lambda r: "no snapshot was mounted" in r["note"],
            ),
            "G-0243": (
                mi.analyze_boot_indicators("booting from /Volumes/External\n"),
                lambda r: r["conclusion"] is None and bool(r["indicators"]),
            ),
            "G-0244": (
                mi.parse_mdm_inventory(
                    [{"deviceId": "ABCD1234EFGH", "serialNumber": "C02ABC123XYZ",
                      "userName": "alice", "details": {"email": "a@b.com"}}]
                ),
                lambda r: not any(value in str(r) for value in
                                  ("alice", "a@b.com", "ABCD1234EFGH", "C02ABC123XYZ")),
            ),
            "G-0245": (
                mi.compare_file_sharing("SharedFolders: /Users/alice/Share\n", ""),
                lambda r: "/Users/alice" not in str(r),
            ),
            "G-0246": (
                mi.parse_cups_records("printerA alice 12 [03/Feb/2025:10:11:12 +0000] 2\n"),
                lambda r: r["jobs"][0]["user"] == mi.REDACTED and "alice" not in str(r),
            ),
            "G-0247": (
                mi.artifact_completeness_profile([], version="15"),
                lambda r: "not an absence conclusion" in r["note"],
            ),
            "G-0248": (
                mi.classify_findings([{"statement": "x", "kind": "absence", "evidence": ["log"]}]),
                lambda r: not r["conclusions"] and "absence of a log" in r["note"],
            ),
            "G-0249": (
                mi.fixture_manifest(),
                lambda r: all(item["synthetic"] is True for item in r.values()),
            ),
            "G-0250": (
                mi.parser_compatibility_report(),
                lambda r: "no OS detection" in r["note"],
            ),
        }
        self.assertEqual(set(expectations), set(IDS))
        for identifier, (result, predicate) in expectations.items():
            with self.subTest(identifier=identifier):
                self.assertIsInstance(result, dict)
                self.assertTrue(predicate(result))


class GapRegressionTests(unittest.TestCase):
    def test_g0231_bssids_are_masked_everywhere(self):
        structured = mi.parse_wifi_diagnostic([{"label": "BSSID", "value": "aa:bb:cc:11:22:33"}])
        self.assertEqual(structured["report"]["bssid_masked"], "aa:bb:cc:**:**:**")
        known = mi.parse_wifi_diagnostic("Known Networks:\n- Guest (aa:bb:cc:11:22:33)\n")
        self.assertEqual(known["networks"][0]["ssid"], "Guest (aa:bb:cc:**:**:**)")
        self.assertNotIn("11:22:33", str(known))

    def test_g0232_dotted_and_suffixed_secret_keys_are_redacted(self):
        source = (
            "[Corp]\ntype=IKEv2\ncom.example.key=s3cr3t\n"
            "authkey=topsecret\nserverCertificate=certpem\n"
        )
        result = mi.parse_vpn_configs(source)
        config = result["configs"][0]
        self.assertEqual(config["fields"]["com.example.key"], mi.REDACTED)
        self.assertEqual(config["fields"]["authkey"], mi.REDACTED)
        self.assertEqual(config["fields"]["serverCertificate"], mi.REDACTED)
        self.assertEqual(result["secret_count"], 3)
        self.assertNotIn("s3cr3t", str(result))
        nested = mi.parse_vpn_configs([{"auth": {"apiKey": "abc", "caCert": "def"}}])
        self.assertEqual(nested["configs"][0]["fields"]["auth"]["apiKey"], mi.REDACTED)
        self.assertEqual(nested["configs"][0]["fields"]["auth"]["caCert"], mi.REDACTED)

    def test_g0234_textual_authorization_values_are_preserved(self):
        result = mi.parse_tcc_export("Camera|com.example.app|allowed\nPhotos|com.example.app|2\n")
        self.assertEqual(result["entries"][0]["auth_value"], "allowed")
        self.assertEqual(result["entries"][0]["auth_label"], "allowed")
        self.assertEqual(result["entries"][1]["auth_value"], 2)

    def test_g0236_explicit_enabled_wins_over_disabled(self):
        items = mi.parse_login_items(
            [
                {"label": "A", "enabled": False, "disabled": False},
                {"label": "B", "disabled": True},
                {"label": "C", "enabled": True},
            ]
        )["items"]
        self.assertEqual([item["enabled"] for item in items], [False, False, True])

    def test_g0244_nested_identities_and_raw_device_ids_are_not_emitted(self):
        record = {
            "deviceId": "ABCD1234EFGH",
            "serialNumber": "C02ABC123XYZ",
            "model": "MacBookPro",
            "details": {"userName": "alice", "email": "alice@example.com", "model": "Mac"},
            "checkins": [{"manager": "bob", "osVersion": "15.2"}],
        }
        result = mi.parse_mdm_inventory([record])
        self.assertEqual(result["devices"][0]["device_id"], "********EFGH")
        self.assertEqual(result["devices"][0]["serial"], "********3XYZ")
        for secret in ("alice", "bob", "alice@example.com", "ABCD1234EFGH", "C02ABC123XYZ"):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, str(result))
        self.assertIn("userName", result["redacted_fields"])
        self.assertIn("email", result["redacted_fields"])
        self.assertIn("manager", result["redacted_fields"])

    def test_g0250_undeclared_versions_warn_but_stay_out_of_matrix(self):
        result = mi.parser_compatibility_report(
            versions=["11", "99"], parsers=["rosetta", "bogus"]
        )
        self.assertEqual(result["versions"], ["11"])
        self.assertEqual(result["parsers"], ["rosetta"])
        self.assertEqual(list(result["matrix"][0]["versions"]), ["11"])
        self.assertIn("undeclared macOS version '99'", result["warnings"])
        self.assertIn("undeclared parser 'bogus'", result["warnings"])


if __name__ == "__main__":
    unittest.main()
