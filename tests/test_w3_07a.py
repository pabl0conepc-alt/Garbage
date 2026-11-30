"""Synthetic regression tests for G-0304..G-0325 (wave 3, worktree w3-07a).

All fixtures are generated in temporary directories.  They contain invented
package names, build fingerprints and hashes only -- no device dumps, no
personal data and no network access.
"""

import hashlib
import io
import json
import plistlib
import sqlite3
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path
from zipfile import ZipFile

from garbage_intel.errors import ValidationError
from garbage_intel.mobile_diagnostics import (
    assess_bootloader_state,
    audit_certificate_inventory,
    audit_dangerous_permissions,
    catalog_backup_domains,
    check_manifest_db,
    compare_apk_manifests,
    compare_permission_snapshots,
    find_encrypted_backup_items,
    group_crashes,
    group_split_apks,
    index_sysdiagnose,
    inspect_android_backup,
    inspect_local_ios_backup,
    inspect_ota_package,
    parse_android_crash_report,
    parse_android_manifest,
    parse_android_update_log,
    parse_ios_analytics,
    parse_security_log,
    parse_work_profile,
    validate_android_backup,
    verify_ota_manifest,
)

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" android:versionCode="42" android:versionName="1.2.3">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <application android:debuggable="false" android:allowBackup="true"
      android:networkSecurityConfig="@xml/net_config">
    <activity android:name="com.example.app.MainActivity"/>
    <service android:name="com.example.app.SyncService"/>
  </application>
</manifest>
"""


def tar_bytes(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class ManifestTests(unittest.TestCase):
    def test_static_xml_manifest(self):
        result = parse_android_manifest(MANIFEST)
        self.assertEqual(result["format"], "xml")
        self.assertTrue(result["supported"])
        self.assertEqual(result["package"], "com.example.app")
        self.assertEqual(result["version_code"], 42)
        self.assertEqual(result["version_name"], "1.2.3")
        self.assertEqual(result["sdk"], {"min": 24, "target": 34, "compile": None})
        self.assertIn("android.permission.CAMERA", result["permissions"])
        self.assertEqual(result["components"]["activity"], ["com.example.app.MainActivity"])
        self.assertFalse(result["application"]["debuggable"])
        self.assertTrue(result["application"]["allow_backup"])
        self.assertEqual(result["application"]["network_security_config"], "@xml/net_config")
        self.assertFalse(result["truncated"])

    def test_manifest_from_apk_and_binary_axml_is_unsupported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            apk = root / "base.apk"
            with ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", MANIFEST)
                archive.writestr("classes.dex", b"synthetic")
            result = parse_android_manifest(apk)
            self.assertEqual(result["format"], "apk")
            self.assertEqual(result["package"], "com.example.app")
            binary = parse_android_manifest(b"\x03\x00\x08\x00" + b"\x00" * 32)
            self.assertEqual(binary["format"], "binary_axml")
            self.assertFalse(binary["supported"])
            self.assertIsNone(binary["package"])
            self.assertEqual(parse_android_manifest(apk)["package"], result["package"])
            self.assertEqual(sorted(item.name for item in root.iterdir()), ["base.apk"])

    def test_doctype_and_invalid_xml_rejected(self):
        with self.assertRaises(ValidationError):
            parse_android_manifest('<!DOCTYPE m [<!ENTITY x "y">]><manifest package="com.example.app"/>')
        with self.assertRaises(ValidationError):
            parse_android_manifest("<manifest>")
        with self.assertRaises(ValidationError):
            parse_android_manifest(123)

    def test_compare_manifests_with_owner_reference(self):
        parsed = parse_android_manifest(MANIFEST)
        reference = {
            "com.example.app": {
                "version_code": 42,
                "version_name": "1.2.3",
                "min_sdk": 24,
                "permissions": ["android.permission.INTERNET", "android.permission.CAMERA"],
            }
        }
        good = compare_apk_manifests([parsed], reference)
        self.assertEqual(good["matches"], ["com.example.app"])
        self.assertEqual(good["mismatches"], [])
        reference["com.example.app"]["version_code"] = 43
        bad = compare_apk_manifests(parsed, reference)
        self.assertEqual(bad["mismatches"][0]["differences"][0]["field"], "version_code")
        self.assertEqual(bad["compared"], 1)
        self.assertEqual(compare_apk_manifests([parsed], {"com.other.app": {}})["missing_manifests"],
                         ["com.other.app"])
        with_sdk_none = compare_apk_manifests([parsed], {"com.example.app": {"sdk": None, "min_sdk": 24}})
        self.assertEqual(with_sdk_none["matches"], ["com.example.app"])


class PermissionTests(unittest.TestCase):
    def test_dangerous_permissions_declared_vs_granted(self):
        declared = {
            "package": "com.example.app",
            "permissions": [
                "android.permission.CAMERA",
                "android.permission.INTERNET",
                "android.permission.ACCESS_FINE_LOCATION",
            ],
        }
        granted = {"package": "com.example.app", "permissions": ["android.permission.CAMERA"]}
        result = audit_dangerous_permissions(declared, granted)
        item = result["packages"][0]
        self.assertEqual(item["dangerous_declared"],
                         ["android.permission.ACCESS_FINE_LOCATION", "android.permission.CAMERA"])
        self.assertEqual(item["dangerous_granted"], ["android.permission.CAMERA"])
        self.assertEqual(item["declared_not_granted"], ["android.permission.ACCESS_FINE_LOCATION"])
        self.assertTrue(item["grant_state_known"])
        self.assertEqual(result["dangerous_declared_count"], 2)

    def test_dangerous_permissions_without_grant_state(self):
        result = audit_dangerous_permissions("android.permission.CAMERA android.permission.SEND_SMS")
        self.assertFalse(result["packages"][0]["grant_state_known"])
        self.assertEqual(result["dangerous_declared_count"], 2)

    def test_compare_permission_snapshots(self):
        before = """package:com.example.app versionCode:1
    requested permissions:
      android.permission.CAMERA
      android.permission.INTERNET
package:com.other.app
"""
        after = """package:com.example.app versionCode:2
    requested permissions:
      android.permission.CAMERA
      android.permission.POST_NOTIFICATIONS
package:com.new.app
"""
        result = compare_permission_snapshots(before, after)
        self.assertEqual(result["packages_added"], ["com.new.app"])
        self.assertEqual(result["packages_removed"], ["com.other.app"])
        change = next(item for item in result["changes"] if item["package"] == "com.example.app")
        self.assertEqual(change["added"], ["android.permission.POST_NOTIFICATIONS"])
        self.assertEqual(change["removed"], ["android.permission.INTERNET"])


class SplitApkTests(unittest.TestCase):
    def test_group_by_package_and_split_names(self):
        manifest = parse_android_manifest(MANIFEST)
        entries = [
            {"name": "base.apk", "manifest": manifest, "size": 100},
            {"name": "split_config.arm64_v8a.apk", "package": "com.example.app", "size": 30},
            {"name": "split_feature_extra.apk", "package": "com.example.app", "size": 20},
            {"name": "no_package.apk"},
            {"name": "../escape.apk", "package": "com.example.app"},
        ]
        result = group_split_apks(entries)
        self.assertEqual(result["group_count"], 1)
        group = result["groups"][0]
        self.assertEqual(group["base"], "base.apk")
        self.assertEqual(group["split_count"], 2)
        self.assertEqual(group["splits"][0]["split_name"], "config.arm64_v8a")
        self.assertEqual(result["unclassified"][0]["name"], "no_package.apk")
        self.assertEqual(result["rejected"][0]["reason"], "invalid file name")
        self.assertEqual(result["split_groups"], 1)


class AndroidBackupTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.tar = tar_bytes(
            [
                ("apps/com.example.app/db/file.db", b"synthetic"),
                ("apps/com.example.app/shared_prefs/settings.xml", b"synthetic"),
                ("shared/other.log", b"synthetic"),
            ]
        )

    def backup(self, name, header, payload):
        path = self.root / name
        path.write_bytes(header + payload)
        return path

    def test_uncompressed_backup_integrity_and_index(self):
        path = self.backup("backup.ab", b"ANDROID BACKUP\n1\n0\n0\n", self.tar)
        before = sorted(item.name for item in self.root.iterdir())
        result = validate_android_backup(path)
        self.assertEqual(result["format"], "android_ab")
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["integrity"], "ok")
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["file_count"], 3)
        self.assertEqual(result["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertFalse(any("file.db" in str(value) for value in result.values()))
        index = inspect_android_backup(path)
        self.assertEqual(index["entries_by_area"], {"apps": 2, "shared": 1})
        self.assertEqual(index["entries_by_type"], {"db": 1, "log": 1, "xml": 1})
        self.assertFalse(index["unexamined"])
        self.assertEqual(sorted(item.name for item in self.root.iterdir()), before)

    def test_compressed_backup(self):
        path = self.backup("compressed.ab", b"ANDROID BACKUP\n2\n1\n0\n", zlib.compress(self.tar))
        result = validate_android_backup(path)
        self.assertTrue(result["compressed"])
        self.assertEqual(result["integrity"], "ok")
        self.assertEqual(result["entry_count"], 3)

    def test_encrypted_backup_is_not_examined(self):
        path = self.backup("encrypted.ab", b"ANDROID BACKUP\n3\n0\n1\n", b"\x00" * 64)
        result = validate_android_backup(path)
        self.assertTrue(result["encrypted"])
        self.assertEqual(result["integrity"], "encrypted_not_checked")
        self.assertEqual(result["entry_count"], 0)
        index = inspect_android_backup(path)
        self.assertTrue(index["unexamined"])
        self.assertEqual(index["entries_by_area"], {})

    def test_plain_tar_and_bad_header(self):
        path = self.root / "plain.tar"
        path.write_bytes(self.tar)
        self.assertEqual(validate_android_backup(path)["format"], "tar")
        bad = self.backup("bad.ab", b"NOT A BACKUP\n", b"x")
        self.assertFalse(validate_android_backup(bad)["header_valid"])
        with self.assertRaises(ValidationError):
            validate_android_backup(self.root / "missing.ab")


class AndroidLogTests(unittest.TestCase):
    def test_update_log(self):
        text = """01-02 03:04:05.678 I UpdateEngine: [INFO] Checking for update
01-02 03:05:00.000 I UpdateEngine: payload version=14 slot=b
01-02 03:06:00.000 I UpdateEngine: Update successfully applied, waiting to reboot
01-02 03:06:01.000 I other: user email owner@example.com
"""
        result = parse_android_update_log(text)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["slots"], ["b"])
        self.assertIn("14", result["versions"])
        self.assertEqual(result["event_count"], 3)
        self.assertNotIn("owner@example.com", str(result))

    def test_anr_and_tombstone(self):
        anr = """Cmd line: com.example.app
Reason: Input dispatching timed out
Build fingerprint: 'Google/Pixel/pixel:14/ABC/123:user/release-keys'
versionName=1.2.3
"""
        result = parse_android_crash_report(anr)
        self.assertEqual(result["kind"], "anr")
        self.assertEqual(result["process"], "com.example.app")
        self.assertEqual(result["app_version"], "1.2.3")
        self.assertIn("Input dispatching", result["reason"])

        tomb = """*** *** *** Tombstone *** *** ***
Cmd line: com.example.other
signal 11 (SIGSEGV), code 1
Cause: null pointer dereference
backtrace:
  #00 pc 00012345  /system/lib/libc.so (strlen+8)
"""
        tomb_result = parse_android_crash_report(tomb)
        self.assertEqual(tomb_result["kind"], "tombstone")
        self.assertEqual(tomb_result["frames"], ["libc.so"])
        self.assertIn("SIGSEGV", tomb_result["reason"])

    def test_crash_fingerprint_from_text_is_used_for_grouping(self):
        # Regression: a duplicate module-level regex name used to shadow the
        # crash fingerprint pattern, so text reports were always "unknown".
        report = (
            "Cmd line: com.example.app\n"
            "Reason: Input dispatching timed out\n"
            "Build fingerprint: 'Google/Pixel/pixel:14/ABC/123:user/release-keys'\n"
            "versionName=1.2.3\n"
        )
        parsed = parse_android_crash_report(report)
        fingerprint = "Google/Pixel/pixel:14/ABC/123:user/release-keys"
        self.assertEqual(parsed["fingerprint"], fingerprint)
        later_version = report.replace("versionName=1.2.3", "versionName=2.0")
        grouped = group_crashes([report, report, later_version])
        self.assertEqual(grouped["report_count"], 3)
        self.assertEqual(grouped["group_count"], 2)
        self.assertEqual(grouped["groups"][0]["fingerprint"], fingerprint)
        self.assertEqual(grouped["groups"][0]["app_version"], "1.2.3")
        self.assertEqual(grouped["groups"][0]["count"], 2)
        other_build = group_crashes([report, report.replace("ABC/123", "DEF/456")])
        self.assertEqual(other_build["group_count"], 2)

    def test_group_crashes_by_fingerprint_and_version(self):
        reports = [
            {"kind": "anr", "fingerprint": "build-A", "app_version": "1.0", "reason": "timeout"},
            {"kind": "tombstone", "fingerprint": "build-A", "app_version": "1.0", "reason": "SIGSEGV"},
            {"kind": "anr", "fingerprint": "build-B", "app_version": "1.0", "reason": "timeout"},
            "Cmd line: com.example.app\nReason: Input dispatching timed out\nBuild fingerprint: 'build-A'\nversionName=2.0",
        ]
        result = group_crashes(reports)
        self.assertEqual(result["report_count"], 4)
        self.assertEqual(result["group_count"], 3)
        top = result["groups"][0]
        self.assertEqual(top["fingerprint"], "build-A")
        self.assertEqual(top["app_version"], "1.0")
        self.assertEqual(top["count"], 2)

    def test_security_log_whitelist_and_scrub(self):
        text = """01-02 03:04:05.678 1000 100 100 auditd: avc: denied { read } for owner@example.com
01-02 03:04:06.000 1000 100 100 LocationManager: last location -23.561346, -46.656083
01-02 03:04:07.000 1000 100 100 PackageManager: install com.example.app
"""
        result = parse_security_log(text)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["event_counts"]["denied"], 1)
        self.assertEqual(result["skipped_tags"], {"LocationManager": 1})
        self.assertEqual(result["redacted_count"], 1)
        self.assertNotIn("owner@example.com", str(result))
        self.assertNotIn("-23.561346", str(result))


class PolicyTests(unittest.TestCase):
    def test_certificate_inventory_ignores_private_keys(self):
        text = """Alias name: owner name
Owner: CN=Joao Silva
Valid from: Tue Sep 12 00:00:00 GMT 2028
Signature algorithm name: SHA256withRSA
SHA256: AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99
-----BEGIN CERTIFICATE-----
MIIBSynthetic
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIIPrivateSynthetic
-----END PRIVATE KEY-----
"""
        result = audit_certificate_inventory(text)
        self.assertEqual(result["certificate_blocks"], 1)
        self.assertEqual(result["private_key_blocks_ignored"], 1)
        self.assertEqual(result["algorithms"], {"SHA256withRSA": 1})
        self.assertEqual(result["fingerprints"], ["AABBCCDDEEFF00112233445566778899"])
        self.assertNotIn("Joao", str(result))

    def test_work_profile_policies(self):
        text = """userId=10
deviceOwnerComponent=com.example.admin/.DeviceAdmin
passwordLength=8
requireEncryption=true
disallowInstall=true
ownerName=Joao Silva
randomDescription=some free text
"""
        result = parse_work_profile(text)
        self.assertEqual(result["profile_count"], 1)
        self.assertEqual(result["policies"]["passwordlength"], "8")
        self.assertEqual(result["policies"]["requireencryption"], "true")
        self.assertEqual(result["policies"]["deviceownercomponent"], "com.example.admin/.DeviceAdmin")
        self.assertNotIn("Joao", str(result))
        single_word_owner = parse_work_profile("deviceOwnerComponent=com.example.admin/.Admin\nprofileOwner=Joao")
        self.assertNotIn("Joao", str(single_word_owner))
        self.assertEqual(single_word_owner["policies"]["deviceownercomponent"],
                         "com.example.admin/.Admin")
        self.assertGreater(result["ignored_keys"], 0)

    def test_bootloader_indicators(self):
        locked = assess_bootloader_state("ro.boot.verifiedbootstate=green\nflashing locked: yes")
        self.assertEqual(locked["state"], "locked")
        unlocked = assess_bootloader_state("verifiedbootstate=orange\nbootloader unlocked")
        self.assertEqual(unlocked["state"], "unlocked")
        self.assertEqual(assess_bootloader_state("model=Pixel 8")["state"], "unknown")
        combined = assess_bootloader_state("verifiedbootstate=green flashing locked: no")
        self.assertEqual(combined["state"], "conflicting")


class OtaTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.payload = b"synthetic firmware payload"
        self.package = self.root / "ota.zip"
        with ZipFile(self.package, "w") as archive:
            archive.writestr("META-INF/com/android/metadata",
                             "ota-type=AB\npost-build=Google/Pixel/pixel:14/ABC/123:user/release-keys\n")
            archive.writestr("payload.bin", self.payload)
            archive.writestr("payload_properties.txt", "FILE_HASH=abc\n")
            archive.writestr("../escape.bin", b"bad")

    def test_inspect_ota_package(self):
        result = inspect_ota_package(self.package)
        self.assertEqual(result["sha256"], hashlib.sha256(self.package.read_bytes()).hexdigest())
        self.assertEqual(result["metadata"]["ota-type"], "AB")
        self.assertEqual(result["payload"]["name"], "payload.bin")
        self.assertEqual(result["rejected"][0]["reason"], "unsafe path")
        self.assertFalse(result["truncated"])

    def test_verify_manifest(self):
        checksum = hashlib.sha256(self.payload).hexdigest()
        (self.root / "payload.bin").write_bytes(self.payload)
        (self.root / "payload_properties.txt").write_bytes(b"different local file")
        manifest = json.dumps({"payload.bin": checksum, "payload_properties.txt": "0" * 64,
                               "../escape.bin": "0" * 64})
        result = verify_ota_manifest(self.package, manifest, self.root)
        self.assertEqual(result["matched"], ["payload.bin"])
        self.assertEqual(result["mismatched"], ["payload_properties.txt"])
        self.assertEqual(result["invalid_entries"], 1)
        self.assertFalse(result["all_match"])
        good = verify_ota_manifest(self.package, {"payload.bin": checksum}, self.root)
        self.assertTrue(good["all_match"])


class SysdiagnoseAndIosTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_sysdiagnose_index(self):
        archive_path = self.root / "sysdiagnose.tar.gz"
        with tarfile.open(archive_path, "w:gz") as archive:
            for name, data in (("sysdiag/network/log.txt", b"synthetic"),
                               ("sysdiag/power/battery.plist", b"synthetic"),
                               ("../escape.txt", b"bad")):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        result = index_sysdiagnose(archive_path)
        self.assertEqual(result["group_count"], 2)
        self.assertEqual([group["subsystem"] for group in result["groups"]], ["network", "power"])
        self.assertEqual(result["rejected_entries"], 1)
        self.assertFalse(any("log.txt" in str(item) for item in result["groups"]))

    def test_ios_analytics_privacy(self):
        text = "\n".join(
            [
                json.dumps({"bug_type": "309", "app_name": "com.example.app", "app_version": "1.0",
                            "os_version": "17.4", "exception": {"type": "SIGABRT", "signal": 6},
                            "userGuid": "secret-guid", "location": {"latitude": -23.5}}),
                json.dumps({"bug_type": "210", "name": "Joao", "incident_id": "abc-123"}),
                "not json",
            ]
        )
        result = parse_ios_analytics(text)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["parse_errors"], 1)
        self.assertEqual(result["events"][0]["exception_type"], "SIGABRT")
        self.assertEqual(result["events"][0]["app_name"], "com.example.app")
        self.assertGreater(result["ignored_fields"], 0)
        self.assertNotIn("secret-guid", str(result))
        self.assertNotIn("Joao", str(result))
        self.assertEqual(result["event_types"], {"210": 1, "309": 1})

    def _backup_dir(self, directory, *, missing_files_table=False):
        root = Path(directory)
        root.mkdir(parents=True, exist_ok=True)
        with open(root / "Info.plist", "wb") as handle:
            plistlib.dump({"Version": 2, "ProductVersion": "17.4.1", "ProductType": "iPhone15,2"}, handle)
        with open(root / "Status.plist", "wb") as handle:
            plistlib.dump({"IsEncrypted": False, "BackupState": "final"}, handle)
        with open(root / "Manifest.plist", "wb") as handle:
            plistlib.dump({"BackupKeyBag": b"synthetic", "ProductVersion": "17.4.1"}, handle)
        connection = sqlite3.connect(root / "Manifest.db")
        if not missing_files_table:
            connection.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)")
            connection.executemany(
                "INSERT INTO Files VALUES (?, ?, ?, ?)",
                [
                    ("f1", "AppDomain-com.example.app", "private/name.txt", 2),
                    ("f2", "AppDomain-com.example.app", "other.txt", 0),
                    ("f3", "HomeDomain", "settings.plist", 0),
                ],
            )
        connection.execute("CREATE TABLE Domains (domain TEXT, domainDescription TEXT)")
        connection.execute("INSERT INTO Domains VALUES (?, ?)", ("AppDomain-com.example.app", ""))
        connection.execute("INSERT INTO Domains VALUES (?, ?)", ("HomeDomain", ""))
        connection.commit()
        connection.close()
        return root

    def test_local_backup_metadata(self):
        root = self._backup_dir(self.root / "backup")
        before = sorted(item.name for item in root.iterdir())
        result = inspect_local_ios_backup(root)
        self.assertEqual(result["format"], "ios_local_backup")
        self.assertEqual(result["version"], 2)
        self.assertEqual(result["os_version"], "17.4.1")
        self.assertEqual(result["device_model"], "iPhone15,2")
        self.assertEqual(result["files"], 3)
        self.assertEqual(result["domains"], 2)
        self.assertEqual(result["encrypted_items"], 1)
        self.assertTrue(result["unexamined"])
        self.assertTrue(result["keybag_present"])
        self.assertNotIn("private/name.txt", str(result))
        self.assertEqual(sorted(item.name for item in root.iterdir()), before)

    def test_manifest_db_integrity_encrypted_items_and_domains(self):
        root = self._backup_dir(self.root / "backup")
        check = check_manifest_db(root)
        self.assertEqual(check["integrity"], "ok")
        self.assertEqual(check["schema"]["Files"]["rows"], 3)
        encrypted = find_encrypted_backup_items(root)
        self.assertEqual(encrypted["encrypted_count"], 1)
        self.assertEqual(encrypted["by_domain"]["AppDomain-com.example.app"],
                         {"files": 2, "encrypted": 1})
        catalog = catalog_backup_domains(root)
        self.assertEqual(catalog["domain_count"], 2)
        self.assertEqual(catalog["total_files"], 3)
        self.assertEqual(catalog["domains"][0]["domain"], "AppDomain-com.example.app")
        self.assertNotIn("private/name.txt", str(catalog))

    def test_manifest_db_missing_table_is_reported(self):
        root = self._backup_dir(self.root / "broken", missing_files_table=True)
        result = check_manifest_db(root)
        self.assertEqual(result["integrity"], "failed")
        self.assertTrue(any("Files" in issue for issue in result["issues"]))

    def test_malformed_manifest_db_degrades_without_raw_sqlite_error(self):
        # A Manifest.db without the Files table must not leak a raw
        # sqlite3.OperationalError through G-0322, G-0323 or G-0325.
        root = self.root / "broken-manifest"
        root.mkdir(parents=True)
        connection = sqlite3.connect(root / "Manifest.db")
        connection.execute("CREATE TABLE Domains (domain TEXT)")
        connection.commit()
        connection.close()
        inspected = inspect_local_ios_backup(root)
        self.assertEqual(inspected["files"], 0)
        self.assertTrue(any("Files" in warning for warning in inspected["warnings"]))
        self.assertEqual(find_encrypted_backup_items(root)["encrypted_count"], 0)
        catalog = catalog_backup_domains(root)
        self.assertEqual(catalog["domain_count"], 0)
        self.assertEqual(catalog["total_files"], 0)
        self.assertEqual(
            check_manifest_db(root)["integrity"], "failed"
        )  # G-0324 keeps reporting the structural failure

    def test_invalid_paths_raise_validation_error(self):
        with self.assertRaises(ValidationError):
            inspect_local_ios_backup(self.root / "absent")
        with self.assertRaises(ValidationError):
            catalog_backup_domains(self.root / "absent")
        with self.assertRaises(ValidationError):
            parse_ios_analytics(123)


if __name__ == "__main__":
    unittest.main()
