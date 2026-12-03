"""Synthetic tests for owner-supplied Android artifacts (G-0301/2/3).

Every fixture is generated in a temporary directory; no real device dump and
no personal data is used.
"""

import json
import random
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from garbage_intel.errors import ValidationError
from garbage_intel.mobile_artifacts import (
    organize_bugreport,
    parse_dumpsys,
    parse_pm_packages,
)


DUMP = """------------------------------------------------------------------------------
DUMP OF SERVICE battery:
Current Battery Service state:
  AC powered: false
  USB powered: true
  level: 87
  mBatteryLevel=87
  mSerial=ABC123

------------------------------------------------------------------------------
DUMP OF SERVICE wifi:
Wi-Fi:
  Wi-Fi enabled: true
  mSsid: HomeNetwork
  mBssid: aa:bb:cc:dd:ee:ff
  mFrequency: 5180

DUMP OF SERVICE location:
Location Manager:
  last location: -23.561346, -46.656083

DUMP OF SERVICE meminfo:
  meminfo: 2048
"""

PACKAGES = """package:/data/app/com.example.app-1.apk=com.example.app versionCode:42 uid:10023 installer:com.android.vending
package:com.android.systemui versionCode:33 uid:1000
Package [com.example.other] (a1b2c3):
    versionCode=7
    versionName=2.1
    userId=10045
    requested permissions:
      android.permission.INTERNET
      android.permission.CAMERA
      android.permission.INTERNET
    enabled=true
package: com.third.app
uses-permission: name='android.permission.ACCESS_NETWORK_STATE'
garbage line with phone number 551199999999
"""


class BugreportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.zip_path = self.root / "bugreport-device.zip"

    def write(self, entries):
        with ZipFile(self.zip_path, "w") as archive:
            for name in entries:
                archive.writestr(name, "technical value")

    def test_groups_by_subsystem_without_extracting(self):
        self.write(
            [
                "bugreport-device.txt",
                "FS/data/system/build.prop",
                "FS/data/data/com.example.app/shared_prefs/settings.xml",
                "proto/metrics.pb",
                "screenshots/display.png",
                "FS/",
            ]
        )
        result = organize_bugreport(self.zip_path)
        self.assertEqual(result["source"], "bugreport-device.zip")
        self.assertEqual(result["total_entries"], 6)
        self.assertEqual(result["accepted_entries"], 6)
        self.assertEqual(result["rejected_entries"], 0)
        self.assertFalse(result["truncated"])
        self.assertEqual(
            {name: group["entry_count"] for name, group in result["groups"].items()},
            {"root": 1, "FS": 3, "proto": 1, "screenshots": 1},
        )
        fs = result["groups"]["FS"]
        self.assertEqual(fs["bytes"], 45)  # three synthetic members of 15 bytes each
        self.assertTrue(any(entry["is_dir"] for entry in fs["entries"]))
        self.assertTrue(all(entry["size"] == 15 for entry in fs["entries"]))
        # Nothing was written besides the ZIP itself.
        self.assertEqual(list(self.root.iterdir()), [self.zip_path])

    def test_rejects_traversal_absolute_and_unsafe_names(self):
        self.write(
            [
                "FS/ok.txt",
                "../escaped.txt",
                "FS/../../escaped.txt",
                "/absolute.txt",
                "\\windows\\absolute.txt",
                "C:\\windows\\absolute.txt",
                "\\\\server\\share\\file.txt",
                "a/./b.txt",
                "a//b.txt",
            ]
        )
        result = organize_bugreport(self.zip_path)
        # zipfile rewrites the host separator to '/' on Windows, so key the
        # report by a separator-normalised name to stay platform-neutral.
        reasons = {
            item["name"].replace("\\", "/"): item["reason"]
            for item in result["rejected"]
        }
        self.assertEqual(result["accepted_entries"], 2)
        self.assertEqual(result["rejected_entries"], 7)
        self.assertEqual(set(result["groups"]), {"FS", "a"})
        self.assertEqual(reasons["../escaped.txt"], "parent traversal")
        self.assertEqual(reasons["FS/../../escaped.txt"], "parent traversal")
        self.assertEqual(reasons["/absolute.txt"], "absolute path")
        self.assertEqual(reasons["/windows/absolute.txt"], "absolute path")
        self.assertEqual(reasons["C:/windows/absolute.txt"], "absolute path")
        self.assertEqual(reasons["//server/share/file.txt"], "absolute path")
        self.assertEqual(reasons["a/./b.txt"], "unsafe path component")
        paths = [entry["path"] for group in result["groups"].values() for entry in group["entries"]]
        self.assertIn("a/b.txt", paths)  # duplicate separators are normalized
        self.assertTrue(all(not path.startswith(("/", "\\")) and ".." not in path for path in paths))
        self.assertEqual(list(self.root.iterdir()), [self.zip_path])

    def test_bad_input(self):
        with self.assertRaises(ValidationError):
            organize_bugreport(self.root / "missing.zip")
        (self.root / "not-a-zip.txt").write_text("hello", encoding="utf-8")
        with self.assertRaises(ValidationError):
            organize_bugreport(self.root / "not-a-zip.txt")
        with self.assertRaises(ValidationError):
            organize_bugreport(None)


class DumpsysTests(unittest.TestCase):
    def test_sections_merge_and_sensitive_data_is_not_returned(self):
        result = parse_dumpsys(DUMP)
        # Skipped sections are reported but are not parsed, so they are absent
        # from section_names and from the returned fields.
        self.assertEqual(result["section_names"], ["battery", "wifi", "memory"])
        battery = result["sections"]["battery"]
        self.assertIn("DUMP OF SERVICE battery", battery["header"])
        self.assertEqual(battery["fields"]["AC powered"], "false")
        self.assertEqual(battery["fields"]["level"], "87")
        self.assertEqual(battery["fields"]["mBatteryLevel"], "87")
        self.assertEqual(battery["fields"]["mSerial"], "[redacted]")
        wifi = result["sections"]["wifi"]
        self.assertEqual(wifi["fields"]["mSsid"], "[redacted]")
        self.assertEqual(wifi["fields"]["mBssid"], "[redacted]")
        self.assertEqual(wifi["fields"]["mFrequency"], "5180")
        self.assertEqual(result["sections"]["memory"]["fields"]["meminfo"], "2048")
        self.assertIn("location", [item["name"] for item in result["skipped"]])
        self.assertIn("location_manager", [item["name"] for item in result["skipped"]])
        self.assertEqual(result["field_count"], 10)
        self.assertEqual(result["redacted_count"], 3)
        serialized = json.dumps(result)
        for secret in ("ABC123", "HomeNetwork", "aa:bb:cc:dd:ee:ff", "-23.561346", "-46.656083"):
            self.assertNotIn(secret, serialized)

    def test_unsectioned_and_empty_input(self):
        result = parse_dumpsys("level: 42\nusb powered: true\n")
        self.assertEqual(result["section_names"], ["unsectioned"])
        self.assertEqual(result["sections"]["unsectioned"]["fields"]["level"], "42")
        self.assertEqual(parse_dumpsys("")["sections"], {})
        with self.assertRaises(ValidationError):
            parse_dumpsys(123)

    def test_bounded_and_malformed_input_never_raises(self):
        long_value = "x" * 5000
        result = parse_dumpsys("Service:\n  key: " + long_value + "\n")
        self.assertLessEqual(len(result["sections"]["service"]["fields"]["key"]), 520)
        generator = random.Random(11)
        alphabet = "abcABC012 :=\n\t-_[]|\\/'\""
        for _ in range(60):
            text = "".join(generator.choice(alphabet) for _ in range(generator.randint(0, 300)))
            parsed = parse_dumpsys(text)
            self.assertIsInstance(parsed["sections"], dict)


class PackageManagerTests(unittest.TestCase):
    def test_mixed_pm_and_dumpsys_output(self):
        result = parse_pm_packages(PACKAGES)
        self.assertEqual(result["package_count"], 4)
        self.assertEqual(
            result["package_names"],
            ["com.example.app", "com.android.systemui", "com.example.other", "com.third.app"],
        )
        app = result["packages"][0]
        self.assertEqual(app["version_code"], 42)
        self.assertEqual(app["uid"], 10023)
        self.assertEqual(app["installer"], "com.android.vending")
        self.assertEqual(app["source_path"], "/data/app/com.example.app-1.apk")
        other = result["packages"][2]
        self.assertEqual(other["version_code"], 7)
        self.assertEqual(other["version_name"], "2.1")
        self.assertEqual(other["uid"], 10045)
        self.assertTrue(other["enabled"])
        self.assertEqual(other["permissions"], ["android.permission.INTERNET", "android.permission.CAMERA"])
        self.assertEqual(result["packages"][3]["permissions"], ["android.permission.ACCESS_NETWORK_STATE"])
        self.assertEqual(result["permission_count"], 3)
        self.assertGreaterEqual(result["ignored_lines"], 1)
        serialized = json.dumps(result)
        self.assertNotIn("551199999999", serialized)

    def test_symbolic_android_uid_is_not_mistaken_for_root(self):
        result = parse_pm_packages(
            "package:com.example uid:u0_a123\n"
            "package:com.example.two uid:u1_a7\n"
        )
        self.assertEqual([item["uid"] for item in result["packages"]], [100123, 100107])

    def test_merging_and_empty_input(self):
        result = parse_pm_packages(
            "package:com.example.app versionCode:1\n"
            "package:/data/app/com.example.app-2.apk=com.example.app uid:200\n"
        )
        self.assertEqual(result["package_count"], 1)
        self.assertEqual(result["packages"][0]["version_code"], 1)
        self.assertEqual(result["packages"][0]["uid"], 200)
        self.assertEqual(parse_pm_packages("")["packages"], [])
        with self.assertRaises(ValidationError):
            parse_pm_packages(b"package:com.example.app")

    def test_bounded_and_malformed_input_never_raises(self):
        result = parse_pm_packages("Service:\n  level: 9\n  key: " + "v" * 4000 + "\n")
        self.assertEqual(result["package_count"], 0)
        generator = random.Random(23)
        alphabet = "abcABC012 .:=\n\t-_[]|\\/'\""
        for _ in range(60):
            text = "".join(generator.choice(alphabet) for _ in range(generator.randint(0, 300)))
            parsed = parse_pm_packages(text)
            self.assertIsInstance(parsed["packages"], list)


if __name__ == "__main__":
    unittest.main()
