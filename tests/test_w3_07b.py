"""Synthetic regression tests for area 07 ideas G-0326..G-0350.

Every artifact is generated in a temporary directory or built from fictional
strings.  No real device, personal record or network endpoint is involved.
"""

from __future__ import annotations

import base64
import hashlib
import json
import plistlib
import random
import tempfile
import unittest
from pathlib import Path

from garbage_intel import mobile_backup as mb
from garbage_intel.errors import ValidationError


def _tlv(tag: int, value: bytes) -> bytes:
    assert len(value) < 256
    if len(value) < 128:
        return bytes((tag, len(value))) + value
    return bytes((tag, 0x81, len(value))) + value


def _oid(parts: list[int]) -> bytes:
    first = parts[0] * 40 + parts[1]
    encoded = [first]
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.insert(0, (part & 0x7F) | 0x80)
            part >>= 7
        encoded.extend(chunk)
    return _tlv(0x06, bytes(encoded))


def synthetic_certificate() -> bytes:
    """Build a tiny, fictional DER certificate (no real keys involved)."""
    sig_alg = _tlv(0x30, _oid([1, 2, 840, 113549, 1, 1, 11]) + _tlv(0x05, b""))
    rsa_alg = _tlv(0x30, _oid([1, 2, 840, 113549, 1, 1, 1]) + _tlv(0x05, b""))
    validity = _tlv(
        0x30,
        _tlv(0x17, b"240101000000Z") + _tlv(0x17, b"250101000000Z"),
    )
    spki = _tlv(0x30, rsa_alg + _tlv(0x03, b"\x00" + b"K" * 32))
    tbs = _tlv(
        0x30,
        _tlv(0xA0, _tlv(0x02, b"\x02"))
        + _tlv(0x02, b"\x11")
        + sig_alg
        + _tlv(0x30, _tlv(0x0C, b"Synthetic Issuer"))
        + validity
        + _tlv(0x30, _tlv(0x0C, b"Synthetic Subject"))
        + spki,
    )
    return _tlv(0x30, tbs + sig_alg + _tlv(0x03, b"\x00" + b"S" * 16))


MANIFEST = {
    "BackupVersion": 3,
    "OSVersion": "17.4.1",
    "ProductBuildVersion": "21E236",
    "ProductType": "iPhone16,2",
    "IMEI": "123456789012345",
    "SerialNumber": "C02SYNTHETIC",
    "TimeZone": "-03:00",
    "Locale": "pt_BR",
    "IsEncrypted": False,
}


class BackupFixtureMixin:
    def make_backup(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "backup"
        self.root.mkdir()
        with (self.root / "Manifest.plist").open("wb") as handle:
            plistlib.dump(MANIFEST, handle)
        (self.root / "Info.plist").write_bytes(plistlib.dumps({"ApplicationType": "backup"}))
        (self.root / "Status.plist").write_bytes(plistlib.dumps({"Status": "Finished"}))
        (self.root / "db.sqlite").write_bytes(b"SQLite format 3\x00" + b"A" * 64)
        (self.root / "db.sqlite-wal").write_bytes(bytes.fromhex("377f0682") + b"W" * 32)
        (self.root / "db.sqlite-shm").write_bytes(b"S" * 32)
        (self.root / "db.sqlite-journal").write_bytes(bytes.fromhex("d9d505f920a163d7") + b"J" * 16)
        (self.root / "keychain-2.db").write_bytes(b"SQLite format 3\x00" + b"K" * 16)
        nested = self.root / "AppDomain" / "com.example.app"
        nested.mkdir(parents=True)
        (nested / "settings.plist").write_bytes(plistlib.dumps({"Theme": "dark"}))
        (self.root / "orphan.sqlite-wal").write_bytes(bytes.fromhex("377f0683") + b"O" * 8)


class MetadataTests(unittest.TestCase):
    def test_g0326_version_metadata_and_masked_identifiers(self):
        info = mb.parse_backup_info(MANIFEST)
        self.assertEqual(info["format"], "ios")
        self.assertEqual(info["os_version"], "17.4.1")
        self.assertEqual(info["build"], "21E236")
        self.assertEqual(info["device_model"], "iPhone16,2")
        self.assertFalse(info["encrypted"])
        serialized = json.dumps(info)
        self.assertNotIn(MANIFEST["IMEI"], serialized)
        self.assertNotIn(MANIFEST["SerialNumber"], serialized)
        self.assertIn("*", info["masked_identifiers"]["imei"])
        self.assertEqual(mb.mask_identifier("1234"), "*" * mb.MASK_LENGTH)
        with self.assertRaises(ValidationError):
            mb.mask_identifier(None)

    def test_g0326_accepts_plist_bytes_and_key_value_text(self):
        from_plist = mb.parse_backup_info(plistlib.dumps(MANIFEST))
        self.assertEqual(from_plist["format_version"], "3")
        from_text = mb.parse_backup_info("platform: android\nosVersion: 14.0\nencrypted: true\n")
        self.assertEqual(from_text["format"], "android")
        self.assertTrue(from_text["encrypted"])
        with self.assertRaises(ValidationError):
            mb.parse_backup_info(b"not a plist")

    def test_g0343_parser_checkpoint(self):
        info = mb.parse_backup_info(MANIFEST)
        checkpoint = mb.prepare_parser_context(info, ["sqlite_bundle", "certificates", "imaginary"])
        self.assertEqual(checkpoint["format"], "ios")
        self.assertEqual(checkpoint["os_version"], "17.4.1")
        self.assertEqual(checkpoint["build"], "21E236")
        self.assertEqual(checkpoint["parser_order"], ["sqlite_bundle", "certificates"])
        self.assertEqual(checkpoint["unsupported_parsers"], ["imaginary"])
        self.assertTrue(checkpoint["read_only"])
        android = mb.prepare_parser_context({"format": "Android", "os_version": "14"}, ["network_config"])
        self.assertEqual(android["parser_order"], ["network_config"])
        with self.assertRaises(ValidationError):
            mb.prepare_parser_context("not a mapping")


class IndexAndDiffTests(BackupFixtureMixin, unittest.TestCase):
    def test_g0342_readonly_import_does_not_change_backup(self):
        self.make_backup()
        before = {p.relative_to(self.root).as_posix(): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        result = mb.import_backup_readonly(self.root)
        after = {p.relative_to(self.root).as_posix(): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertTrue(result["read_only"])
        self.assertEqual(result["device_write_operations"], 0)
        self.assertEqual(result["network_operations"], 0)
        self.assertEqual(result["file_count"], len(before))
        with self.assertRaises(ValidationError):
            mb.index_backup_files(self.root / "missing")

    def test_g0327_compare_added_removed_changed(self):
        self.make_backup()
        first = mb.index_backup_files(self.root)
        (self.root / "db.sqlite").write_bytes(b"SQLite format 3\x00" + b"B" * 64)
        (self.root / "new.txt").write_text("fictional", encoding="utf-8")
        (self.root / "Status.plist").unlink()
        second = mb.index_backup_files(self.root)
        diff = mb.compare_backups(first, second)
        self.assertEqual(diff["added"], ["new.txt"])
        self.assertEqual(diff["removed"], ["Status.plist"])
        self.assertEqual([item["path"] for item in diff["changed"]], ["db.sqlite"])
        self.assertEqual(diff["added_count"], 1)
        self.assertEqual(len(diff["changed"][0]["before"]["sha256"]), 64)

    def test_g0328_sqlite_wal_relations_without_sql(self):
        self.make_backup()
        index = mb.index_backup_files(self.root)
        bundle = mb.inspect_sqlite_bundle(index)
        self.assertEqual(bundle["database_count"], 2)  # db.sqlite and keychain-2.db
        main = next(item for item in bundle["databases"] if item["path"] == "db.sqlite")
        self.assertEqual(main["companions"]["wal"], "db.sqlite-wal")
        self.assertEqual(main["companions"]["shm"], "db.sqlite-shm")
        self.assertEqual(main["companions"]["journal"], "db.sqlite-journal")
        self.assertTrue(main["wal_valid"])
        self.assertTrue(main["journal_valid"])
        self.assertIn("orphan.sqlite-wal", bundle["unpaired_auxiliaries"])
        self.assertFalse(bundle["sql_executed"])

    def test_g0341_access_classification(self):
        self.make_backup()
        result = mb.classify_access(mb.index_backup_files(self.root), ["AppDomain/com.example.app/settings.plist"])
        self.assertIn("db.sqlite", result["recovered"])
        self.assertIn("Manifest.plist", result["metadata"])
        self.assertIn("keychain-2.db", result["encrypted_unavailable"])
        self.assertIn("AppDomain/com.example.app/settings.plist", result["encrypted_unavailable"])
        self.assertFalse(result["decryption_attempted"])
        self.assertEqual(
            result["recovered_count"] + result["metadata_count"] + result["encrypted_unavailable_count"],
            result["total"],
        )


class ExportAnalysisTests(unittest.TestCase):
    def test_g0329_connectivity_export_hides_addresses(self):
        report = """Wi-Fi:
  state: connected
  ipv4: 192.168.1.50
  ssid: PrivateNetwork
Cellular:
  technology: LTE
  rsrp: -95
1 packets transmitted, 0 received, 0.0% packet loss
round-trip min/avg/max = 10/12/20 ms
"""
        result = mb.parse_connectivity_report(report)
        serialized = json.dumps(result)
        self.assertNotIn("192.168.1.50", serialized)
        self.assertNotIn("PrivateNetwork", serialized)
        self.assertIn("wifi", result["sections"])
        fields = {(item["section"], item["field"]): item["value"] for item in result["entries"]}
        self.assertEqual(fields[("wifi", "state")], "connected")
        self.assertEqual(fields[("wifi", "ipv4")], "configured")
        self.assertEqual(fields[("cellular", "rsrp")], "-95")
        self.assertIn(("cellular", "packet_loss"), fields)
        self.assertIn(("cellular", "latency_ms"), fields)
        self.assertFalse(result["addresses_returned"])

    def test_g0330_mdm_log_masks_identifiers(self):
        log = """2024-05-01T10:00:00Z INFO policy-manager [PolicyApplied] bundleId=com.example.app userId=joao deviceSerialNumber=ABC123
2024-05-01T10:01:00Z ERROR mdm [CheckIn] status=failed reason=timeout
garbage line
"""
        result = mb.parse_mdm_log(log)
        serialized = json.dumps(result)
        self.assertNotIn("joao", serialized)
        self.assertNotIn("ABC123", serialized)
        self.assertEqual(result["event_counts"]["policyapplied"], 1)
        self.assertEqual(result["level_counts"]["ERROR"], 1)
        self.assertEqual(result["entries"][0]["fields"]["bundleid"], "com.example.app")
        self.assertGreaterEqual(result["redacted_count"], 2)

    def test_g0331_managed_and_unmanaged_inventory(self):
        text = """managed:
  com.example.managed 2.1
unmanaged:
  package=com.example.personal version=1.0
  com.example.second 3.2
"""
        result = mb.parse_app_inventory(text)
        self.assertEqual(result["managed_count"], 1)
        self.assertEqual(result["unmanaged_count"], 2)
        self.assertEqual(result["managed"][0]["version"], "2.1")
        csv_result = mb.parse_app_inventory("package,managed,version\ncom.example.csv,yes,4.0\n")
        self.assertEqual(csv_result["managed"][0]["package"], "com.example.csv")
        mapping_result = mb.parse_app_inventory({"Managed": ["com.example.map"], "Unmanaged": ["com.example.u"]})
        self.assertEqual(mapping_result["managed_count"], 1)
        self.assertEqual(mapping_result["unmanaged_count"], 1)

    def test_g0332_policy_diff(self):
        older = {"Restrictions": {"AllowCamera": True, "AllowAppStore": True}, "PIN": {"MinLength": 4}}
        newer = {"Restrictions": {"AllowCamera": False, "AllowAirDrop": True}, "PIN": {"MinLength": 6}}
        result = mb.compare_mdm_policies(older, newer)
        paths = {item["path"] for item in result["changed"]}
        self.assertIn("restrictions/allowcamera", paths)
        self.assertIn("pin/minlength", paths)
        self.assertEqual([item["path"] for item in result["added"]], ["restrictions/allowairdrop"])
        self.assertEqual([item["path"] for item in result["removed"]], ["restrictions/allowappstore"])
        self.assertEqual(result["changed_count"], 2)
        serialized = json.dumps(result)
        self.assertNotIn("MinLength", serialized)

    def test_g0333_mobileconfig_validation_does_not_apply(self):
        payload = {
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": "com.example.profile",
            "PayloadRemovalDisallowed": False,
            "PayloadContent": [
                {"PayloadType": "com.apple.wifi.managed", "PayloadIdentifier": "com.example.wifi"},
                {"PayloadType": "com.apple.vpn.managed", "PayloadIdentifier": "com.example.vpn"},
            ],
        }
        result = mb.validate_mobileconfig(plistlib.dumps(payload))
        self.assertTrue(result["valid"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["payload_count"], 2)
        self.assertFalse(result["applied"])
        self.assertNotIn("com.example.profile", json.dumps(result))
        invalid = mb.validate_mobileconfig({"PayloadType": "Configuration", "PayloadContent": {}, "PayloadVersion": 9})
        self.assertFalse(invalid["valid"])
        self.assertIn("PayloadContent must be a list", invalid["errors"])

    def test_g0334_system_extensions_and_vpn_inventory(self):
        profile = {
            "PayloadContent": [
                {
                    "PayloadType": "com.apple.systemextension",
                    "PayloadIdentifier": "com.example.ext",
                    "SystemExtensionTypes": ["com.apple.networkextension"],
                    "IsEnabled": True,
                },
                {
                    "PayloadType": "com.apple.vpn.managed",
                    "PayloadIdentifier": "com.example.vpn",
                    "VPN": {
                        "VPNType": "IKEv2",
                        "OnDemandEnabled": True,
                        "OnDemandMatchDomains": ["example.invalid"],
                        "Server": "vpn.example.invalid",
                    },
                },
            ]
        }
        extensions = mb.inventory_system_extensions(profile)
        self.assertEqual(extensions["extension_count"], 1)
        self.assertEqual(extensions["extensions"][0]["extension_type"], "com_apple_systemextension")
        self.assertFalse(extensions["extensions"][0]["disabled"])
        vpn = mb.inventory_vpn_profiles(profile)
        self.assertEqual(vpn["profile_count"], 1)
        self.assertEqual(vpn["profiles"][0]["vpn_type"], "ikev2")
        self.assertEqual(vpn["profiles"][0]["domain_count"], 1)
        serialized = json.dumps(vpn)
        self.assertNotIn("vpn.example.invalid", serialized)
        self.assertNotIn("example.invalid", serialized)

    def test_g0335_certificate_metadata_without_key_material(self):
        der = synthetic_certificate()
        pem = (
            "-----BEGIN CERTIFICATE-----\n"
            + "\n".join(base64.b64encode(der).decode("ascii")[i : i + 64] for i in range(0, len(base64.b64encode(der).decode("ascii")), 64))
            + "\n-----END CERTIFICATE-----\n"
            + "-----BEGIN RSA PRIVATE KEY-----\nQUJDREVGRw==\n-----END RSA PRIVATE KEY-----\n"
        )
        result = mb.inventory_certificates(pem)
        self.assertEqual(result["certificate_count"], 1)
        self.assertEqual(result["private_key_blocks_ignored"], 1)
        self.assertFalse(result["key_material_returned"])
        cert = result["certificates"][0]
        self.assertTrue(cert["well_formed"])
        self.assertEqual(cert["sha256"], hashlib.sha256(der).hexdigest())
        self.assertEqual(cert["signature_algorithm"], "sha256WithRSAEncryption")
        self.assertEqual(cert["public_key_algorithm"], "rsaEncryption")
        self.assertEqual(cert["not_before"], "2024-01-01")
        self.assertEqual(cert["not_after"], "2025-01-01")
        self.assertFalse(cert["subject_or_issuer_names_returned"])
        self.assertNotIn("Synthetic Subject", json.dumps(result))
        from_plist = mb.inventory_certificates({"PayloadContent": [{"PayloadType": "Certificates", "PayloadCertificate": der}]})
        self.assertEqual(from_plist["certificate_count"], 1)

    def test_g0336_installation_records(self):
        text = """bundleID=com.example.app version=1.2 installDate=2024-01-02 source=managed path=/private/var/app
bundleID=not-a-package version=1
"""
        result = mb.parse_installation_records(text)
        self.assertEqual(result["record_count"], 1)
        self.assertEqual(result["records"][0]["package"], "com.example.app")
        self.assertEqual(result["records"][0]["version"], "1.2")
        self.assertEqual(result["records"][0]["internal_path"], "/private/var/app")
        self.assertEqual(result["ignored_records"], 1)

    def test_g0337_notifications_require_authorization(self):
        text = "bundleID=com.example.app category=alert count=3 timestamp=2024-01-02 path=Notifications/db.sqlite\n"
        denied = mb.catalog_notifications(text)
        self.assertEqual(denied["records"], [])
        self.assertEqual(denied["access_level"], "not_authorized")
        granted = mb.catalog_notifications(text, authorized=True)
        self.assertEqual(granted["count"], 1)
        self.assertEqual(granted["records"][0]["count"], 3)
        self.assertEqual(granted["access_level"], "metadata_only")
        self.assertFalse(granted["content_returned"])

    def test_g0338_timezone_locale_vs_timestamps(self):
        result = mb.analyze_locale_timezone(
            {"timezone": "-03:00", "locale": "pt_BR"},
            ["2024-01-02T10:00:00+00:00", "2024-01-02T10:00:00-03:00"],
        )
        self.assertEqual(result["declared_offset_minutes"], -180)
        self.assertEqual(result["locale"], "pt-BR")
        self.assertEqual(result["offset_mismatches"], 1)
        self.assertTrue(result["flagged"])
        self.assertFalse(result["geographic_inference"])
        unresolved = mb.analyze_locale_timezone({"timezone": "Mars/Olympus", "locale": "??"}, [])
        self.assertEqual(unresolved["offset_resolution"], "unresolved")
        self.assertTrue(unresolved["flagged"])

    def test_g0339_location_metadata_presence_only(self):
        text = "latitude=-23.561346 longitude=-46.656083 altitude=760 timestamp=2024-01-02\n"
        denied = mb.summarize_location_metadata(text)
        self.assertEqual(denied["record_count"], 0)
        result = mb.summarize_location_metadata(text, authorized=True)
        self.assertEqual(result["record_count"], 1)
        self.assertEqual(result["field_counts"]["latitude"], 1)
        serialized = json.dumps(result)
        self.assertNotIn("-23.561346", serialized)
        self.assertNotIn("-46.656083", serialized)
        self.assertFalse(result["coordinates_returned"])
        self.assertFalse(result["individual_tracking"])

    def test_g0340_coverage_report(self):
        results = {
            "sqlite_bundle": {"entry_count": 2},
            "notifications": {"authorized": False, "status": "not_available"},
            "backup_info": {"os_version": "17.4.1"},
        }
        coverage = mb.coverage_report(results)
        levels = {row["artifact_type"]: row["access_level"] for row in coverage["rows"]}
        self.assertEqual(levels["sqlite_bundle"], "recovered")
        self.assertEqual(levels["notifications"], "not_authorized")
        self.assertEqual(levels["backup_info"], "metadata_only")
        self.assertEqual(coverage["artifact_types"], 3)
        listed = mb.coverage_report([{"artifact_type": "x", "entry_count": 1}])
        self.assertEqual(listed["rows"][0]["artifact_type"], "x")

    def test_g0344_format_catalog_documents_limitations(self):
        catalog = mb.supported_formats()
        self.assertEqual(catalog["format_count"], 4)
        self.assertTrue(all(item["limitations"] for item in catalog["formats"]))
        self.assertFalse(catalog["network_access"])

    def test_g0345_network_configuration_export(self):
        text = """[Home]
apn=internet
mcc=724
mnc=11
authType=PAP
password=superSecret
[Roaming]
apn=roaming.example
roaming=true
"""
        result = mb.parse_network_config(text)
        self.assertEqual(result["profile_count"], 2)
        self.assertEqual(result["profiles"][0]["apn"], "internet")
        self.assertEqual(result["profiles"][0]["mcc"], "724")
        self.assertFalse(result["credentials_returned"])
        self.assertNotIn("superSecret", json.dumps(result))
        self.assertEqual(result["network_operations"], 0)

    def test_g0346_sim_report_from_supplied_text_only(self):
        text = """SIM 1: ready
iccid=89012345678901234567
imsi=724112345678901
operator=Example Mobile
SIM 2: absent
"""
        result = mb.parse_sim_report(text)
        self.assertEqual(result["record_count"], 2)
        first = result["records"][0]
        self.assertEqual(first["slot"], 1)
        self.assertEqual(first["state"], "ready")
        self.assertIn("*", first["iccid_masked"])
        self.assertTrue(first["operator_present"])
        serialized = json.dumps(result)
        self.assertNotIn("89012345678901234567", serialized)
        self.assertNotIn("724112345678901", serialized)
        self.assertNotIn("Example Mobile", serialized)
        self.assertFalse(result["ocr_performed"])

    def test_g0347_device_identity_allowlist(self):
        result = mb.parse_device_identity(
            {"Model": "Pixel 8", "Firmware": "AP4A", "IMEI": "123456789012345", "PhoneNumber": "551199999999"}
        )
        self.assertEqual(result["identity"]["model"], "Pixel 8")
        self.assertEqual(result["identity"]["firmware"], "AP4A")
        self.assertIn("imei", result["ignored_fields"])
        self.assertIn("phonenumber", result["ignored_fields"])
        serialized = json.dumps(result)
        self.assertNotIn("123456789012345", serialized)
        self.assertNotIn("551199999999", serialized)
        self.assertFalse(result["unnecessary_identifiers_collected"])

    def test_g0349_mask_report_is_stable_for_sharing(self):
        report = {
            "package": "com.example.app",
            "path": "AppDomain/com.example.app/settings.plist",
            "nested": ["com.example.app", 89012345678901234567],
        }
        masked = mb.mask_report(report)
        serialized = json.dumps(masked)
        self.assertNotIn("com.example.app", serialized)
        self.assertNotIn("89012345678901234567", serialized)
        self.assertEqual(masked["package"], masked["nested"][0])
        self.assertIn("<path:1>", masked["path"])
        self.assertEqual(report["package"], "com.example.app")  # input untouched
        unmasked = mb.mask_report(report, mask_packages=False, mask_paths=False, mask_identifiers=False)
        self.assertEqual(unmasked, report)

    def test_g0350_json_export_with_internal_path_references(self):
        results = {
            "backup": {"files": {"AppDomain/com.example.app/settings.plist": {"size": 12}}},
            "coverage": {"rows": [{"artifact_type": "sqlite_bundle", "access_level": "recovered"}]},
        }
        exported = mb.export_mobile_results(results, paths=["db.sqlite"])
        payload = json.loads(exported)
        self.assertEqual(payload["schema"], mb.SCHEMA_VERSION)
        self.assertEqual(payload["artifact_count"], 2)
        self.assertIn("db.sqlite", payload["path_references"])
        self.assertIn("AppDomain/com.example.app/settings.plist", payload["path_references"])
        self.assertEqual(payload["device_writes"], 0)
        masked = json.loads(mb.export_mobile_results(results, mask=True))
        self.assertNotIn("com.example.app", json.dumps(masked))
        with self.assertRaises(ValidationError):
            mb.export_mobile_results([])


class RobustnessTests(unittest.TestCase):
    def test_g0348_fuzz_synthetic_inputs_never_raise(self):
        generator = random.Random(326350)
        alphabet = "abcABC012 :=\n\t-_[]|\\/'\"{},."
        for _ in range(40):
            text = "".join(generator.choice(alphabet) for _ in range(generator.randint(0, 250)))
            mb.parse_connectivity_report(text)
            mb.parse_mdm_log(text)
            mb.parse_app_inventory(text)
            mb.parse_installation_records(text)
            mb.catalog_notifications(text, authorized=True)
            mb.summarize_location_metadata(text, authorized=True)
            mb.parse_network_config(text)
            mb.parse_sim_report(text)
            mb.mask_report({"text": text})
        self.assertEqual(mb.parse_connectivity_report("")["entry_count"], 0)
        self.assertEqual(mb.coverage_report({})["rows"], [])
        with self.assertRaises(ValidationError):
            mb.parse_connectivity_report(123)
        with self.assertRaises(ValidationError):
            mb.compare_backups("bad", {})


if __name__ == "__main__":
    unittest.main()
