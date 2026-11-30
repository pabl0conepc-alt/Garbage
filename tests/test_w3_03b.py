"""Isolated tests for G-0118..G-0134 in garbage_intel/windows_artifacts_ext.py.

All fixtures are synthetic and built in memory: no real logs, registry hives,
accounts, network access or third-party dependencies are involved.
"""

import codecs
import io
import json
import struct
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from garbage_intel import windows_artifacts_ext as w


EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)


def filetime(moment):
    return int((moment - EPOCH_1601).total_seconds() * 10_000_000)


def userassist_blob(moment, count, sessions=3):
    blob = bytearray(20)
    struct.pack_into("<Q", blob, 4, filetime(moment))
    struct.pack_into("<I", blob, 12, count)
    struct.pack_into("<I", blob, 16, sessions)
    return bytes(blob)


def bam_blob(moment, *, alternate=False):
    blob = bytearray(16)
    struct.pack_into("<I", blob, 0, 3)
    struct.pack_into("<Q", blob, 4 if alternate else 8, filetime(moment))
    return bytes(blob)


class RegExportTests(unittest.TestCase):
    def test_reads_hex_dword_and_string_values(self):
        text = (
            "Windows Registry Editor Version 5.00\r\n\r\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\AcmeSvc]\r\n"
            '"ImagePath"=hex(2):43,00,3a,00,5c,00,74,00,6f,00,6f,00,6c,00,2e,00,65,00,78,00,65,00,00,00\r\n'
            '"Start"=dword:00000002\r\n'
            '"Display"="Acme Tool"\r\n'
        )
        result = w.parse_reg_export(text)
        self.assertEqual(result["artifact"], "registry_export")
        self.assertEqual(result["count"], 3)
        values = {item["name"]: item for item in result["values"]}
        self.assertEqual(values["ImagePath"]["hive"], "HKLM")
        self.assertEqual(values["ImagePath"]["data"].decode("utf-16-le").rstrip("\x00"), "C:\\tool.exe")
        self.assertEqual(values["Start"]["data"], 2)
        self.assertEqual(values["Display"]["data"], "Acme Tool")
        self.assertEqual(values["Display"]["value"], "Acme Tool")

    def test_joins_wrapped_hex_and_ignores_junk(self):
        text = (
            "[HKEY_CURRENT_USER\\Test]\n"
            '"Blob"=hex:01,02,03,\\\n'
            "  04,05\n"
            "this is not a value\n"
        )
        result = w.parse_reg_export(text)
        self.assertEqual(result["values"][0]["data"], b"\x01\x02\x03\x04\x05")
        self.assertTrue(any("unrecognised" in note for note in result["notes"]))

    def test_rejects_paths_and_files(self):
        with self.assertRaises(TypeError):
            w.parse_reg_export(Path("export.reg"))
        with self.assertRaises(TypeError):
            w.parse_reg_export(io.StringIO("[HKCU\\Test]\n"))


class UserAssistTests(unittest.TestCase):
    def test_decodes_rot13_normalises_filetime_and_counts(self):
        moment = datetime(2025, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        encoded = codecs.encode("UEME_RUNPATH:C:\\Apps\\tool.exe", "rot_13")
        values = [
            {
                "hive": "HKCU",
                "key": "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
                       "\\{F4E6C04C-0A8B-4F1D-B0A1-112233445566}\\Count",
                "name": encoded,
                "data": userassist_blob(moment, 7),
            }
        ]
        result = w.parse_userassist(values, source="NTUSER.DAT export")
        self.assertEqual(result["count"], 1)
        entry = result["entries"][0]
        self.assertEqual(entry["decoded_name"], "UEME_RUNPATH:C:\\Apps\\tool.exe")
        self.assertEqual(entry["category"], "UEME_RUNPATH")
        self.assertEqual(entry["execution_count"], 7)
        self.assertEqual(entry["session_count"], 3)
        self.assertEqual(entry["last_execution"], "2025-01-02T03:04:05Z")
        self.assertEqual(entry["guid"], "{F4E6C04C-0A8B-4F1D-B0A1-112233445566}")
        self.assertEqual(entry["source"], "NTUSER.DAT export")
        self.assertTrue(any("focus/activation" in note for note in result["notes"]))

    def test_short_blob_is_skipped_and_timestamps_are_not_converted(self):
        result = w.parse_userassist([{"name": "HRZR_", "data": b"\x00" * 8}])
        self.assertEqual(result["count"], 0)
        self.assertTrue(any("16-byte" in note for note in result["notes"]))
        self.assertTrue(any("local time" in note for note in result["notes"]))

    def test_accepts_hex_string_and_keeps_undecodable_name(self):
        moment = datetime(2024, 6, 1, tzinfo=timezone.utc)
        blob = userassist_blob(moment, 1)
        result = w.parse_userassist(
            [{"name": "OddName", "data": "hex:" + blob.hex()}]
        )
        entry = result["entries"][0]
        self.assertIsNone(entry["decoded_name"])
        self.assertEqual(entry["encoded_name"], "OddName")
        self.assertEqual(entry["last_execution"], "2024-06-01T00:00:00Z")


class BamDamTests(unittest.TestCase):
    def test_bam_and_dam_with_version_specific_offsets(self):
        moment = datetime(2025, 3, 4, 5, 6, 7, tzinfo=timezone.utc)
        values = [
            {
                "key": "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\S-1-5-21-opaque",
                "name": "\\Device\\HarddiskVolume2\\Apps\\one.exe",
                "data": bam_blob(moment),
            },
            {
                "key": "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings\\S-1-5-21-opaque",
                "name": "\\Device\\HarddiskVolume2\\Apps\\two.exe",
                "data": bam_blob(moment, alternate=True),
            },
        ]
        result = w.parse_bam_dam(values)
        self.assertEqual(result["by_kind"], {"bam": 1, "dam": 1})
        self.assertEqual(result["entries"][0]["timestamp"], "2025-03-04T05:06:07Z")
        self.assertEqual(result["entries"][0]["timestamp_offset"], 8)
        self.assertEqual(result["entries"][1]["timestamp_offset"], 4)
        self.assertEqual(result["entries"][0]["version"], 3)
        self.assertNotIn("S-1-5-21-opaque", str(result["entries"][0]["path"]))
        self.assertTrue(any("activity hints" in note for note in result["notes"]))

    def test_invalid_blob_is_ignored(self):
        result = w.parse_bam_dam([{"name": "x", "data": b"\x01\x02"}])
        self.assertEqual(result["count"], 0)

    def test_key_redacts_sid_and_profile(self):
        moment = datetime(2025, 3, 4, tzinfo=timezone.utc)
        values = [{
            "key": "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings\\"
                   "S-1-5-21-111-222-333-1001",
            "name": "\\Device\\HarddiskVolume2\\Apps\\two.exe",
            "data": bam_blob(moment),
        }]
        result = w.parse_bam_dam(values)
        self.assertEqual(result["entries"][0]["kind"], "dam")
        self.assertNotIn("S-1-5-21", str(result))
        self.assertTrue(result["entries"][0]["key"].endswith("{opaque-profile}"))
        self.assertTrue(any("redacted" in note for note in result["notes"]))


class ServiceDiffTests(unittest.TestCase):
    def test_compares_imagepath_between_snapshots(self):
        baseline = [
            {
                "key": "SYSTEM\\CurrentControlSet\\Services\\Alpha",
                "name": "ImagePath",
                "data": "C:\\Apps\\alpha.exe --service",
            },
            {
                "key": "SYSTEM\\CurrentControlSet\\Services\\Beta",
                "name": "ImagePath",
                "data": "C:\\Apps\\beta.exe",
            },
            {
                "key": "SYSTEM\\CurrentControlSet\\Services\\Alpha\\Parameters",
                "name": "ImagePath",
                "data": "ignored.exe",
            },
        ]
        current = [
            {"service": "Alpha", "image_path": "c:\\apps\\alpha.exe  --service "},
            {"service": "Gamma", "image_path": '"C:\\Apps\\gamma.exe"'},
        ]
        result = w.compare_service_image_paths(baseline, current)
        self.assertEqual([item["service"] for item in result["added"]], ["Gamma"])
        self.assertEqual([item["service"] for item in result["removed"]], ["Beta"])
        self.assertEqual(len(result["changed"]), 0)
        self.assertEqual(result["unchanged_count"], 1)
        self.assertEqual(result["added"][0]["executable"], "C:\\Apps\\gamma.exe")

    def test_reports_changed_executable(self):
        old = [{"service": "Alpha", "image_path": "C:\\Apps\\old.exe"}]
        new = [{"service": "Alpha", "image_path": "C:\\Apps\\new.exe --flag"}]
        result = w.compare_service_image_paths(old, new)
        self.assertEqual(len(result["changed"]), 1)
        self.assertTrue(result["changed"][0]["executable_changed"])


class TaskDefinitionTests(unittest.TestCase):
    XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>DOM\\someone</Author><Description>private text</Description></RegistrationInfo>
  <Principals><Principal><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>
    <UserId>DOM\\someone</UserId></Principal></Principals>
  <Triggers>
    <EventTrigger><Enabled>true</Enabled><Subscription><QueryList><Query>EventID=4104</Query></QueryList></Subscription></EventTrigger>
    <TimeTrigger><StartBoundary>2025-01-02T03:04:05</StartBoundary><Repetition><Interval>PT1H</Interval></Repetition></TimeTrigger>
  </Triggers>
  <Settings><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings>
  <Actions>
    <Exec><Command>C:\\Apps\\tool.exe</Command><Arguments>--run</Arguments></Exec>
    <Email><To>someone@example.test</To><Body>secret</Body></Email>
  </Actions>
</Task>"""

    def test_extracts_triggers_actions_and_omits_identity(self):
        result = w.parse_task_definition(self.XML)
        self.assertEqual([item["type"] for item in result["triggers"]], ["EventTrigger", "TimeTrigger"])
        self.assertEqual(result["triggers"][1]["interval"], "PT1H")
        self.assertIn("4104", result["triggers"][0]["subscription"])
        self.assertEqual(result["actions"][0]["command"], "C:\\Apps\\tool.exe")
        self.assertEqual(result["actions"][1]["type"], "Email")
        self.assertNotIn("To", result["actions"][1])
        self.assertEqual(result["settings"]["ExecutionTimeLimit"], "PT1H")
        self.assertEqual(result["principal"]["LogonType"], "InteractiveToken")
        self.assertNotIn("UserId", result["principal"])
        self.assertNotIn("DOM\\someone", str(result))
        self.assertNotIn("private text", str(result))

    def test_refuses_dtd_and_reports_bad_xml(self):
        result = w.parse_task_definition('<!DOCTYPE Task [<!ENTITY x "boom">]><Task>&x;</Task>')
        self.assertEqual(result["triggers"], [])
        self.assertTrue(any("DTD" in note for note in result["notes"]))
        bad = w.parse_task_definition("<Task><Triggers>")
        self.assertTrue(any("invalid task XML" in note for note in bad["notes"]))

    def test_bytes_and_bom_are_accepted(self):
        result = w.parse_task_definition(("\ufeff" + self.XML).encode("utf-8"))
        self.assertEqual(len(result["actions"]), 2)


class TaskDiffTests(unittest.TestCase):
    def test_compares_hashes_and_presence(self):
        xml_a = "<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task>"
        xml_b = "<Task><Actions><Exec><Command>b.exe</Command></Exec></Actions></Task>"
        registered = [{"name": "\\Acme\\One", "xml": xml_a}, {"name": "\\Acme\\Gone", "xml_sha256": "abc"}]
        on_disk = [{"name": "\\acme\\one", "xml": xml_b}, {"name": "\\Acme\\New", "xml": xml_a}]
        result = w.compare_task_definitions(registered, on_disk)
        self.assertEqual([item["name"] for item in result["only_registered"]], ["\\Acme\\Gone"])
        self.assertEqual([item["name"] for item in result["only_on_disk"]], ["\\Acme\\New"])
        self.assertEqual(len(result["differences"]), 1)
        self.assertTrue(result["differences"][0]["comparable"])
        self.assertEqual(result["matched_count"], 0)


class WmiTests(unittest.TestCase):
    def test_reads_mof_structure_without_values_or_queries(self):
        text = (
            '#pragma namespace("\\\\.\\Root\\CIMV2")\n'
            "class Win32_Foo : Win32_Base {\n"
            "  string Caption;\n"
            "  uint32 ProcessId;\n"
            "};\n"
            "instance of Win32_Foo\n"
            "{\n"
            "  Caption = \"Bar\";\n"
            "  ProcessId = 42;\n"
            "  UserName = \"DOM\\\\someone\";\n"
            "};\n"
        )
        result = w.inspect_wmi_repository(text)
        self.assertEqual(result["classes"], ["Win32_Foo"])
        self.assertIn("\\\\.\\Root\\CIMV2", result["namespaces"])
        self.assertEqual(result["count"], 1)
        names = [item["name"] for item in result["entries"][0]["properties"]]
        self.assertIn("Caption", names)
        self.assertNotIn("UserName", names)
        self.assertNotIn("Bar", str(result))
        self.assertTrue(any("no WMI query" in note for note in result["notes"]))

    def test_accepts_exported_objects(self):
        result = w.inspect_wmi_repository(
            [{"class": "Win32_Service", "namespace": "root/cimv2",
              "properties": {"Name": "Acme", "Started": True, "Refs": [1, 2]}}]
        )
        self.assertEqual(result["classes"], ["Win32_Service"])
        kinds = {item["name"]: item["kind"] for item in result["entries"][0]["properties"]}
        self.assertEqual(kinds["Started"], "bool")
        self.assertEqual(kinds["Refs"], "array[2]")

    def test_class_only_mof_reports_declared_structure(self):
        text = (
            '#pragma namespace("\\\\.\\Root\\CIMV2")\n'
            "class Win32_Foo : Win32_Base {\n"
            "  string Caption;\n"
            "  uint32 ProcessId;\n"
            "  string UserName;\n"
            "};\n"
        )
        result = w.inspect_wmi_repository(text)
        self.assertEqual(result["classes"], ["Win32_Foo"])
        self.assertIn("\\\\.\\Root\\CIMV2", result["namespaces"])
        props = {item["name"]: item["kind"] for item in result["declared_properties"]["Win32_Foo"]}
        self.assertEqual(props["Caption"], "str")
        self.assertEqual(props["ProcessId"], "int")
        self.assertNotIn("UserName", props)
        self.assertTrue(any("class declarations" in note for note in result["notes"]))


class PowerShellTests(unittest.TestCase):
    def test_groups_script_blocks_and_omits_text_by_default(self):
        events = [
            {"event_id": 4104, "timestamp": "2025-01-02T03:04:05Z", "script_block_id": "{block-1}",
             "message_number": 2, "script_block_text": "second part", "user": "DOM\\someone"},
            {"event_id": 4104, "timestamp": "2025-01-02T03:04:06Z", "script_block_id": "{block-1}",
             "message_number": 1, "script_block_text": "first part"},
            {"event_id": 400, "timestamp": "2025-01-02T03:04:00Z", "provider": "PowerShell"},
            {"event_id": 9999, "message": "ignored"},
        ]
        result = w.parse_powershell_operational(events)
        self.assertEqual(result["recognized_count"], 3)
        self.assertEqual(result["ignored_count"], 1)
        self.assertEqual(result["by_event_id"]["4104"], 2)
        block = result["script_blocks"][0]
        self.assertEqual(block["fragment_count"], 2)
        self.assertEqual(block["combined_length"], len("first part") + len("second part"))
        self.assertNotIn("text", block)
        self.assertNotIn("DOM\\someone", str(result))
        self.assertNotIn("first part", str(result))
        self.assertTrue(any("Script Block Logging" in note for note in result["notes"]))

    def test_opt_in_text_concatenates_fragments_in_order(self):
        events = [
            {"event_id": 4104, "script_block_id": "b", "message_number": 2, "script_block_text": "two"},
            {"event_id": 4104, "script_block_id": "b", "message_number": 1, "script_block_text": "one"},
        ]
        result = w.parse_powershell_operational(events, include_script_text=True)
        self.assertEqual(result["script_blocks"][0]["text"], "one\ntwo")

    def test_rejects_event_files(self):
        with self.assertRaises(TypeError):
            w.parse_powershell_operational(io.StringIO("[]"))


class PSReadLineTests(unittest.TestCase):
    def test_records_order_and_digests_with_opaque_profile(self):
        text = "Get-Date\n\nGet-Process\n"
        result = w.parse_psreadline_history(text, profile="WindowsPowerShell", source="ConsoleHost_history.txt")
        self.assertEqual(result["count"], 2)
        self.assertEqual([item["index"] for item in result["commands"]], [1, 3])
        self.assertEqual(result["commands"][0]["sha256"], w._sha256("Get-Date"))
        self.assertEqual(result["profile"], "WindowsPowerShell")
        self.assertEqual(result["source"], "ConsoleHost_history.txt")
        self.assertNotIn("Get-Date\n", str(result["commands"]))
        self.assertTrue(any("no timestamps" in note for note in result["notes"]))

    def test_opt_in_text(self):
        result = w.parse_psreadline_history("secret-token", include_command_text=True)
        self.assertEqual(result["commands"][0]["text"], "secret-token")


class ExecutionPolicyTests(unittest.TestCase):
    def test_detects_declared_registered_difference_and_effective_scope(self):
        declared = [
            {"scope": "MachinePolicy", "value": "RemoteSigned"},
            {"scope": "CurrentUser", "value": "Restricted", "author": "DOM\\someone"},
        ]
        registered = [
            {"key": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ExecutionPolicy", "hive": "HKLM", "value": "Restricted"},
            {"key": "HKCU\\Software\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell", "hive": "HKCU", "value": "Bypass"},
            {"key": "HKLM\\Software\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell", "hive": "HKLM", "value": "AllSigned"},
        ]
        result = w.compare_execution_policies(declared, registered)
        self.assertEqual(result["declared"]["MachinePolicy"], "RemoteSigned")
        self.assertEqual(result["registered"]["MachinePolicy"], "Restricted")
        self.assertEqual(len(result["mismatches"]), 3)
        self.assertEqual(result["effective_from_registry"], {"scope": "MachinePolicy", "value": "Restricted"})
        self.assertNotIn("DOM\\someone", str(result))


class MsiLogTests(unittest.TestCase):
    def test_reconstructs_package_sequence(self):
        text = (
            "MSI (s) (AA:BB) [03:04:05:001]: Action start 03:04:05: INSTALL.\n"
            "MSI (s) (AA:BB) [03:04:05:100]: Property(S): ProductName = Acme Tool 1.0\n"
            "MSI (s) (AA:BB) [03:04:05:200]: Property(S): ProductVersion = 1.0.0\n"
            "MSI (s) (AA:BB) [03:04:06:000]: PRODUCT: Acme Tool 1.0 -- Installation operation completed successfully.\n"
            "MSI (s) (AA:BB) [03:04:07:000]: Action ended 03:04:07: INSTALL. Return value 0.\n"
            "MSI (s) (AA:BB) [03:05:00:000]: Action start 03:05:00: INSTALL.\n"
            "MSI (s) (AA:BB) [03:05:01:000]: Product: Other Tool -- Installation operation completed successfully.\n"
            "MSI (s) (AA:BB) [03:05:02:000]: Action ended 03:05:02: INSTALL. Return value 1.\n"
        )
        result = w.parse_msi_install_log(text)
        self.assertEqual(result["counts"]["packages"], 2)
        self.assertEqual(result["packages"][0]["product"], "Acme Tool 1.0")
        self.assertEqual(result["packages"][0]["version"], "1.0.0")
        self.assertTrue(result["packages"][0]["success"])
        self.assertFalse(result["packages"][1]["success"])
        self.assertEqual(result["packages"][1]["return_value"], 1)
        self.assertEqual(result["counts"]["actions"], 2)
        self.assertEqual([item["sequence"] for item in result["actions"]], [1, 2])
        self.assertTrue(any("no date or timezone" in note for note in result["notes"]))


class ConvertedEtlTests(unittest.TestCase):
    def test_reads_json_lines_and_summarises_without_raw_text(self):
        lines = [
            json.dumps({"timestamp": "2025-01-02T03:04:05Z", "provider": "Microsoft-Windows-UpdateAgent",
                        "event_id": 43, "message": "Update download failed"}),
            json.dumps({"timestamp": "2025-01-02T03:05:05Z", "provider": "Microsoft-Windows-Servicing",
                        "event_id": 5, "message": "install started"}),
            "not json",
        ]
        result = w.parse_converted_etl("\n".join(lines))
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["by_provider"]["Microsoft-Windows-UpdateAgent"], 1)
        self.assertEqual(result["events"][0]["keywords"], ["download", "failed"])
        self.assertNotIn("Update download failed", str(result["events"]))
        self.assertTrue(any("binary ETL is not parsed" in note for note in result["notes"]))

    def test_accepts_exported_mappings(self):
        result = w.parse_converted_etl([{"provider": "WU", "event_id": 1}])
        self.assertEqual(result["count"], 1)


class CbsLogTests(unittest.TestCase):
    def test_groups_operations_and_counts_problems(self):
        text = (
            "2025-01-02 03:04:05, Info                  CBS    Starting Servicing operation 'servicing-1'\n"
            "2025-01-02 03:04:06, Info                  CBS    Package Package_for_RollupFix~31bf3856ad364e35~amd64~~1.0.0.0 is starting\n"
            "2025-01-02 03:04:07, Error                 CBS    Failed to install KB1234567\n"
            "2025-01-02 03:04:08, Info                  CBS    Servicing operation 'servicing-1' completed\n"
        )
        result = w.parse_cbs_log(text)
        self.assertEqual(result["counts"]["operations"], 1)
        self.assertEqual(result["counts"]["completed"], 1)
        self.assertEqual(result["counts"]["errors"], 1)
        operation = result["operations"][0]
        self.assertEqual(operation["name"], "servicing-1")
        self.assertEqual(operation["start"], "2025-01-02T03:04:05")
        self.assertEqual(operation["end"], "2025-01-02T03:04:08")
        self.assertEqual(operation["kb_numbers"], ["KB1234567"])
        self.assertTrue(any("Package_for_RollupFix" in item for item in operation["packages"]))
        self.assertTrue(any("local system time" in note for note in result["notes"]))


class SetupApiTests(unittest.TestCase):
    def test_reconstructs_driver_install(self):
        text = (
            ">>>  [Device Install (UpdateDriverForPlugAndPlayDevices) - USB\\VID_1234&PID_5678]\n"
            ">>>  Section start 10/21/2024 15:41:13.123\n"
            "     dvi: Driver Version: 2.1.0.0\n"
            "     inf: Opened INF: 'C:\\Windows\\INF\\acme.inf'\n"
            "     dvi: Driver Date: 01/02/2024\n"
            "<<<  Section end 10/21/2024 15:41:20.456\n"
            "<<<  [Exit status: SUCCESS]\n"
        )
        result = w.parse_setupapi_log(text)
        self.assertEqual(result["count"], 1)
        install = result["installs"][0]
        self.assertEqual(install["timestamp"], "2024-10-21T15:41:13.123000")
        self.assertEqual(install["device_id"], "USB\\VID_1234&PID_5678")
        self.assertEqual(install["inf_files"], ["C:\\Windows\\INF\\acme.inf"])
        self.assertEqual(install["driver_version"], "2.1.0.0")
        self.assertEqual(install["exit_status"], "SUCCESS")
        self.assertTrue(any("rotated" in note for note in result["notes"]))


class UsbInventoryTests(unittest.TestCase):
    REG_KEY = (
        "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\Disk&Ven_Acme&Prod_Disk&Rev_1.0\\7&ABCDEF&0"
    )
    LOG_TOKEN = "USBSTOR\\DISK&VEN_ACME&PROD_DISK&REV_1.0\\7&abcdef&0"

    def test_inventories_registry_and_log_without_serial_or_owner(self):
        reg_values = [
            {"key": self.REG_KEY, "name": "FriendlyName", "data": "Acme Disk"},
            {"key": "SYSTEM\\CurrentControlSet\\Control\\USBSTOR", "name": "Other", "data": "ignored"},
        ]
        log = "2024/10/21 15:41:13.123  dvi: Device USB\\VID_1234&PID_5678\\7&ABCDEF&0 installed\n"
        result = w.inspect_usb_devices(reg_values, log)
        self.assertEqual(result["count"], 2)
        registry_entry = next(item for item in result["devices"] if item["evidence"] == ["registry"])
        self.assertEqual(registry_entry["description"], "Acme Disk")
        self.assertNotIn("ABCDEF", str(result["devices"]))
        self.assertEqual(len(registry_entry["instance_hash"]), 64)
        self.assertTrue(any("no owner" in note for note in result["notes"]))

    def test_log_token_matches_registry_hash_case_insensitively(self):
        result = w.inspect_usb_devices(
            [{"key": self.REG_KEY, "name": "DeviceDesc", "data": "Acme Disk"}],
            self.LOG_TOKEN,
        )
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["devices"][0]["evidence"], ["log", "registry"])

    def test_extracts_vendor_and_product(self):
        result = w.inspect_usb_devices(None, "USB\\VID_1234&PID_5678&REV_0001")
        self.assertEqual(result["devices"][0]["vendor_id"], "1234")
        self.assertEqual(result["devices"][0]["product_id"], "5678")

    def test_unique_instance_suffix_is_never_copied(self):
        key = ("SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\Disk&Ven_Acme&Prod_Disk&Rev_1.0"
               "\\7&ABCDEF&0")
        result = w.inspect_usb_devices(
            [{"key": key, "name": "FriendlyName", "data": "Acme Disk"}]
        )
        device = result["devices"][0]
        self.assertNotIn("abcdef", str(result["devices"]).casefold())
        self.assertEqual(device["device_class"], "usbstor\\disk&ven_acme&prod_disk&rev_1.0")
        self.assertEqual(len(device["instance_hash"]), 64)
        self.assertTrue(any("device_class" in note for note in result["notes"]))


class UsbDriveLetterTests(unittest.TestCase):
    def test_matches_mounteddevices_payload(self):
        token = "USBSTOR\\Disk&Ven_Acme&Prod_Disk&Rev_1.0\\7&ABCDEF&0"
        devices = w.inspect_usb_devices(None, token)["devices"]
        payload = ("\x00\\??\\" + token + "\x00").encode("utf-16-le")
        mounted = [{"name": "\\DosDevices\\E:", "data": payload}]
        result = w.correlate_usb_drive_letters(devices, mounted)
        self.assertEqual(result["matched_count"], 1)
        self.assertEqual(result["matches"][0]["drive_letter"], "E:")
        self.assertEqual(result["matches"][0]["instance_hash"], devices[0]["instance_hash"])

    def test_reports_unmatched_stale_mapping(self):
        devices = w.inspect_usb_devices(None, "USB\\VID_1111&PID_2222")["devices"]
        result = w.correlate_usb_drive_letters(
            devices, [{"name": "\\DosDevices\\F:", "data": "USB\\VID_9999&PID_8888"}]
        )
        self.assertEqual(result["matched_count"], 0)
        self.assertEqual(len(result["unmatched_mappings"]), 1)
        self.assertTrue(any("stale" in note for note in result["notes"]))

    def test_correlation_never_copies_raw_instance_suffix(self):
        token = "USBSTOR\\Disk&Ven_Acme\\7&ABCDEF&0"
        devices = [{"instance_id": token, "device_class": token}]
        mounted = [{"name": "\\DosDevices\\E:", "data": token.lower()}]
        result = w.correlate_usb_drive_letters(devices, mounted)
        self.assertEqual(result["matched_count"], 1)
        self.assertNotIn("abcdef", str(result).casefold())
        self.assertEqual(result["matches"][0]["device_class"], "USBSTOR\\Disk&Ven_Acme")
        self.assertTrue(any("unmapped device" in note for note in result["notes"]))


class LimitationNoteTests(unittest.TestCase):
    def test_absence_limitations_are_documented(self):
        cases = [
            ("converted_etl", w.parse_converted_etl([{"event_id": 1}]), "partial"),
            ("cbs_log", w.parse_cbs_log(""), "rotated"),
            ("drive_letters", w.correlate_usb_drive_letters([], []), "unmapped device"),
        ]
        for label, result, marker in cases:
            with self.subTest(label=label):
                self.assertTrue(any(marker in note for note in result["notes"]))


class RdpSessionTests(unittest.TestCase):
    def test_groups_sessions_without_identity(self):
        events = [
            {"event_id": 21, "channel": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
             "timestamp": "2025-01-02T03:04:05Z", "session_id": 3, "address": "192.0.2.10",
             "user": "DOM\\someone", "TargetUserName": "someone"},
            {"event_id": 24, "channel": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
             "timestamp": "2025-01-02T04:04:05Z", "session_id": 3},
            {"event_id": 4624, "user": "DOM\\other"},
        ]
        result = w.parse_rdp_sessions(events)
        self.assertEqual(result["recognized_count"], 2)
        self.assertEqual(result["ignored_count"], 1)
        self.assertEqual(len(result["sessions"]), 1)
        session = result["sessions"][0]
        self.assertEqual(session["session_id"], 3)
        self.assertTrue(session["disconnected"])
        self.assertEqual(session["addresses"], ["192.0.2.10"])
        self.assertNotIn("DOM\\someone", str(result))
        self.assertNotIn("TargetUserName", str(result))
        self.assertTrue(any("no user is inferred" in note for note in result["notes"]))


class ProcessEventTests(unittest.TestCase):
    def test_pairs_creation_and_termination(self):
        events = [
            {"event_id": 4688, "timestamp": "2025-01-02T03:00:00Z", "process_id": 4242,
             "image": "C:\\Apps\\tool.exe", "command_line": "tool.exe --token=secret",
             "SubjectUserName": "DOM\\someone"},
            {"event_id": 4689, "timestamp": "2025-01-02T03:00:30Z", "process_id": 4242,
             "channel": "Security"},
            {"event_id": 1, "timestamp": "2025-01-02T04:00:00Z", "process_id": 99,
             "image": "C:\\Apps\\other.exe", "channel": "Sysmon/Operational"},
            {"event_id": 4700, "process_id": 7},
        ]
        result = w.group_process_events(events)
        self.assertEqual(result["recognized_count"], 3)
        self.assertEqual(result["ignored_count"], 1)
        self.assertEqual(len(result["groups"]), 2)
        paired = next(item for item in result["groups"] if item["process_id"] == 4242)
        self.assertEqual(paired["duration_seconds"], 30)
        self.assertEqual(paired["creations"][0]["command_line_sha256"], w._sha256("tool.exe --token=secret"))
        self.assertNotIn("command_line", paired["creations"][0])
        self.assertNotIn("DOM\\someone", str(result))
        self.assertEqual(result["unmatched_creations"], 1)
        self.assertEqual(result["unmatched_terminations"], 0)

    def test_flags_pid_reuse_as_ambiguous(self):
        events = [
            {"event_id": 4688, "timestamp": "2025-01-02T03:00:00Z", "process_id": 10},
            {"event_id": 4689, "timestamp": "2025-01-02T03:01:00Z", "process_id": 10},
            {"event_id": 4688, "timestamp": "2025-01-02T04:00:00Z", "process_id": 10},
        ]
        result = w.group_process_events(events)
        group = result["groups"][0]
        self.assertTrue(group["ambiguous"])
        self.assertIsNone(group["duration_seconds"])
        self.assertTrue(any("PID reuse" in note for note in result["notes"]))


class SafetyTests(unittest.TestCase):
    def test_text_readers_reject_paths_and_file_objects(self):
        for function in (
            w.parse_task_definition, w.parse_converted_etl, w.parse_cbs_log,
            w.parse_setupapi_log, w.parse_msi_install_log,
        ):
            with self.subTest(function=function.__name__):
                with self.assertRaises(TypeError):
                    function(Path("artifact.log"))
                with self.assertRaises(TypeError):
                    function(io.BytesIO(b"data"))

    def test_non_text_readers_reject_paths(self):
        for function in (w.parse_userassist, w.parse_bam_dam, w.parse_powershell_operational):
            with self.subTest(function=function.__name__):
                with self.assertRaises(TypeError):
                    function(Path("values.json"))

    def test_line_cap_is_reported(self):
        lines = "\n".join("line " + str(index) for index in range(w.MAX_LINES + 5))
        result = w.parse_psreadline_history(lines)
        self.assertEqual(result["count"], w.MAX_LINES)
        self.assertTrue(any("only the first" in note for note in result["notes"]))

    def test_character_cap_is_reported(self):
        result = w.parse_psreadline_history("x" * (w.MAX_TEXT_CHARS + 10))
        self.assertTrue(any("truncated" in note for note in result["notes"]))


if __name__ == "__main__":
    unittest.main()
