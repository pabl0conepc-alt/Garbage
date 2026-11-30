"""W3-03A: synthetic, offline tests for G-0104 -- G-0117.

All structures are built in memory from documented layouts. No real artifact,
third-party library, execution of a sample or network access is involved.
"""

import io
import struct
import unittest
from datetime import datetime, timezone

from garbage_intel import windows_forensics as wf


FILETIME_2024 = 133537248000000000  # 2024-03-01T00:00:00Z


def filetime(moment):
    return int((moment - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


class HiveBuilder:
    """Build a tiny valid regf hive with a single 4096-byte hbin."""

    def __init__(self, *, last_write=FILETIME_2024):
        self.header = bytearray(4096)
        self.header[:4] = b"regf"
        struct.pack_into("<Q", self.header, 0x0C, last_write)
        struct.pack_into("<H", self.header, 0x14, 1)
        struct.pack_into("<H", self.header, 0x18, 3)
        self.last_write = last_write
        self.hbin = bytearray(4096)
        self.hbin[:4] = b"hbin"
        struct.pack_into("<I", self.hbin, 8, len(self.hbin))
        self.position = 0x20

    def cell(self, data):
        length = len(data) + 4
        length += (-length) % 8
        cell = bytearray(length)
        struct.pack_into("<i", cell, 0, -length)
        cell[4 : 4 + len(data)] = data
        offset = self.position
        assert offset + length <= len(self.hbin)
        self.hbin[offset : offset + length] = cell
        self.position += length
        return offset

    def value(self, name, data, value_type=1):
        if isinstance(data, str):
            data = data.encode("utf-16-le") + b"\x00\x00"
        data_offset = self.cell(data) if len(data) > 4 else 0
        raw = bytearray(0x14) + name.encode("ascii")
        raw[:2] = b"vk"
        struct.pack_into("<H", raw, 2, len(name))
        struct.pack_into("<I", raw, 4, len(data))
        struct.pack_into("<I", raw, 8, data_offset if len(data) > 4 else int.from_bytes(data[:4], "little"))
        struct.pack_into("<I", raw, 0x0C, value_type)
        return self.cell(raw)

    def key(self, name, values=(), children=(), *, last_write=None):
        if last_write is None:
            last_write = self.last_write
        child_offsets = [self.key(*child) for child in children]
        value_offsets = [self.value(*value) for value in values]
        value_list = self.cell(b"".join(struct.pack("<I", item) for item in value_offsets)) if value_offsets else 0
        subkey_list = 0
        if child_offsets:
            entries = b"".join(struct.pack("<II", item, 0) for item in child_offsets)
            subkey_list = self.cell(b"lf" + struct.pack("<H", len(child_offsets)) + entries)
        name_bytes = name.encode("utf-16-le")
        raw = bytearray(0x4C) + name_bytes
        raw[:2] = b"nk"
        struct.pack_into("<Q", raw, 4, last_write)
        struct.pack_into("<I", raw, 0x14, len(child_offsets))
        struct.pack_into("<I", raw, 0x1C, subkey_list)
        struct.pack_into("<I", raw, 0x24, len(value_offsets))
        struct.pack_into("<I", raw, 0x28, value_list)
        struct.pack_into("<H", raw, 0x48, len(name_bytes))
        return self.cell(raw)

    def build(self, root_values=(), root_children=()):
        root = self.key("", root_values, root_children)
        struct.pack_into("<I", self.header, 0x24, root)
        return bytes(self.header + self.hbin)


def prefetch_file(version=26, *, executable=r"C:\Windows\System32\notepad.exe", refs=(), run_times=()):
    header_size = {17: 0x54, 26: 0x60, 31: 0xE0}.get(version, 0x60)
    data = bytearray(max(header_size + 64, 512))
    struct.pack_into("<I", data, 0, version)
    data[4:8] = b"MAM\x04"
    path_offset = len(data) - 256
    path_bytes = executable.encode("utf-16-le")
    data[path_offset : path_offset + len(path_bytes)] = path_bytes
    struct.pack_into("<I", data, 0x10, path_offset)
    struct.pack_into("<I", data, 0x14, len(executable))
    if version >= 23:
        run_offset = 0x60
        table_offset, count = (0xE0, 8) if version == 31 else (0x60, 8)
        for index in range(count):
            value = run_times[index] if index < len(run_times) else 0
            struct.pack_into("<Q", data, table_offset + 8 * index, value)
        assert run_offset + 64 <= len(data)
    else:
        struct.pack_into("<Q", data, 0x38, run_times[0] if run_times else 0)
    return bytes(data)


class EvtxExtrasTests(unittest.TestCase):
    def test_gap_detection_per_channel(self):
        records = [
            {"event_record_id": 1, "channel": "System"},
            {"event_record_id": 4, "channel": "System"},
            {"event_record_id": 10, "channel": "Application"},
            {"channel": "System"},
        ]
        result = wf.detect_record_gaps(records)
        self.assertEqual(len(result["gaps"]), 1)
        system = [gap for gap in result["gaps"] if gap["channel"] == "System"][0]
        self.assertEqual(system["missing_count"], 2)
        self.assertEqual(system["first_missing_ids"], [2, 3])
        self.assertIn("not proof of log clearing", " ".join(result["notes"]))

    def test_gap_channel_override_and_large_jump(self):
        records = [{"EventRecordID": 2}, {"EventRecordID": 0xFFFF_FFFF_FFFF_FFFE}]
        result = wf.detect_record_gaps(records, channel="Security")
        self.assertEqual(result["gaps"], [])
        self.assertTrue(any("wrap-around" in note for note in result["notes"]))

    def test_log_clear_records(self):
        result = wf.analyse_log_clearing(
            [
                {"event_id": 6005, "event_record_id": 1},
                {"EventID": 104, "EventRecordID": 2, "channel": "System", "timestamp": "2024-03-01T00:00:00Z"},
                {"event_id": 1102, "event_record_id": 3},
            ]
        )
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["clear_events"][0]["label"], "log_cleared")
        self.assertEqual(result["clear_events"][1]["expected_channel"], "Security")
        self.assertTrue(any("does not prove" in note for note in result["notes"]))

    def test_defender_categories(self):
        result = wf.categorise_defender_events(
            [{"event_id": 1116}, {"EventID": 5001}, {"event_id": 999999}]
        )
        self.assertEqual(result["category_counts"], {"detection": 1, "signature_update": 1})
        self.assertEqual(len(result["uncategorized"]), 1)

    def test_json_lines_are_accepted(self):
        text = '{"event_record_id": 1}\n{"event_record_id": 3}\n'
        self.assertEqual(len(wf.detect_record_gaps(text)["gaps"]), 1)


class FirewallTests(unittest.TestCase):
    def test_w3c_fields_and_summary(self):
        text = (
            "#Software: test\n#Version: 1.0\n"
            "#Fields: date time action protocol src-ip dst-ip src-port dst-port\n"
            "2024-03-01 10:00:00 ALLOW TCP 10.0.0.1 10.0.0.2 1234 443\n"
            "2024-03-01 10:00:01 DROP UDP 10.0.0.3 10.0.0.4 53\n"
        )
        result = wf.parse_firewall_w3c(text)
        self.assertEqual(result["metadata"]["Software"], "test")
        self.assertEqual(result["entry_count"], 1)
        self.assertEqual(result["skipped"], 1)
        entry = result["entries"][0]
        self.assertEqual(entry["timestamp"], "2024-03-01T10:00:00Z")
        self.assertEqual(entry["src-port"], 1234)
        self.assertEqual(entry["action"], "allow")
        summary = wf.summarize_firewall(result["entries"])
        self.assertEqual(summary["by_action_protocol"], {"allow/TCP": 1})


class PrefetchTests(unittest.TestCase):
    def test_header_path_references_and_times(self):
        stamp = filetime(datetime(2024, 3, 1, tzinfo=timezone.utc))
        data = prefetch_file(run_times=[stamp, 0, 0, 0, 0, 0, 0, 0])
        result = wf.parse_prefetch(data, name="NOTEPAD.EXE-12345678.pf")
        self.assertEqual(result["executable"]["path"], r"C:\Windows\System32\notepad.exe")
        self.assertEqual(result["executable"]["source"], "header")
        self.assertEqual(result["run_times"][0]["timestamp"], "2024-03-01T00:00:00Z")
        self.assertTrue(result["signature_ok"])
        self.assertTrue(any("MAM-compressed" in note for note in result["notes"]))

    def test_bad_signature_is_reported_not_faked(self):
        data = bytearray(prefetch_file())
        data[4:8] = b"XXXX"
        result = wf.parse_prefetch(bytes(data))
        self.assertFalse(result["signature_ok"])
        self.assertTrue(any("MAM signature" in note for note in result["notes"]))

    def test_inventory_comparison(self):
        prefetch = [{"executable": {"path": r"C:\Windows\System32\notepad.exe"}}]
        inventory = [{"path": r"c:/windows/system32/NOTEPAD.exe"}, {"path": r"D:\other\calc.exe"}]
        result = wf.compare_prefetch_inventory(prefetch, inventory)
        self.assertEqual(result["matched"][0]["match_type"], "path")
        self.assertEqual(result["counts"]["inventory_only"], 1)

    def test_basename_match_is_weak(self):
        result = wf.compare_prefetch_inventory([{"path": r"C:\Temp\app.exe"}], [r"D:\apps\app.exe"])
        self.assertEqual(result["matched"][0]["match_type"], "basename")


class RegistryTests(unittest.TestCase):
    def test_read_hive_keys_values_and_times(self):
        hive = wf.read_hive(
            HiveBuilder().build(root_children=[("Alpha", [("Name", "value")], [])])
        )
        self.assertEqual(hive["format"], "regf")
        self.assertEqual(hive["keys"]["alpha"]["path"], "Alpha")
        self.assertEqual(hive["keys"]["alpha"]["values"]["name"]["data"], "value")
        self.assertEqual(hive["keys"]["alpha"]["last_written"], "2024-03-01T00:00:00Z")

    def test_amcache_inventory(self):
        filetime_value = filetime(datetime(2022, 1, 2, tzinfo=timezone.utc))
        hive = HiveBuilder().build(
            root_children=[
                (
                    "Root",
                    [],
                    [
                        (
                            "File",
                            [],
                            [
                                (
                                    "abcdef",
                                    [
                                        ("01", r"C:\Apps\tool.exe"),
                                        ("0b", struct.pack("<Q", filetime_value), 3),
                                        ("0f", "a" * 40),
                                    ],
                                    [],
                                )
                            ],
                        )
                    ],
                )
            ]
        )
        result = wf.parse_amcache(hive)
        self.assertEqual(result["count"], 1)
        entry = result["entries"][0]
        self.assertEqual(entry["path"], r"C:\Apps\tool.exe")
        self.assertEqual(
            entry["fields"]["last_modified_filetime"]["timestamp"], "2022-01-02T00:00:00Z"
        )
        self.assertIn("01", entry["raw_value_names"])

    def test_run_and_runonce_keys(self):
        hive = HiveBuilder().build(
            root_children=[
                (
                    "Software",
                    [],
                    [
                        (
                            "Microsoft",
                            [],
                            [
                                (
                                    "Windows",
                                    [],
                                    [
                                        (
                                            "CurrentVersion",
                                            [],
                                            [
                                                ("Run", [("Updater", r"C:\Apps\updater.exe /quiet")], []),
                                                ("RunOnce", [("Setup", r"C:\Temp\setup.exe")], []),
                                            ],
                                        )
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )
        result = wf.list_run_keys({"SOFTWARE": hive})
        self.assertEqual(result["count"], 2)
        updater = [item for item in result["entries"] if item["value_name"] == "Updater"][0]
        self.assertEqual(updater["hive"], "SOFTWARE")
        self.assertEqual(updater["key_path"], r"Software\Microsoft\Windows\CurrentVersion\Run")
        self.assertEqual(updater["last_written"], "2024-03-01T00:00:00Z")

    def test_hive_snapshot_comparison(self):
        earlier = HiveBuilder(last_write=FILETIME_2024).build(root_children=[("Keep", [("V", "old")], [])])
        later = HiveBuilder(last_write=FILETIME_2024 + 10_000_000).build(
            root_children=[("Keep", [("V", "new")], []), ("Added", [], [])]
        )
        result = wf.compare_hive_snapshots(earlier, later, hive_name="SYSTEM")
        self.assertEqual([item["path"] for item in result["added_keys"]], ["Added"])
        self.assertEqual(result["value_changes"][0]["before"], "old")
        self.assertEqual(result["value_changes"][0]["after"], "new")
        self.assertEqual(len(result["changed_keys"]), 2)

    def test_shellbags_from_hive(self):
        bag = bytes.fromhex("1800000032320000") + "Folder".encode("utf-16-le") + b"\x00\x00\x00\x00"
        hive = HiveBuilder().build(
            root_children=[
                ("Software", [], [("Microsoft", [], [("Windows", [], [("Shell", [], [("BagMRU", [("0", bag, 3)], [])])])])])
            ]
        )
        result = wf.parse_shellbags_from_hive(hive)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["paths"][0]["path"], "Folder")


class AppCompatTests(unittest.TestCase):
    def test_win8plus_entries_are_candidates(self):
        entry1 = bytearray(16)
        entry1[0:2] = struct.pack("<H", 0)
        struct.pack_into("<Q", entry1, 8, filetime(datetime(2021, 5, 6, tzinfo=timezone.utc)))
        path = r"C:\Program Files\app.exe".encode("utf-16-le")
        struct.pack_into("<H", entry1, 0, len(entry1) + len(path))
        first = bytes(entry1) + path
        entry2 = bytearray(8)
        struct.pack_into("<H", entry2, 0, len(entry2))
        data = struct.pack("<II", 4, 2) + first + bytes(entry2)
        result = wf.parse_appcompat_cache(data)
        self.assertEqual(result["format_hint"], "win8plus")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["entries"][0]["path"], r"C:\Program Files\app.exe")
        self.assertTrue(any("not standalone proof" in note for note in result["notes"]))


class SrumTests(unittest.TestCase):
    def test_export_and_period_summary(self):
        text = (
            "application,timestamp,bytes_sent,bytes_received,cpu_time\n"
            "chrome.exe,2024-03-01T10:00:00Z,100,200,5\n"
            "chrome.exe,2024-03-01T11:00:00Z,50,75,3\n"
            "svc.exe,2024-03-02T10:00:00Z,10,20,1\n"
        )
        parsed = wf.parse_srum_export(text)
        self.assertEqual(parsed["row_count"], 3)
        summary = wf.summarize_srum(parsed["rows"], period="day")
        self.assertEqual(summary["group_count"], 2)
        chrome = [group for group in summary["groups"] if group["application"] == "chrome.exe"][0]
        self.assertEqual(chrome["totals"]["bytes_sent"], 150)
        self.assertEqual(chrome["sessions"], 2)


class JumpListTests(unittest.TestCase):
    def test_raw_destlist_stream(self):
        stamp = filetime(datetime(2024, 3, 1, tzinfo=timezone.utc))
        data = struct.pack("<II", 0x1E, 1) + b"\x00" * 32
        data += struct.pack("<Q", stamp) + r"C:\Users\bob\Documents\report.docx".encode("utf-16-le") + b"\x00\x00"
        result = wf.parse_destlist(data, stream_name="DestList")
        self.assertEqual(result["kind"], "automatic")
        self.assertEqual(result["destinations"][0]["path"], r"C:\Users\bob\Documents\report.docx")
        self.assertIn("2024-03-01T00:00:00Z", [item["timestamp"] for item in result["destinations"][0]["candidate_filetimes"]])

    def test_custom_destinations_stream(self):
        data = struct.pack("<II", 1, 1) + r"D:\shared\target.exe".encode("utf-16-le") + b"\x00\x00"
        result = wf.parse_jump_list(data, stream_name="abc.customDestinations")
        self.assertEqual(result["container"], "raw_stream")
        self.assertEqual(result["kind"], "custom")
        self.assertEqual(result["destinations"][0]["path"], r"D:\shared\target.exe")

    def test_cfb_container(self):
        stream_name = "DestList"
        path = r"C:\Users\bob\file.txt".encode("utf-16-le")
        stream = struct.pack("<II", 0x1E, 1) + b"\x00" * 32 + path + b"\x00\x00"
        # Keep it above the 4096-byte mini-stream cutoff: this test exercises
        # the regular FAT chain only.
        stream += b"\x00" * ((-len(stream)) % 4096)
        padded = stream + b"\x00" * ((-len(stream)) % 512)
        stream_sectors = len(padded) // 512
        fat = [0xFFFF_FFFD, 0xFFFF_FFFE] + [0xFFFF_FFFE] * stream_sectors
        fat += [0xFFFF_FFFF] * (128 - len(fat))
        directory = bytearray(512)
        name = stream_name.encode("utf-16-le") + b"\x00\x00"
        directory[0:8] = b"Root\x00\x00\x00\x00"[:8]
        directory[0x42] = 5
        struct.pack_into("<I", directory, 0x4C, 1)
        first = bytearray(128)
        first[: len(name)] = name
        struct.pack_into("<H", first, 0x40, len(name))
        first[0x42] = 2
        struct.pack_into("<I", first, 0x74, 2)
        struct.pack_into("<I", first, 0x78, len(stream))
        directory[128:256] = first
        header = bytearray(512)
        header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
        struct.pack_into("<H", header, 0x1E, 9)
        struct.pack_into("<H", header, 0x20, 6)
        struct.pack_into("<I", header, 0x2C, 1)
        struct.pack_into("<I", header, 0x30, 1)
        struct.pack_into("<I", header, 0x38, 4096)
        struct.pack_into("<I", header, 0x4C, 0)
        container = bytes(header) + struct.pack("<128I", *fat) + bytes(directory) + padded
        result = wf.parse_jump_list(container)
        self.assertEqual(result["container"], "cfb")
        self.assertEqual(result["stream_count"], 1)
        self.assertEqual(result["streams"][0]["destinations"][0]["path"], r"C:\Users\bob\file.txt")


class LnkTests(unittest.TestCase):
    def test_lnk_targets_strings_and_tracker(self):
        clsid = bytes.fromhex("0114020000000000c000000000000046")
        data = bytearray(0x4C)
        struct.pack_into("<I", data, 0, 0x4C)
        data[4:20] = clsid
        flags = 0x02 | 0x08 | 0x20 | 0x80
        struct.pack_into("<I", data, 0x14, flags)
        struct.pack_into("<Q", data, 0x1C, filetime(datetime(2020, 2, 3, tzinfo=timezone.utc)))
        local = r"C:\Tools\app.exe".encode("ascii") + b"\x00"
        # LinkInfo starts with its own 4-byte size field; offsets inside it
        # therefore point four bytes further into the file.
        info = bytearray(0x1C)
        struct.pack_into("<I", info, 4, 1)
        struct.pack_into("<I", info, 8, 0x1C)
        info += local
        struct.pack_into("<I", info, 0, len(info))
        data += info
        for value in (r"..\Tools\app.exe", "--flag"):
            encoded = value.encode("utf-16-le")
            data += struct.pack("<H", len(value)) + encoded
        tracker = bytearray(0x1C)
        struct.pack_into("<I", tracker, 0, 0x1C)
        struct.pack_into("<I", tracker, 4, 0xA0000003)
        tracker[0x0C:0x18] = b"DESKTOP-ABC\0\0\0\0\0"
        data += tracker
        data += struct.pack("<I", 0)
        result = wf.parse_lnk(bytes(data))
        self.assertEqual(result["target"]["local_path"], r"C:\Tools\app.exe")
        self.assertEqual(result["target"]["relative_path"], r"..\Tools\app.exe")
        self.assertEqual(result["strings"]["arguments"], "--flag")
        self.assertEqual(result["timestamps"]["creation"], "2020-02-03T00:00:00Z")
        self.assertEqual(result["extra_blocks"][0]["kind"], "tracker_data_block")
        self.assertEqual(result["extra_blocks"][0]["tracker_machine_id"], "DESKTOP-ABC")

    def test_rejects_non_lnk(self):
        with self.assertRaises(wf.ArtifactFormatError):
            wf.parse_lnk(b"not a shortcut")


class ShellItemTests(unittest.TestCase):
    def test_item_chain_and_reconstruction(self):
        drive = bytearray(0x14)
        drive[2] = 0x31
        drive[0x0F] = ord("C")
        folder = bytearray(0x10) + "Users".encode("utf-16-le")
        folder[2] = 0x32
        struct.pack_into("<H", folder, 0, len(folder))
        struct.pack_into("<H", drive, 0, len(drive))
        data = bytes(drive) + bytes(folder) + b"\x00\x00"
        parsed = wf.parse_shell_item_list(data)
        self.assertEqual(parsed["count"], 2)
        result = wf.reconstruct_shellbags({"0": data})
        self.assertEqual(result["paths"][0]["path"], "C:\\\\Users")

    def test_invalid_item_records_a_note(self):
        result = wf.parse_shell_item_list(b"\x02\x00\x32\x00")
        self.assertEqual(result["count"], 0)
        self.assertTrue(result["notes"])


if __name__ == "__main__":
    unittest.main()
