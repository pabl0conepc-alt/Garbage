"""Synthetic tests for the offline macOS artifact parsers (G-0201/02/03)."""

import json
import plistlib
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from garbage_intel.macos_artifacts import (
    ITEM_FLAGS,
    STREAM_FLAGS,
    UNKNOWN_SUBSYSTEM,
    decode_flags,
    directory_changes,
    group_by_subsystem,
    parse_fsevents,
    parse_log_export,
    parse_logarchive_plist,
    read_logarchive_metadata,
    summarize_subsystems,
)


class UnifiedLoggingTests(unittest.TestCase):
    def test_json_lines_are_normalized_and_missing_fields_are_tolerated(self):
        source = "\n".join(
            [
                json.dumps(
                    {
                        "timestamp": "2025-02-03 10:11:12.123456+0000",
                        "message": "started",
                        "subsystem": "com.example.app",
                        "category": "lifecycle",
                        "level": "info",
                        "process": "app",
                        "pid": 42,
                        "threadID": 7,
                        "eventType": "logEvent",
                    }
                ),
                json.dumps({"eventMessage": "minimal"}),
                "{not json",
            ]
        )

        result = parse_log_export(source)

        self.assertEqual(result["format"], "json")
        self.assertEqual(result["lines"], 3)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(len(result["events"]), 2)
        first = result["events"][0]
        self.assertEqual(first["timestamp"], "2025-02-03 10:11:12.123456+0000")
        self.assertEqual(first["message"], "started")
        self.assertEqual(first["subsystem"], "com.example.app")
        self.assertEqual(first["category"], "lifecycle")
        self.assertEqual(first["level"], "info")
        self.assertEqual(first["process"], "app")
        self.assertEqual(first["pid"], 42)
        self.assertEqual(first["thread_id"], 7)
        self.assertEqual(first["event_type"], "logEvent")
        self.assertEqual(first["raw"]["message"], "started")
        second = result["events"][1]
        self.assertEqual(second["message"], "minimal")
        self.assertIsNone(second["subsystem"])
        self.assertIsNone(second["pid"])
        self.assertTrue(any("invalid JSON" in note for note in result["warnings"]))

    def test_syslog_style_text_is_parsed_with_a_message_fallback(self):
        source = "\n".join(
            [
                "2025-02-03 10:11:12.123456+0000  localhost kernel[0]: "
                "(Kernel) [com.apple.kernel:default] boot done",
                "2025-02-03 10:11:13Z  macbook syncagent[91]: plain line",
                "not a syslog record",
            ]
        )

        result = parse_log_export(source)

        self.assertEqual(result["format"], "syslog")
        self.assertEqual(result["fallback"], 1)
        self.assertEqual(len(result["events"]), 3)
        first = result["events"][0]
        self.assertEqual(first["timestamp"], "2025-02-03 10:11:12.123456+0000")
        self.assertEqual(first["process"], "kernel")
        self.assertEqual(first["pid"], 0)
        self.assertEqual(first["library"], "Kernel")
        self.assertEqual(first["subsystem"], "com.apple.kernel")
        self.assertEqual(first["category"], "default")
        self.assertEqual(first["message"], "boot done")
        self.assertEqual(first["raw"], source.splitlines()[0])
        second = result["events"][1]
        self.assertEqual(second["process"], "syncagent")
        self.assertEqual(second["pid"], 91)
        self.assertIsNone(second["subsystem"])
        self.assertEqual(second["message"], "plain line")
        self.assertEqual(result["events"][2]["message"], "not a syslog record")

    def test_mixed_export_and_json_array_are_accepted(self):
        source = "\n".join(
            [
                json.dumps({"message": "json record", "subsystem": "com.example.a"}),
                "2025-02-03 10:11:13Z  host daemon[9]: syslog record",
            ]
        )
        mixed = parse_log_export(source)
        self.assertEqual(mixed["format"], "mixed")
        self.assertEqual(len(mixed["events"]), 2)

        array = json.dumps(
            [{"message": "one"}, {"message": "two", "subsystem": "com.example.b"}],
            indent=2,
        )
        parsed = parse_log_export(array)
        self.assertEqual(parsed["format"], "json")
        self.assertEqual([event["message"] for event in parsed["events"]], ["one", "two"])

    def test_empty_input_and_event_limit(self):
        self.assertEqual(parse_log_export("  \n")["format"], "empty")
        source = "\n".join(json.dumps({"message": str(n)}) for n in range(4))
        limited = parse_log_export(source, max_events=2)
        self.assertEqual(len(limited["events"]), 2)
        self.assertTrue(limited["truncated"])


class GroupingTests(unittest.TestCase):
    def test_groups_by_subsystem_with_a_deterministic_unknown_bucket(self):
        events = parse_log_export(
            "\n".join(
                [
                    json.dumps({"message": "b", "subsystem": "com.example.b"}),
                    json.dumps({"message": "missing"}),
                    json.dumps({"message": "a", "subsystem": "com.example.a"}),
                    json.dumps({"message": "b2", "subsystem": "com.example.b"}),
                ]
            )
        )["events"]
        original = [dict(event) for event in events]

        grouped = group_by_subsystem(events + ["not a mapping"])

        self.assertEqual(list(grouped), [UNKNOWN_SUBSYSTEM, "com.example.a", "com.example.b"])
        self.assertEqual(len(grouped["com.example.b"]), 2)
        self.assertEqual([e["message"] for e in grouped[UNKNOWN_SUBSYSTEM]], ["missing"])
        self.assertEqual(
            summarize_subsystems(events),
            {"com.example.a": 1, "com.example.b": 2, UNKNOWN_SUBSYSTEM: 1},
        )
        self.assertEqual(events, original)
        grouped["com.example.a"].clear()
        self.assertEqual(events[2]["message"], "a")


class LogarchiveTests(unittest.TestCase):
    XML_PLIST = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<plist version="1.0"><dict>\n'
        b"<key>CreationDate</key><date>2025-02-03T10:11:12Z</date>\n"
        b"<key>StartDate</key><string>2025-02-03T10:11:12.123456+0000</string>\n"
        b"<key>EndDate</key><string>2025-02-03T11:00:00Z</string>\n"
        b"<key>TimeZone</key><string>America/Sao_Paulo</string>\n"
        b"<key>Version</key><integer>3</integer>\n"
        b"</dict></plist>"
    )

    def test_xml_plist_keeps_original_timestamp_strings(self):
        result = parse_logarchive_plist(self.XML_PLIST)

        self.assertEqual(result["plist_format"], "xml")
        self.assertEqual(result["properties"]["StartDate"], "2025-02-03T10:11:12.123456+0000")
        self.assertEqual(result["timestamps"]["start"], "2025-02-03T10:11:12.123456+0000")
        self.assertEqual(result["timestamps"]["end"], "2025-02-03T11:00:00Z")
        self.assertEqual(result["timestamps"]["created"], "2025-02-03T10:11:12Z")
        self.assertEqual(result["timestamps"]["timezone"], "America/Sao_Paulo")
        self.assertEqual(result["timestamp_keys"]["start"], "StartDate")
        self.assertEqual(result["raw_timestamp_values"]["CreationDate"], "2025-02-03T10:11:12Z")
        self.assertEqual(result["properties"]["Version"], 3)

    def test_binary_plist_dates_are_utc_without_local_conversion(self):
        payload = plistlib.dumps(
            {
                # plist dates are UTC by definition; plistlib rejects aware datetimes.
                "CreationDate": datetime(2025, 2, 3, 10, 11, 12, 123000),
                "UUID": "ABC-123",
            },
            fmt=plistlib.FMT_BINARY,
        )

        result = parse_logarchive_plist(payload)

        self.assertEqual(result["plist_format"], "binary")
        self.assertEqual(result["timestamps"]["created"], "2025-02-03T10:11:12.123000Z")
        self.assertEqual(result["properties"]["UUID"], "ABC-123")
        self.assertEqual(result["raw_timestamp_values"], {})
        with self.assertRaisesRegex(ValueError, "invalid plist"):
            parse_logarchive_plist(b"not a plist")

    def test_reads_directory_plists_in_a_fixed_order(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "case.logarchive"
            archive.mkdir()
            (archive / "Info.plist").write_bytes(self.XML_PLIST)
            (archive / "Metadata.plist").write_bytes(
                plistlib.dumps(
                    {
                        "StartDate": "overwritten-by-info-plist",
                        "Source": "macbook.local",
                    }
                )
            )
            (archive / "Broken.plist").write_bytes(b"not a plist")

            result = read_logarchive_metadata(archive)

        self.assertEqual(result["sources"], ["Info.plist", "Metadata.plist"])
        self.assertEqual(result["source_plist"], "Info.plist")
        self.assertEqual(result["plist_format"], "xml")
        self.assertEqual(result["timestamps"]["start"], "2025-02-03T10:11:12.123456+0000")
        self.assertEqual(result["properties"]["Source"], "macbook.local")
        self.assertEqual(result["warnings"], [])

        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "broken.logarchive"
            broken.mkdir()
            (broken / "Info.plist").write_bytes(b"not a plist")
            broken_result = read_logarchive_metadata(broken)
            self.assertEqual(broken_result["sources"], [])
            self.assertTrue(any("Info.plist" in note for note in broken_result["warnings"]))

    def test_missing_path_raises_and_empty_directory_is_tolerated(self):
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory) / "empty.logarchive"
            empty.mkdir()
            result = read_logarchive_metadata(empty)
            self.assertEqual(result["properties"], {})
            self.assertTrue(any("no plist found" in note for note in result["warnings"]))
            with self.assertRaisesRegex(FileNotFoundError, "does not exist"):
                read_logarchive_metadata(Path(directory) / "missing.logarchive")


class FSEventsTests(unittest.TestCase):
    def test_flag_values_follow_fsevents_header(self):
        self.assertEqual(STREAM_FLAGS["RootChanged"], 0x00000020)
        self.assertEqual(ITEM_FLAGS["ItemCreated"], 0x00000100)
        self.assertEqual(ITEM_FLAGS["ItemRemoved"], 0x00000200)
        self.assertEqual(ITEM_FLAGS["ItemIsFile"], 0x00010000)
        self.assertEqual(ITEM_FLAGS["ItemIsDir"], 0x00020000)
        self.assertEqual(ITEM_FLAGS["ItemIsHardlink"], 0x00100000)
        self.assertEqual(ITEM_FLAGS["ItemCloned"], 0x00400000)

    def test_decodes_stream_and_item_flags_without_guessing_ambiguous_bits(self):
        self.assertEqual(
            decode_flags(0x00000031),
            ["MustScanSubDirs", "HistoryDone", "RootChanged"],
        )
        self.assertEqual(
            decode_flags(0x00010301, file_events=True),
            ["ItemCreated", "ItemRemoved", "ItemIsFile"],
        )
        self.assertEqual(
            decode_flags("ItemCreated|ItemIsDir"), ["ItemCreated", "ItemIsDir"]
        )
        self.assertEqual(
            decode_flags("kFSEventStreamEventFlagItemRemoved, ItemIsDir"),
            ["ItemRemoved", "ItemIsDir"],
        )
        self.assertEqual(decode_flags(["ItemRemoved", 0x20000]), ["ItemRemoved", "ItemIsDir"])

    def test_item_cloned_is_decoded_without_file_events_hint(self):
        self.assertEqual(decode_flags(0x00400000), ["ItemCloned"])
        self.assertEqual(decode_flags(0x00400000, file_events=True), ["ItemCloned"])

    def test_json_dump_and_directory_changes(self):
        source = "\n".join(
            [
                json.dumps(
                    {
                        "eventId": 1,
                        "timestamp": "2025-02-03T10:11:12Z",
                        "flags": "ItemCreated|ItemIsDir",
                        "path": "/Users/ana/Documents/Case",
                    }
                ),
                json.dumps(
                    {
                        "eventId": 2,
                        "timestamp": "2025-02-03T10:11:13Z",
                        "flags": 0x10200,
                        "path": "/Users/ana/Documents/Case/report.txt",
                    }
                ),
                json.dumps(
                    {
                        "eventId": 3,
                        "timestamp": "2025-02-03T10:11:14Z",
                        "flags": "ItemRenamed|ItemIsDir",
                        "path": "/Users/ana/Documents/Case/Old",
                        "newPath": "/Users/ana/Documents/Case/New",
                    }
                ),
                json.dumps(
                    {
                        "eventId": 4,
                        "timestamp": "2025-02-03T10:11:15Z",
                        "flags": "ItemRemoved",
                        "path": "/Users/ana/Documents/Case/tmp",
                    }
                ),
                "{bad",
            ]
        )

        parsed = parse_fsevents(source)

        self.assertEqual(parsed["format"], "json")
        self.assertEqual(parsed["skipped"], 1)
        self.assertEqual(len(parsed["events"]), 4)
        self.assertTrue(parsed["events"][1]["is_dir"] is False)
        changes = directory_changes(parsed)
        self.assertEqual(
            [change["path"] for change in changes],
            ["/Users/ana/Documents/Case", "/Users/ana/Documents/Case/Old"],
        )
        self.assertEqual([change["action"] for change in changes], ["created", "renamed"])
        self.assertEqual(changes[0]["actions"], ["created"])
        self.assertEqual(changes[0]["parent"], "/Users/ana/Documents")
        self.assertEqual(changes[0]["event_id"], 1)
        self.assertEqual(changes[1]["destination"], "/Users/ana/Documents/Case/New")

    def test_text_dump_supports_full_and_short_records(self):
        source = "\n".join(
            [
                "5 | 2025-02-03T10:11:16Z | 0x20200 | /Users/ana/Documents/Case/Archive",
                "2025-02-03T10:11:17Z | ItemRemoved|ItemIsDir | /Users/ana/Documents/Case/Empty",
                "unreadable",
            ]
        )

        parsed = parse_fsevents(source)

        self.assertEqual(parsed["format"], "text")
        self.assertEqual(parsed["skipped"], 1)
        self.assertEqual(parsed["events"][0]["event_id"], 5)
        self.assertEqual(parsed["events"][0]["flag_names"], ["ItemRemoved", "ItemIsDir"])
        self.assertIsNone(parsed["events"][1]["event_id"])
        self.assertEqual(len(directory_changes(parsed)), 2)

    def test_explicit_directory_flag_and_sorting_of_missing_timestamps(self):
        events = [
            {"path": "/case/later", "is_dir": True, "flag_names": [], "timestamp": None},
            {"path": "/case/dir", "is_dir": True, "flags": 0x20200, "flag_names": ["ItemRemoved", "ItemIsDir"], "timestamp": "2025-02-03T10:11:12Z"},
            {"path": "/case/file.txt", "is_dir": False, "flag_names": ["ItemRemoved"]},
            {"is_dir": True, "flag_names": ["ItemCreated"]},
        ]

        changes = directory_changes(events)

        self.assertEqual([change["path"] for change in changes], ["/case/dir", "/case/later"])
        self.assertEqual(changes[0]["action"], "removed")
        self.assertEqual(changes[1]["action"], "observed")
        self.assertIsNone(changes[1]["timestamp"])
        self.assertEqual(directory_changes([]), [])


if __name__ == "__main__":
    unittest.main()
