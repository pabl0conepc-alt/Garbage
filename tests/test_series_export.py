"""Tests for the bounded series export serializers (ETAPA 003 / T008).

The suite checks the four documented guarantees: JSON keeps series identity
and provenance through a round trip, CSV is quoted and formula-safe, Markdown
escapes record content, and every cap is reported through ``truncated``.
It also checks that serializers are pure (no file or network write) and that
bad formats fail closed with ``ValidationError``.
"""

import copy
import csv
import io
import json
import os
import socket
import subprocess
import sys
import unittest
from unittest import mock

from garbage_intel import series_common as common
from garbage_intel import series_export as export


def sample_series():
    """A series mapping with provenance kept separate from the records."""
    return {
        "series_id": "series-001",
        "provenance": [{"system": "EDR", "channel": "process"}],
        "records": [
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "event_id": "e1",
                "kind": "process_start",
                "message": "alpha,beta\nsecond line",
            },
            {
                "timestamp": "2026-01-01T00:01:00Z",
                "event_id": "e2",
                "kind": "process_start",
                "message": "pipe|value *bold* <tag> [ref] back\\slash",
            },
        ],
    }


class JsonRoundTripTests(unittest.TestCase):
    def test_round_trip_preserves_series_id_and_provenance(self):
        source = sample_series()
        text = export.to_json(source)
        parsed = json.loads(text)

        self.assertEqual(parsed["series_id"], "series-001")
        self.assertEqual(parsed["provenance"], source["provenance"])
        self.assertEqual(len(parsed["records"]), 2)

        again = export.to_json(parsed)
        self.assertEqual(again, text)

    def test_deterministic_across_mapping_key_order(self):
        source = sample_series()
        flipped = {
            "records": [
                {key: row[key] for key in reversed(list(row))}
                for row in source["records"]
            ],
            "provenance": source["provenance"],
            "series_id": source["series_id"],
        }
        self.assertEqual(export.to_json(source), export.to_json(flipped))

    def test_series_id_derived_from_records_when_not_supplied(self):
        source = sample_series()
        source.pop("series_id")
        derived = json.loads(export.to_json(source))["series_id"]
        self.assertEqual(len(derived), 64)
        self.assertEqual(derived, common.series_id(source["records"]))

    def test_bytes_input_and_as_bytes_output(self):
        source = sample_series()
        payload = json.dumps(source["records"], sort_keys=True).encode("utf-8")
        text = export.to_json(payload)
        self.assertIsInstance(text, str)
        self.assertEqual(len(json.loads(text)["records"]), 2)

        raw = export.to_json(source, as_bytes=True)
        self.assertIsInstance(raw, bytes)
        self.assertEqual(raw.decode("utf-8"), export.to_json(source))

    def test_shared_result_input_is_accepted(self):
        source = sample_series()
        result = common.Result(totals={"truncated": True})
        result.data = source
        parsed = json.loads(export.to_json(result))
        self.assertEqual(parsed["series_id"], "series-001")
        self.assertTrue(parsed["truncated"])


class CsvSafetyTests(unittest.TestCase):
    def test_commas_and_newlines_are_quoted(self):
        text = export.to_csv(sample_series())
        rows = list(csv.reader(io.StringIO(text)))
        values = [cell for row in rows for cell in row]
        self.assertIn("alpha,beta\nsecond line", values)
        self.assertIn('"alpha,beta\nsecond line"', text)

    def test_formula_like_cells_are_prefixed(self):
        source = sample_series()
        originals = ("=HYPERLINK(\"http://x\")", "+SUM(1)", "-cmd", "@EXEC", "  =cmd")
        source["records"] = [
            {"timestamp": f"2026-01-01T00:0{index}:00Z", "event_id": f"e{index}", "message": value}
            for index, value in enumerate(originals)
        ]
        text = export.to_csv(source)
        rows = list(csv.reader(io.StringIO(text)))
        header = rows[0]
        column = header.index("message")
        cells = [row[column] for row in rows[1:]]
        self.assertEqual(cells, ["'" + value for value in originals])
        for cell in cells:
            self.assertTrue(cell.startswith("'"), cell)
        self.assertNotIn("\n=HYPERLINK", text)

    def test_csv_keeps_series_id_and_provenance_columns(self):
        rows = list(csv.reader(io.StringIO(export.to_csv(sample_series()))))
        header = rows[0]
        self.assertEqual(header[0], "series_id")
        self.assertIn("provenance", header)
        self.assertEqual(rows[1][header.index("series_id")], "series-001")


class MarkdownEscapeTests(unittest.TestCase):
    def test_record_content_is_escaped(self):
        text = export.to_markdown(sample_series())
        self.assertIn("alpha,beta<br>second line", text)
        self.assertIn("pipe\\|value \\*bold\\* \\<tag\\> \\[ref\\] back\\\\slash", text)
        self.assertNotIn("pipe|value", text)
        lines = [line for line in text.splitlines() if line.startswith("|")]
        self.assertEqual(len(lines), 4)  # header, separator, two records

    def test_markdown_alias_and_helpers(self):
        source = sample_series()
        self.assertEqual(export.to_markdown(source), export.exportar(source, fmt="md"))
        self.assertEqual(export.escape_markdown("a|b\nc"), "a\\|b<br>c")
        self.assertEqual(export.csv_cell("=1+1"), "'=1+1")
        self.assertEqual(export.csv_cell("plain"), "plain")


class BoundTests(unittest.TestCase):
    def test_row_cap_sets_truncated_flag(self):
        source = sample_series()
        result = export.exportar_result(source, "json", max_records=1)
        self.assertTrue(result.truncated)
        self.assertEqual(result.row_count, 1)
        self.assertTrue(result.result.totals["truncated"])
        parsed = json.loads(result.content)
        self.assertTrue(parsed["truncated"])
        self.assertEqual(len(parsed["records"]), 1)

    def test_markdown_row_cap_adds_bounded_note(self):
        result = export.exportar_result(sample_series(), "markdown", max_records=1)
        self.assertTrue(result.truncated)
        self.assertIn("TRUNCATED", result.content)
        self.assertIsInstance(result.content, str)

    def test_byte_cap_sets_truncated_flag(self):
        result = export.exportar_result(sample_series(), "csv", max_bytes=180)
        self.assertTrue(result.truncated)
        self.assertLessEqual(len(result.content.encode("utf-8")), 180)
        self.assertGreaterEqual(result.row_count, 0)

    def test_strict_cap_raises_series_limit_error(self):
        with self.assertRaises(export.SeriesLimitError):
            export.exportar(sample_series(), "json", max_records=1, strict=True)
        self.assertTrue(issubclass(export.SeriesLimitError, ValueError))

    def test_column_cap(self):
        source = sample_series()
        source["records"][0].update({f"field_{index}": index for index in range(12)})
        parsed = json.loads(export.to_json(source, max_columns=3))
        self.assertLessEqual(len(parsed["columns"]), 5)  # series_id + provenance + 3
        self.assertIn("series_id", parsed["columns"])

    def test_input_beyond_shared_event_cap_is_reported(self):
        events = [
            {"timestamp": f"2026-01-01T00:00:00Z", "event_id": f"e{index}"}
            for index in range(20_005)
        ]
        result = export.exportar_result(events, "json")
        self.assertTrue(result.truncated)
        self.assertTrue(result.result.totals["truncated"])


class PurityAndValidationTests(unittest.TestCase):
    def test_unknown_format_raises_validation_error(self):
        for value in ("xml", "", None, 7):
            with self.subTest(value=value), self.assertRaises(export.ValidationError):
                export.exportar(sample_series(), value)
        self.assertIs(export.ValidationError, common.ValidationError)

    def test_bad_arguments_fail_closed(self):
        with self.assertRaises(TypeError):
            export.exportar(sample_series(), "json", max_records="10")
        with self.assertRaises(ValueError):
            export.exportar(sample_series(), "json", max_columns=0)
        with self.assertRaises(export.ValidationError):
            export.exportar(42, "json")
        with self.assertRaises(export.ValidationError):
            export.exportar(sample_series(), "json", columns="not-a-sequence")

    def test_serializers_only_return_text_and_never_write(self):
        source = sample_series()
        with mock.patch("builtins.open", side_effect=AssertionError("file write")), \
                mock.patch("socket.socket", side_effect=AssertionError("network")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("subprocess")):
            for fmt in ("json", "csv", "markdown"):
                for as_bytes in (False, True):
                    content = export.exportar(source, fmt, as_bytes=as_bytes)
                    self.assertIsInstance(content, bytes if as_bytes else str)

    def test_input_is_never_mutated(self):
        source = sample_series()
        snapshot = copy.deepcopy(source)
        for fmt in ("json", "csv", "markdown"):
            export.exportar(source, fmt)
        self.assertEqual(source, snapshot)

    def test_people_fields_are_omitted(self):
        source = sample_series()
        source["records"][0].update({"user": "alice", "email": "a@example.test", "author": "Bob"})
        text = export.to_json(source)
        for token in ("alice", "a@example.test", "Bob", '"user"', '"email"', '"author"'):
            self.assertNotIn(token, text)

    def test_empty_series_is_valid(self):
        result = export.exportar_result([], "json")
        self.assertFalse(result.truncated)
        self.assertEqual(json.loads(result.content)["records"], [])
        self.assertTrue(result.valid)

    def test_catalog_entries_keep_their_series_ids(self):
        from garbage_intel import series_catalog

        events = [
            {"timestamp": "2026-01-01T00:00:00Z", "event_id": "e1", "source": "EDR", "raw": "a"},
            {"timestamp": "2026-01-01T00:01:00Z", "event_id": "e2", "source": "EDR", "raw": "b"},
        ]
        catalog = series_catalog.inventory_series(events)
        text = export.to_json(catalog)
        identifier = catalog["series"][0]["series_id"]
        self.assertIn(identifier, text)
        self.assertIn("provenance", text)

    def test_export_result_exposes_content_and_contract_result(self):
        result = export.export_result(sample_series(), "markdown")
        self.assertIsInstance(result.content, str)
        self.assertIsInstance(result.as_dict(), dict)
        self.assertIsInstance(result.result, common.Result)
        for note in export._STANDARD_NOTES:
            self.assertIn(note, result.notes)
        self.assertFalse(result.truncated)
        self.assertNotIn("TRUNCATED", result.content)


class AdversarialRegressionTests(unittest.TestCase):
    """Bugs found by trying to break the export contract."""

    def test_max_text_applies_to_every_format_and_sets_truncated(self):
        source = {"series_id": "s", "records": [{"event_id": "e1", "message": "x" * 50}]}
        for fmt in ("json", "csv", "markdown"):
            with self.subTest(fmt=fmt):
                result = export.exportar_result(source, fmt, max_text=8)
                self.assertTrue(result.truncated, fmt)
                self.assertTrue(result.totals["truncated"], fmt)
                self.assertTrue(any("TRUNCATED" in note for note in result.notes), fmt)
                # Markdown escapes the square brackets in the truncation mark.
                marker = (r"… \[truncated\]" if fmt == "markdown"
                          else export.TRUNCATION_MARK)
                self.assertIn(marker, result.content)
        parsed = json.loads(export.exportar(source, "json", max_text=8))
        self.assertTrue(parsed["records"][0]["message"].endswith(export.TRUNCATION_MARK))

    def test_set_fields_are_json_ready_and_order_independent(self):
        source = {"event_id": "e1", "timestamp": "2026-01-01T00:00:00Z",
                  "tags": {"c", "a", "b"}}
        as_set = export.to_json([source])
        as_list = export.to_json([dict(source, tags=["a", "b", "c"])])
        self.assertEqual(as_set, as_list)
        self.assertEqual(json.loads(as_set)["series_id"],
                         json.loads(as_list)["series_id"])
        self.assertIsInstance(json.loads(as_set), dict)

    def test_deterministic_under_hash_seed(self):
        script = (
            "import hashlib\n"
            "from garbage_intel import series_export as ex\n"
            "events=[{'event_id':'e1','timestamp':'2026-01-01T00:00:00Z',"
            "'tags':{'b','a','c','d','e'}}]\n"
            "print(hashlib.sha256(ex.to_json(events).encode()).hexdigest())\n"
        )
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        digests = []
        for seed in ("1", "2"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            proc = subprocess.run([sys.executable, "-c", script], cwd=root,
                                  env=env, capture_output=True, text=True, check=True)
            digests.append(proc.stdout.strip())
        self.assertEqual(digests[0], digests[1])
        self.assertTrue(digests[0])

    def test_formula_guard_covers_unicode_whitespace(self):
        for value in ("\u00a0=1+1", "\u2003@EXEC", " \t\r\n-1"):
            with self.subTest(value=value):
                self.assertTrue(export.csv_cell(value).startswith("'"))
        source = {"series_id": "s", "records": [{"event_id": "e1",
                  "message": "\u00a0=HYPERLINK(\"http://x\")"}]}
        rows = list(csv.reader(io.StringIO(export.to_csv(source))))
        self.assertEqual(rows[1][rows[0].index("message")],
                         "'" + "\u00a0=HYPERLINK(\"http://x\")")

    def test_markdown_header_content_is_escaped(self):
        source = {"series_id": "s", "records": [
            {"event_id": "e1", "a*b": "v", "<x>": "y", "back\\slash": "z"},
        ]}
        header = export.to_markdown(source).splitlines()[0]
        self.assertIn(r"a\*b", header)
        self.assertIn(r"\<x\>", header)
        self.assertIn(r"back\\slash", header)
        self.assertIn("series_id", header)  # generated name keeps its underscore

    def test_unknown_format_errors_through_every_alias(self):
        source = sample_series()
        for call in (
            lambda: export.exportar(source, "xml"),
            lambda: export.to_json(source, fmt="xml"),
            lambda: export.exportar_result(source, fmt="NOT_A_FORMAT"),
            lambda: export.validate_format(7),
        ):
            with self.assertRaises(export.ValidationError):
                call()
        self.assertEqual(export.validate_format(" Md "), "markdown")

    def test_column_cap_is_reported(self):
        source = sample_series()
        source["records"][0].update({f"field_{index}": index for index in range(12)})
        result = export.exportar_result(source, "json", max_columns=3)
        self.assertTrue(result.truncated)
        self.assertTrue(result.totals["truncated"])
        self.assertLessEqual(len(json.loads(result.content)["columns"]), 5)

    def test_issue_cap_is_reported(self):
        events = [{"event_id": f"e{index}", "timestamp": "not-a-timestamp"}
                  for index in range(150)]
        result = export.exportar_result(events, "json")
        self.assertEqual(export.MAX_ISSUES, len(result.issues))
        self.assertTrue(result.truncated)
        self.assertTrue(any("TRUNCATED" in note for note in result.notes))

    def test_more_people_field_aliases_are_omitted(self):
        source = sample_series()
        source["records"][0].update({
            "user_id": "u-1", "fullname": "Alice", "EmailAddress": "a@example.test",
            "created_by": "Bob", "owner_id": "o-1",
        })
        text = export.to_json(source)
        for token in ("u-1", "Alice", "a@example.test", "Bob", "o-1",
                      "user_id", "fullname", "EmailAddress", "created_by", "owner_id"):
            self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main()
