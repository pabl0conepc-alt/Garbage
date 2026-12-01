"""Tests for the offline Git reporting verbs: explain, export, report, track."""

import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from garbage_intel import git_reporting as gr
from garbage_intel.git_reporting import ValidationError


def sample_snapshot():
    return {
        "root": "evidence/case-01",
        "objects": {
            "aaa111": {"type": "commit", "size": 120, "source": "loose"},
            "bbb222": {"type": "blob", "size": 64, "source": "pack"},
        },
        "refs": {"refs/heads/main": "aaa111"},
        "packed_refs": {"refs/tags/v1": "bbb222"},
        "packs": {"pack-abc": b"PACK\x00\x00\x00\x02"},
        "issues": [
            {"code": "MALFORMED_INPUT", "subject": "ccc333", "detail": "bad header"},
        ],
        "totals": {"objects": 2, "refs": 2},
        "notes": ["inventory completed"],
        "valid": True,
    }


class ExplanationTests(unittest.TestCase):
    def test_statements_carry_reason_codes_and_provenance(self):
        result = gr.explain_git(sample_snapshot())
        self.assertEqual(result["format"], "git-explanation")
        self.assertGreater(result["statement_count"], 0)
        self.assertEqual(result["statement_count"], len(result["statements"]))
        for statement in result["statements"]:
            self.assertTrue(statement["reason_codes"], statement)
            self.assertTrue(all(c in gr.REASON_CODES for c in statement["reason_codes"]))
            self.assertIn("artifact", statement["provenance"])
            self.assertIn("field", statement["provenance"])
            self.assertEqual(len(statement["provenance"]["stable_id"]), 64)
            self.assertNotIn("caused", statement["text"].lower())
        self.assertIn("NO_CAUSAL_INFERENCE", result["reason_codes"])

    def test_no_causal_language(self):
        result = gr.explain_git(sample_snapshot())
        blob = json.dumps(result, ensure_ascii=False).lower()
        for word in gr._CAUSAL_WORDS:
            self.assertNotIn(word, blob, word)

    def test_no_people_or_raw_root_in_output(self):
        snapshot = sample_snapshot()
        snapshot["objects"]["aaa111"]["author"] = "Alice Example"
        snapshot["objects"]["aaa111"]["committer_email"] = "alice@example.test"
        snapshot["refs"]["refs/heads/main"] = "aaa111"
        blob = json.dumps(gr.explain_git(snapshot), ensure_ascii=False)
        self.assertNotIn("Alice", blob)
        self.assertNotIn("alice@example.test", blob)
        self.assertNotIn("evidence/case-01", blob)

    def test_malformed_entries_become_issues_with_reason_codes(self):
        snapshot = sample_snapshot()
        snapshot["objects"]["bad"] = 42
        result = gr.explain_git(snapshot)
        self.assertTrue(result["issues"])
        self.assertTrue(all("reason_code" in i for i in result["issues"]))
        self.assertTrue(all(i["reason_code"] in gr.REASON_CODES for i in result["issues"]))

    def test_input_is_not_mutated(self):
        snapshot = sample_snapshot()
        before = copy.deepcopy(snapshot)
        gr.explain_git(snapshot)
        gr.explain_git(snapshot, max_statements=3)
        self.assertEqual(snapshot, before)

    def test_deterministic(self):
        self.assertEqual(gr.explain_git(sample_snapshot()), gr.explain_git(sample_snapshot()))

    def test_statement_limit_is_bounded(self):
        result = gr.explain_git(sample_snapshot(), max_statements=2)
        self.assertEqual(result["statement_count"], 2)
        self.assertTrue(any(i["reason_code"] == "OUTPUT_BOUNDED" for i in result["issues"]))

    def test_validation_result_statement(self):
        valid = gr.explain_git({"valid": True})
        invalid = gr.explain_git({"valid": False})
        self.assertIn("VALIDATION_PASSED", valid["reason_codes"])
        self.assertIn("VALIDATION_FAILED", invalid["reason_codes"])


class ExportTests(unittest.TestCase):
    def records(self):
        return [
            {"label": "alpha", "value": "=SUM(A1:A2)", "payload": "<b>x</b>"},
            {"label": "beta", "value": "-5", "payload": "a|b"},
        ]

    def test_all_formats_supported(self):
        for fmt in gr.FORMATS:
            with self.subTest(fmt=fmt):
                result = gr.export_git(self.records(), format=fmt)
                self.assertEqual(result["format"], fmt)
                self.assertIsInstance(result["content"], str)
                self.assertTrue(result["content"])
                self.assertEqual(result["row_count"], 2)

    def test_json_is_sorted_and_deterministic(self):
        a = gr.export_git(self.records(), format="json")["content"]
        b = gr.export_git(self.records(), format="json")["content"]
        self.assertEqual(a, b)
        self.assertLess(a.index('"label"'), a.index('"payload"'))
        self.assertLess(a.index('"payload"'), a.index('"value"'))
        parsed = json.loads(a)
        self.assertEqual(parsed["columns"], ["label", "payload", "value"])

    def test_json_lines_one_object_per_row(self):
        content = gr.export_git(self.records(), format="jsonl")["content"]
        lines = [line for line in content.splitlines() if line]
        self.assertEqual(len(lines), 2)
        for line in lines:
            obj = json.loads(line)
            self.assertEqual(set(obj), {"label", "payload", "value"})

    def test_csv_is_formula_safe(self):
        content = gr.export_git(self.records(), format="csv")["content"]
        self.assertIn("'=SUM(A1:A2)", content)
        self.assertIn("'-5", content)

    def test_html_escapes_values(self):
        content = gr.export_git(self.records(), format="html")["content"]
        self.assertNotIn("<b>x</b>", content)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", content)
        self.assertTrue(content.startswith("<table>"))

    def test_markdown_escapes_values(self):
        content = gr.export_git(self.records(), format="markdown")["content"]
        self.assertIn("a\\|b", content)
        self.assertIn("\\<b\\>x\\</b\\>", content)
        self.assertIn("| --- | --- | --- |", content)

    def test_people_fields_omitted(self):
        records = [
            {"oid": "aaa", "author": "Bob", "committer_name": "Carol",
             "username": "bobby", "email": "b@example.test", "type": "commit"}
        ]
        for fmt in gr.FORMATS:
            with self.subTest(fmt=fmt):
                content = gr.export_git(records, format=fmt)["content"]
                for secret in ("Bob", "Carol", "bobby", "b@example.test"):
                    self.assertNotIn(secret, content)

    def test_deterministic_row_ordering(self):
        records = [{"id": "z"}, {"id": "a"}, {"id": "m"}]
        first = gr.export_git(records, format="jsonl")["content"]
        second = gr.export_git(list(reversed(records)), format="jsonl")["content"]
        self.assertEqual(first, second)

    def test_unknown_format_rejected(self):
        with self.assertRaises(ValidationError):
            gr.export_git([], format="xml")

    def test_row_and_column_limits(self):
        records = [{"c%d" % i: i for i in range(10)} for _ in range(20)]
        result = gr.export_git(records, format="jsonl", max_rows=3, max_columns=4)
        self.assertEqual(result["row_count"], 3)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["columns"]), 4)
        self.assertIn("OUTPUT_BOUNDED", result["reason_codes"])

    def test_control_characters_removed(self):
        content = gr.export_git([{"v": "a\x00b\x07c"}], format="json")["content"]
        self.assertNotIn("\x00", content)
        self.assertNotIn("\x07", content)


class ReportTests(unittest.TestCase):
    def test_sections_are_validated_and_ordered(self):
        report = gr.git_report_sections("limitations,summary", snapshot=sample_snapshot())
        self.assertEqual(report["order"], ["summary", "limitations"])
        self.assertEqual(set(report["sections"]), {"summary", "limitations"})

    def test_unknown_section_rejected(self):
        with self.assertRaises(ValidationError):
            gr.git_report_sections("summary,people", snapshot=sample_snapshot())

    def test_all_sections_present_by_default(self):
        report = gr.git_report_sections(snapshot=sample_snapshot())
        self.assertEqual(report["order"], list(gr.SECTIONS))
        self.assertEqual(report["section_count"], len(gr.SECTIONS))

    def test_method_statement_is_generated_from_supplied_data(self):
        report = gr.git_report_sections(snapshot=sample_snapshot())
        method = report["method_statement"]
        self.assertIn("2 objects", method)
        self.assertIn("2 references", method)
        self.assertIn("1 packs", method)
        self.assertIn("1 issues", method)
        self.assertIn("no causal relationship", method)
        self.assertEqual(report["sections"]["methodology"]["statement"], method)

    def test_method_statement_tracks_different_data(self):
        report = gr.git_report_sections(snapshot={"objects": {"x": b"1"}, "valid": False})
        method = report["method_statement"]
        self.assertIn("1 objects", method)
        self.assertIn("0 references", method)
        self.assertIn("reported as not valid", method)

    def test_report_is_bounded_and_people_free(self):
        snapshot = sample_snapshot()
        snapshot["objects"]["aaa111"]["author"] = "Alice"
        report = gr.git_report_sections(snapshot=snapshot, max_items=1)
        self.assertEqual(len(report["sections"]["objects"]["items"]), 1)
        self.assertTrue(report["sections"]["objects"]["truncated"])
        blob = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("Alice", blob)
        self.assertNotIn("evidence/case-01", blob)

    def test_report_deterministic(self):
        self.assertEqual(
            gr.git_report_sections(snapshot=sample_snapshot()),
            gr.git_report_sections(snapshot=sample_snapshot()),
        )


class TrackingTests(unittest.TestCase):
    def test_detects_added_removed_and_changed(self):
        before = {
            "objects": {"a": b"1", "b": b"2"},
            "refs": {"refs/heads/main": "a"},
        }
        after = {
            "objects": {"a": b"9", "c": b"3"},
            "refs": {"refs/heads/main": "a", "refs/heads/dev": "c"},
        }
        result = gr.track_git([before, after])
        self.assertEqual(result["check_count"], 1)
        kinds = {(c["artifact"], c["kind"]) for c in result["changes"]}
        self.assertIn(("objects", "changed"), kinds)
        self.assertIn(("objects", "removed"), kinds)
        self.assertIn(("objects", "added"), kinds)
        self.assertIn(("refs", "added"), kinds)
        self.assertTrue(all(c["reason_code"] == "CHANGE_OBSERVED" for c in result["changes"]))

    def test_no_scheduler_or_timestamps(self):
        result = gr.track_git([sample_snapshot(), sample_snapshot()])
        blob = json.dumps(result, ensure_ascii=False)
        self.assertNotRegex(blob, r"\d{4}-\d{2}-\d{2}T")
        self.assertTrue(any("no scheduler" in n.lower() for n in result["notes"]))
        self.assertTrue(any("no cause" in n.lower() for n in result["notes"]))

    def test_identical_snapshots_produce_no_changes(self):
        result = gr.track_git([sample_snapshot(), sample_snapshot()])
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["checks"][0]["change_count"], 0)

    def test_requires_two_snapshots(self):
        result = gr.track_git([sample_snapshot()])
        self.assertEqual(result["check_count"], 0)
        self.assertTrue(any("two snapshots" in n.lower() for n in result["notes"]))

    def test_multiple_checks(self):
        a = {"objects": {"a": b"1"}}
        b = {"objects": {"a": b"2"}}
        c = {"objects": {"a": b"3"}}
        result = gr.track_git([a, b, c])
        self.assertEqual(result["check_count"], 2)
        self.assertEqual([check["check"] for check in result["checks"]], [0, 1])

    def test_issue_changes_are_tracked(self):
        before = {"issues": [{"code": "MALFORMED_INPUT", "subject": "x"}]}
        after = {"issues": []}
        result = gr.track_git([before, after])
        self.assertTrue(any(c["kind"] == "resolved" for c in result["changes"]))

    def test_input_not_mutated(self):
        before = sample_snapshot()
        after = sample_snapshot()
        before_copy, after_copy = copy.deepcopy(before), copy.deepcopy(after)
        gr.track_git([before, after])
        self.assertEqual(before, before_copy)
        self.assertEqual(after, after_copy)

    def test_change_limit(self):
        before = {"objects": {str(i): b"1" for i in range(20)}}
        after = {}
        result = gr.track_git([before, after], max_changes=3)
        self.assertEqual(len(result["changes"]), 3)
        self.assertTrue(result["truncated"])


class HelperTests(unittest.TestCase):
    def test_stable_id_is_deterministic_and_order_insensitive_for_mappings(self):
        self.assertEqual(gr.stable_id({"a": 1, "b": 2}), gr.stable_id({"b": 2, "a": 1}))
        self.assertNotEqual(gr.stable_id({"a": 1}), gr.stable_id({"a": 2}))
        self.assertEqual(len(gr.stable_id({"a": 1})), 64)

    def test_canonical_handles_bytes(self):
        self.assertEqual(gr.canonical({"x": b"\x00\xff"}), {"x": {"__bytes__": "00ff"}})

    def test_parse_sections_empty_means_all(self):
        self.assertEqual(gr.parse_sections(None), gr.SECTIONS)
        self.assertEqual(gr.parse_sections("all"), gr.SECTIONS)


_HASH_SEED_SCRIPT = """
import json
from garbage_intel import git_reporting as gr
records = [{"oid": "x", "tags": {"zulu", "alpha", "mike"}, "author": "Hidden"}]
snapshot = {"objects": {"x": {"type": "commit", "tags": {"b", "a"}}}}
result = {
    "export": gr.export_git(records, format="json")["content"],
    "explain": gr.explain_git(snapshot),
    "stable_id": gr.stable_id({"s": {"b", "a"}}),
}
print(json.dumps(result, sort_keys=True, ensure_ascii=False))
"""

_REPO_ROOT = Path(__file__).resolve().parents[1]


class HashSeedDeterminismTests(unittest.TestCase):
    """Sets must not leak hash-seed-dependent iteration order into output."""

    def _run_with_seed(self, seed):
        env = os.environ.copy()
        env["PYTHONHASHSEED"] = seed
        env["PYTHONPATH"] = os.pathsep.join(
            part for part in (str(_REPO_ROOT), env.get("PYTHONPATH", "")) if part
        )
        process = subprocess.run(
            [sys.executable, "-c", _HASH_SEED_SCRIPT],
            cwd=str(_REPO_ROOT), env=env, capture_output=True, text=True,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        return process.stdout

    def test_export_normalises_set_to_sorted_list(self):
        content = gr.export_git(
            [{"oid": "x", "tags": {"zulu", "alpha", "mike"}}], format="json"
        )["content"]
        parsed = json.loads(content)
        self.assertEqual(parsed["rows"][0]["tags"], ["alpha", "mike", "zulu"])
        self.assertNotIn("{'", content)

    def test_stable_id_is_insensitive_to_set_insertion_order(self):
        self.assertEqual(gr.stable_id({"s": {"a", "b"}}), gr.stable_id({"s": {"b", "a"}}))
        self.assertEqual(gr.canonical({"s": {"a", "b"}}), {"s": ["a", "b"]})

    def test_byte_identical_output_under_different_hash_seeds(self):
        first = self._run_with_seed("1")
        second = self._run_with_seed("2")
        random_seed = self._run_with_seed("random")
        self.assertEqual(first, second)
        self.assertEqual(first, random_seed)


if __name__ == "__main__":
    unittest.main()
