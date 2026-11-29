"""W3-23a: operator workbench support logic, ideas G-1101..G-1117.

Runs only this module::

    python3 -m unittest discover -s tests -p 'test_w3_23a.py' -v

No files are opened, no server is started and no external package is used.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch

from garbage_intel import operator_workbench as ow
from garbage_intel.errors import PayloadTooLargeError, ValidationError

STAMP = "2026-11-29T12:00:00Z"


def panels(*names: str) -> list[dict]:
    return [{"name": name, "pinned": False, "side": "left", "order": index, "width": None, "height": None}
            for index, name in enumerate(names)]


class BinaryComparisonTests(unittest.TestCase):
    def test_equal_inputs_produce_one_equal_hunk_and_digests(self):
        result = ow.compare_binary(b"\x00\x01\x02" * 5, bytearray(b"\x00\x01\x02" * 5))
        self.assertTrue(result["equal"])
        self.assertEqual(result["counts"]["equal"], 1)
        self.assertEqual(result["hunks"][0]["left_length"], 15)
        self.assertEqual(result["left_sha256"], result["right_sha256"])

    def test_changed_bytes_are_reported_with_exact_offsets(self):
        result = ow.compare_binary(b"abcXYZ123", b"abcABC123", block_bytes=4)
        changed = [hunk for hunk in result["hunks"] if hunk["kind"] == "changed"]
        self.assertEqual(len(changed), 1)
        self.assertEqual((changed[0]["left_offset"], changed[0]["right_offset"]), (3, 3))
        self.assertEqual(changed[0]["left_preview"], "58 59 5A")
        self.assertEqual(changed[0]["right_preview"], "41 42 43")
        self.assertFalse(result["equal"])

    def test_insertion_and_deletion_keep_both_alignments(self):
        result = ow.compare_binary(b"AAB", b"AB", block_bytes=1)
        self.assertEqual(result["counts"]["left_only"], 1)
        self.assertEqual(sum(hunk["left_length"] for hunk in result["hunks"]), 3)
        self.assertEqual(sum(hunk["right_length"] for hunk in result["hunks"]), 2)
        insert = ow.compare_binary(b"AB", b"AAB", block_bytes=1)
        self.assertEqual(insert["counts"]["right_only"], 1)
        self.assertEqual([h for h in insert["hunks"] if h["kind"] == "right_only"][0]["left_preview"], "")

    def test_input_limits_and_types(self):
        with self.assertRaises(ValidationError):
            ow.compare_binary("text", b"bytes")
        with self.assertRaises(PayloadTooLargeError):
            ow.compare_binary(b"x" * (ow.MAX_COMPARE_BYTES + 1), b"x")
        with self.assertRaises(ValidationError):
            ow.compare_binary(b"a", b"b", block_bytes=0)

    def test_hunk_cap_is_reported(self):
        left = bytes(range(256)) * 2
        right = bytes((value + 1) % 256 for value in left)
        with patch.object(ow, "MAX_DIFF_HUNKS", 1):
            result = ow.compare_binary(left, right, block_bytes=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["hunks"]), 1)


class TextDiffTests(unittest.TestCase):
    def test_lines_have_numbers_and_byte_offsets(self):
        result = ow.diff_text("a\nb\nc\n", "a\nx\nc\n", context=0)
        hunk = result["hunks"][0]
        self.assertEqual(hunk["kind"], "changed")
        self.assertEqual(hunk["left_offset"], 2)
        self.assertEqual(hunk["right_offset"], 2)
        self.assertEqual(hunk["left_lines"][0]["number"], 2)
        self.assertEqual([line["text"] for line in hunk["right_lines"]], ["x"])

    def test_configurable_context_keeps_surrounding_lines(self):
        narrow = ow.diff_text("a\nb\nc\nd\n", "a\nB\nc\nd\n", context=0)
        wide = ow.diff_text("a\nb\nc\nd\n", "a\nB\nc\nd\n", context=2)
        self.assertEqual(len(narrow["hunks"][0]["left_lines"]), 1)
        self.assertEqual(len(wide["hunks"][0]["left_lines"]), 4)

    def test_insertions_and_deletions(self):
        deleted = ow.diff_text("a\nb\nc\n", "a\nc\n", context=0)
        inserted = ow.diff_text("a\nc\n", "a\nb\nc\n", context=0)
        self.assertEqual(deleted["hunks"][0]["kind"], "left_only")
        self.assertEqual(inserted["hunks"][0]["kind"], "right_only")
        self.assertIsNone(deleted["hunks"][0]["right_offset"])
        self.assertIsNone(inserted["hunks"][0]["left_offset"])

    def test_utf8_offsets_count_bytes_and_evidence_text_is_not_profiled(self):
        result = ow.diff_text("x\ncontact@example.com\n", "x\noutro@example.com\n", context=0)
        self.assertEqual(result["hunks"][0]["left_offset"], 2)
        self.assertIn("example.com", result["hunks"][0]["left_lines"][0]["text"])
        with self.assertRaises(ValidationError):
            ow.diff_text("a", "b", encoding="utf-16")

    def test_limits_and_truncation_flag(self):
        with self.assertRaises(PayloadTooLargeError):
            ow.diff_text("a" * (ow.MAX_TEXT_CHARS + 1), "b")
        with self.assertRaises(ValidationError):
            ow.diff_text("a", "b", context=99)
        with patch.object(ow, "MAX_DIFF_HUNKS", 1):
            result = ow.diff_text("a\nb\nc\nd\ne\n", "A\nb\nC\nd\nE\n", context=0)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["hunks"]), 1)


class BookmarkTests(unittest.TestCase):
    def test_bookmark_requires_label_and_ordered_range(self):
        with self.assertRaises(ValidationError):
            ow.make_bookmark(case_id="CASE-1", evidence_ref="file:///x", label="")
        with self.assertRaises(ValidationError):
            ow.make_bookmark(case_id="CASE-1", evidence_ref="file:///x", label="x", start_offset=9, end_offset=2)
        item = ow.make_bookmark(case_id="CASE-1", evidence_ref="note://analyst/1", label="Regiao",
                                note="bytes suspeitos", module="hex", start_offset=4, end_offset=8,
                                digest="a" * 64, at=STAMP, identifier="BM-1")
        self.assertEqual(item.to_dict()["end_offset"], 8)
        self.assertEqual(ow.Bookmark.from_dict(item.to_dict()), item)

    def test_collection_scopes_by_case_and_finds_overlaps(self):
        collection = ow.BookmarkCollection("CASE-1")
        collection.create(evidence_ref="file:///x", label="A", start_offset=10, end_offset=20, identifier="A")
        collection.create(evidence_ref="file:///x", label="B", start_offset=30, end_offset=40, identifier="B")
        collection.create(evidence_ref="file:///y", label="C", module="json", identifier="C")
        self.assertEqual([item["id"] for item in collection.overlapping("file:///x", 19, 31)], ["A", "B"])
        self.assertEqual([item["id"] for item in collection.list(module="json")], ["C"])
        self.assertTrue(collection.remove("B"))
        self.assertFalse(collection.remove("B"))
        foreign = ow.make_bookmark(case_id="CASE-2", evidence_ref="file:///x", label="X", identifier="X")
        with self.assertRaises(ValidationError):
            collection.add(foreign)

    def test_merge_only_same_case_and_json_roundtrip(self):
        first = ow.BookmarkCollection("CASE-1")
        first.create(evidence_ref="file:///x", label="A", identifier="A")
        second = ow.BookmarkCollection("CASE-1")
        second.create(evidence_ref="file:///y", label="B", identifier="B")
        self.assertEqual(len(ow.merge_bookmark_collections([first, second]).list()), 2)
        other = ow.BookmarkCollection("CASE-2")
        with self.assertRaises(ValidationError):
            ow.merge_bookmark_collections([first, other])
        restored = ow.BookmarkCollection.from_json(first.to_json())
        self.assertEqual(restored.case_id, "CASE-1")
        self.assertEqual(restored.list()[0]["id"], "A")

    def test_personal_data_in_labels_is_rejected(self):
        with self.assertRaises(ValidationError):
            ow.make_bookmark(case_id="CASE-1", evidence_ref="file:///x", label="user@example.com")
        with self.assertRaises(ValidationError):
            ow.make_bookmark(case_id="CASE-1", evidence_ref="file:///x", label="123.456.789-01")


class RecentItemsTests(unittest.TestCase):
    def test_most_recent_first_module_filter_and_dedup(self):
        recent = ow.RecentExaminations()
        recent.record(ref="file:///a", module="hex", label="A", at="2026-11-29T10:00:00Z")
        recent.record(ref="file:///b", module="json", label="B", at="2026-11-29T11:00:00Z")
        recent.record(ref="file:///a", module="hex", label="A", at="2026-11-29T12:00:00Z")
        self.assertEqual([item["ref"] for item in recent.list()], ["file:///a", "file:///b"])
        self.assertEqual(recent.list()[0]["visits"], 2)
        self.assertEqual([item["ref"] for item in recent.list(module="json")], ["file:///b"])
        self.assertEqual(recent.clear(module="json"), 1)
        self.assertEqual(len(recent.list()), 1)

    def test_capacity_and_json_roundtrip(self):
        recent = ow.RecentExaminations.from_json(ow.RecentExaminations().to_json())
        for index in range(ow.MAX_RECENT + 5):
            recent.record(ref=f"file:///{index}", module="hex", label=f"item-{index}",
                          at=f"2026-11-29T{(index // 60) % 24:02d}:{index % 60:02d}:00Z")
        self.assertEqual(len(recent.list(limit=ow.MAX_RECENT)), ow.MAX_RECENT)
        restored = ow.RecentExaminations.from_json(recent.to_json())
        self.assertEqual(len(restored.list(limit=ow.MAX_RECENT)), ow.MAX_RECENT)


class NavigationHistoryTests(unittest.TestCase):
    def test_back_forward_and_branch_truncation(self):
        history = ow.NavigationHistory()
        self.assertIsNone(history.current())
        history.visit(kind="evidence", ref="file:///a", label="A", at="2026-11-29T10:00:00Z")
        history.visit(kind="source", ref="note://analyst/b", label="B", module="intel", at="2026-11-29T11:00:00Z")
        self.assertEqual(history.back()["label"], "A")
        self.assertEqual(history.forward()["label"], "B")
        self.assertEqual(history.back()["label"], "A")
        history.visit(kind="result", ref="note://analyst/c", label="C", at="2026-11-29T12:00:00Z")
        self.assertIsNone(history.forward())
        self.assertFalse(history.state()["can_forward"])

    def test_validation_and_json_roundtrip(self):
        history = ow.NavigationHistory()
        with self.assertRaises(ValidationError):
            history.visit(kind="person", ref="file:///x", label="X")
        history.visit(kind="evidence", ref="file:///x", label="X", at=STAMP)
        restored = ow.NavigationHistory.from_json(history.to_json())
        self.assertEqual(restored.current()["ref"], "file:///x")
        self.assertEqual(len(restored.entries()), 1)


class TabWorkspaceTests(unittest.TestCase):
    def test_two_tabs_keep_independent_state(self):
        tabs = ow.TabWorkspace()
        first = tabs.open("INV-1", label="Caso A", at=STAMP)
        second = tabs.open("INV-2", label="Caso B", at="2026-11-29T12:00:00Z")
        tabs.set_state(first.id, view="hex", filters={"module": "hex"}, selection=["A"])
        tabs.set_state(second.id, view="json", filters={"module": "json"}, selection=["B"])
        tabs.switch(first.id)
        self.assertEqual(tabs.active()["filters"], {"module": "hex"})
        tabs.switch(second.id)
        self.assertEqual(tabs.active()["filters"], {"module": "json"})
        self.assertEqual(tabs.get(first.id).view, "hex")
        with self.assertRaises(ValidationError):
            tabs.open("INV-3")

    def test_reopen_focuses_existing_tab_close_and_json(self):
        tabs = ow.TabWorkspace()
        tab = tabs.open("INV-1", at=STAMP)
        self.assertEqual(tabs.open("INV-1").id, tab.id)
        restored = ow.TabWorkspace.from_json(tabs.to_json())
        self.assertEqual(restored.active()["investigation_id"], "INV-1")
        self.assertTrue(restored.close(tab.id))
        self.assertIsNone(restored.active())
        with self.assertRaises(ValidationError):
            restored.set_state("missing", view="x")


class CaseComparisonTests(unittest.TestCase):
    def test_shared_and_exclusive_entities_and_evidence(self):
        result = ow.compare_cases(
            {"id": "CASE-1", "entities": ["dom.example", "shared.example"],
             "evidence": [{"id": "e1", "sha256": "a" * 64}, {"id": "only-a"}]},
            {"id": "CASE-2", "entities": ["shared.example", "other.example"],
             "evidence": [{"id": "e2", "sha256": "a" * 64}, {"id": "only-b"}]},
        )
        self.assertEqual(result["shared_entities"], ["shared.example"])
        self.assertEqual(result["exclusive_a_entities"], ["dom.example"])
        self.assertEqual(result["exclusive_b_entities"], ["other.example"])
        self.assertEqual(result["shared_evidence"], ["sha256:" + "a" * 64])
        self.assertEqual(result["counts"]["exclusive_a_evidence"], 1)
        self.assertIn("relative to the two supplied snapshots", result["note"])

    def test_rejects_same_case_and_malformed_items(self):
        case = {"id": "CASE-1"}
        with self.assertRaises(ValidationError):
            ow.compare_cases(case, case)
        with self.assertRaises(ValidationError):
            ow.compare_cases({"id": "CASE-1", "entities": [None]}, {"id": "CASE-2"})
        with self.assertRaises(ValidationError):
            ow.compare_cases({"id": "CASE-1", "evidence": [{"sha256": "xyz"}]}, {"id": "CASE-2"})


class LayoutTests(unittest.TestCase):
    def test_library_save_filter_delete_and_json(self):
        library = ow.LayoutLibrary()
        library.save(name="hex", task="bytes", panels=panels("hexview", "details"), at=STAMP)
        library.save(name="json", task="json", panels=panels("tree"), at=STAMP)
        self.assertEqual([item["name"] for item in library.list(task="bytes")], ["hex"])
        self.assertEqual(library.get("hex").panels[0].side, "left")
        restored = ow.LayoutLibrary.from_json(library.to_json())
        self.assertTrue(restored.delete("json"))
        self.assertEqual(len(restored.list()), 1)

    def test_panels_are_pinned_moved_and_restored_per_workspace(self):
        library = ow.LayoutLibrary()
        library.save(name="hex", task="bytes", panels=panels("hexview"), at=STAMP)
        workspaces = ow.WorkspacePanels()
        workspaces.pin("WS-1", "hexview")
        workspaces.move("WS-1", "hexview", side="right", order=3, width=320)
        self.assertEqual(workspaces.state("WS-1")[0]["side"], "right")
        self.assertEqual(workspaces.state("WS-2"), [])
        restored = workspaces.restore("WS-2", library, "hex")
        self.assertFalse(restored[0]["pinned"])
        self.assertEqual(restored[0]["name"], "hexview")
        self.assertEqual(ow.WorkspacePanels.from_json(workspaces.to_json()).state("WS-1")[0]["width"], 320)

    def test_invalid_layout_input(self):
        library = ow.LayoutLibrary()
        with self.assertRaises(ValidationError):
            library.save(name="dup", task="bytes", panels=panels("a", "a"))
        with self.assertRaises(ValidationError):
            library.save(name="bad", task="bytes", panels=[{"name": "a", "side": "top"}])
        workspaces = ow.WorkspacePanels()
        workspaces.pin("WS-1", "a")
        with self.assertRaises(ValidationError):
            workspaces.move("WS-1", "a", side="top")
        self.assertEqual(workspaces.state("WS-1")[0]["side"], "left")
        with self.assertRaises(ValidationError):
            workspaces.restore("WS-1", library, "missing")


class JsonComparisonTests(unittest.TestCase):
    def test_arrays_are_not_sorted(self):
        result = ow.compare_json({"a": [1, 2]}, {"a": [2, 1]})
        self.assertEqual([item["path"] for item in result["differences"]], ["$.a[0]", "$.a[1]"])
        self.assertTrue(all(item["kind"] == "value_changed" for item in result["differences"]))
        self.assertEqual(result["stats"]["differences"], 2)

    def test_added_removed_type_and_length(self):
        result = ow.compare_json({"keep": 1, "gone": 2, "arr": [1]}, {"keep": 1, "new": 3, "arr": [1, 2]})
        kinds = {(item["path"], item["kind"]) for item in result["differences"]}
        self.assertIn(("$.gone", "removed"), kinds)
        self.assertIn(("$.new", "added"), kinds)
        self.assertIn(("$.arr", "array_length"), kinds)
        type_change = ow.compare_json({"v": 1}, {"v": True})
        self.assertEqual(type_change["differences"][0]["kind"], "type_changed")
        self.assertTrue(ow.compare_json({"a": 1}, {"a": 1})["equal"])

    def test_special_keys_and_truncation(self):
        result = ow.compare_json({"a b": 1}, {"a b": 2})
        self.assertEqual(result["differences"][0]["path"], "$[\"a b\"]")
        with patch.object(ow, "MAX_JSON_DIFFS", 1):
            truncated = ow.compare_json({"a": 1, "b": 2}, {"a": 3, "b": 4})
        self.assertTrue(truncated["truncated"])
        self.assertEqual(len(truncated["differences"]), 1)
        with self.assertRaises(ValidationError):
            ow.compare_json({"v": float("nan")}, {})


class MarkdownPreviewTests(unittest.TestCase):
    def test_blocks_and_inline_markup(self):
        preview = ow.render_markdown("# Titulo\n\n- um\n- **dois**\n\ntexto com `code`\n")
        self.assertEqual(preview.blocks, 3)
        self.assertIn("<h1>Titulo</h1>", preview.html)
        self.assertIn("<strong>dois</strong>", preview.html)
        self.assertIn("<code>code</code>", preview.html)
        self.assertEqual(preview.warnings, ())

    def test_code_block_quote_rule_and_paragraph_break(self):
        preview = ow.render_markdown("```python\nprint(1)\n```\n\n> citado\n\nlinha 1\nlinha 2\n\n---\n")
        self.assertIn('class="language-python"', preview.html)
        self.assertIn("print(1)", preview.html)
        self.assertIn("<blockquote>", preview.html)
        self.assertIn("<hr>", preview.html)
        self.assertIn("<br>", preview.html)

    def test_raw_html_and_unsafe_links_are_never_emitted(self):
        preview = ow.render_markdown("<script>x</script>\n\n[ruim](javascript:alert(1))\n\n[bom](https://example.org)")
        self.assertNotIn("<script>", preview.html)
        self.assertIn("&lt;script&gt;", preview.html)
        self.assertNotIn('href="javascript', preview.html)
        self.assertIn('href="https://example.org"', preview.html)
        self.assertTrue(preview.warnings)

    def test_limits_and_note_model(self):
        with self.assertRaises(ValidationError):
            ow.render_markdown(None)
        with self.assertRaises(PayloadTooLargeError):
            ow.render_markdown("x" * (ow.MAX_NOTE_CHARS + 1))
        note = ow.MarkdownNote.from_dict({"body": "# Nota\n\ntexto", "updated_at": STAMP})
        payload = note.to_dict()
        self.assertEqual(payload["preview"]["blocks"], 2)
        self.assertEqual(ow.MarkdownNote.from_dict(payload).body, note.body)


if __name__ == "__main__":
    unittest.main()
