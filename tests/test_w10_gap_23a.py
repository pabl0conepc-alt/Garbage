"""W10 gap closure for the W3-23a block (G-1101..G-1117).

Reference state: ``git show orchestration/w3-23a:garbage_intel/operator_workbench.py``.
Affected tests only::

    python3 -m unittest discover -s tests -p 'test_w3_23a.py'
    python3 -m unittest tests.test_w10_gap_23a

No files are opened, no server is started and no external package is used.
"""

from __future__ import annotations

import ast
import inspect
import json
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from garbage_intel import operator_workbench as ow
from garbage_intel.errors import PayloadTooLargeError, ValidationError

ROOT = Path(__file__).resolve().parents[1]
STAMP = "2026-11-29T12:00:00Z"
BLOCK_END = "VERSION__w3_23b"

# Every implemented idea maps to at least one public symbol whose docstring
# must name the idea.  Skipped ideas (G-1111..G-1115) live in the web layer.
REQUIRED_IDS: dict[str, tuple[str, ...]] = {
    "G-1101": ("BinaryHunk", "compare_binary"),
    "G-1102": ("diff_text",),
    "G-1103": ("Bookmark", "make_bookmark", "BookmarkCollection"),
    "G-1104": ("BookmarkCollection", "merge_bookmark_collections"),
    "G-1105": ("RecentItem", "RecentExaminations"),
    "G-1106": ("HistoryEntry", "NavigationHistory"),
    "G-1107": ("InvestigationTab", "TabWorkspace"),
    "G-1108": ("compare_cases",),
    "G-1109": ("PanelState", "SavedLayout", "LayoutLibrary"),
    "G-1110": ("PanelState", "WorkspacePanels"),
    "G-1116": ("JsonDifference", "compare_json"),
    "G-1117": ("MarkdownPreview", "render_markdown", "MarkdownNote"),
}

# Nominal test in tests/test_w3_23a.py for each implemented idea.
ID_TESTS = {
    "G-1101": "test_changed_bytes_are_reported_with_exact_offsets",
    "G-1102": "test_lines_have_numbers_and_byte_offsets",
    "G-1103": "test_bookmark_requires_label_and_ordered_range",
    "G-1104": "test_merge_only_same_case_and_json_roundtrip",
    "G-1105": "test_most_recent_first_module_filter_and_dedup",
    "G-1106": "test_back_forward_and_branch_truncation",
    "G-1107": "test_two_tabs_keep_independent_state",
    "G-1108": "test_shared_and_exclusive_entities_and_evidence",
    "G-1109": "test_library_save_filter_delete_and_json",
    "G-1110": "test_panels_are_pinned_moved_and_restored_per_workspace",
    "G-1116": "test_arrays_are_not_sorted",
    "G-1117": "test_blocks_and_inline_markup",
}

SKIPPED_IDS = {
    "G-1111": "web/hexview.js",
    "G-1112": "web/hexview.js",
    "G-1113": "web/tools.js",
    "G-1114": "web/tools.js",
    "G-1115": "web/tools.js",
}


def recent_payload(count: int) -> str:
    items = [
        {"ref": f"file:///{index}", "module": "hex", "label": "item",
         "case_id": "C", "examined_at": STAMP, "visits": 1}
        for index in range(count)
    ]
    return json.dumps({"version": ow.VERSION, "items": items})


def history_payload(count: int) -> str:
    entries = [
        {"kind": "evidence", "ref": f"file:///{index}", "label": "item",
         "module": "workspace", "visited_at": STAMP}
        for index in range(count)
    ]
    return json.dumps({"version": ow.VERSION, "cursor": count - 1, "entries": entries})


def layouts_payload(count: int) -> str:
    layouts = [
        {"name": f"L{index}", "task": "bytes", "panels": [], "created_at": STAMP}
        for index in range(count)
    ]
    return json.dumps({"version": ow.VERSION, "layouts": layouts})


def panels_payload(count: int) -> str:
    panels = [
        {"name": f"p{index}", "pinned": False, "side": "left", "order": index,
         "width": None, "height": None}
        for index in range(count)
    ]
    return json.dumps({"version": ow.VERSION, "workspaces": {"WS": panels}})


def tab_payload(count: int) -> str:
    tabs = [
        {"id": f"T{index}", "investigation_id": "INV-1", "label": "", "view": "overview",
         "filters": {}, "selection": [], "created_at": STAMP, "updated_at": STAMP}
        for index in range(count)
    ]
    return json.dumps({"version": ow.VERSION, "active": "T0", "tabs": tabs})


class TraceabilityTests(unittest.TestCase):
    """Implementation, documentation and nominal test for every ID."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = (ROOT / "docs" / "W3_23A.md").read_text(encoding="utf-8")
        cls.test_source = (ROOT / "tests" / "test_w3_23a.py").read_text(encoding="utf-8")

    def test_every_implemented_id_has_a_calling_symbol_with_a_docstring_tag(self) -> None:
        for gap_id, names in REQUIRED_IDS.items():
            for name in names:
                with self.subTest(gap_id=gap_id, symbol=name):
                    symbol = getattr(ow, name, None)
                    self.assertIsNotNone(symbol, f"{name} missing for {gap_id}")
                    self.assertTrue(callable(symbol), f"{name} is not callable")
                    doc = inspect.getdoc(symbol) or ""
                    self.assertIn(gap_id, doc, f"{name} must cite {gap_id}")

    def test_every_id_is_documented_and_has_a_nominal_test(self) -> None:
        for gap_id, method in ID_TESTS.items():
            with self.subTest(gap_id=gap_id):
                self.assertIn(gap_id, self.doc)
                self.assertIn(f"def {method}(", self.test_source)
        skipped = self.doc.split("### Puladas", 1)[1]
        for gap_id, frontend in SKIPPED_IDS.items():
            with self.subTest(gap_id=gap_id):
                self.assertIn(gap_id, skipped)
                self.assertIn(frontend, skipped)
                self.assertTrue((ROOT / frontend).is_file(), frontend)

    def test_document_limits_match_the_code(self) -> None:
        self.assertIn("500 hunks", self.doc)
        self.assertIn("2 000 linhas", self.doc)
        self.assertIn("40 painéis por workspace", self.doc)
        self.assertIn("payloads JSON", self.doc)
        self.assertEqual(ow.MAX_DIFF_HUNKS, 500)
        self.assertEqual(ow.MAX_DIFF_LINES, 2_000)
        self.assertEqual(ow.MAX_PANELS, 40)


class HardCapTests(unittest.TestCase):
    """Documented hard caps must also hold when state is loaded from JSON."""

    def test_json_payloads_over_each_cap_are_rejected(self) -> None:
        cases = (
            ("recent", recent_payload(ow.MAX_RECENT + 1), ow.RecentExaminations.from_json),
            ("history", history_payload(ow.MAX_HISTORY + 1), ow.NavigationHistory.from_json),
            ("layouts", layouts_payload(ow.MAX_LAYOUTS + 1), ow.LayoutLibrary.from_json),
            ("panels", panels_payload(ow.MAX_PANELS + 1), ow.WorkspacePanels.from_json),
        )
        for label, raw, loader in cases:
            with self.subTest(cap=label), self.assertRaises(PayloadTooLargeError):
                loader(raw)

    def test_at_the_cap_payloads_still_round_trip(self) -> None:
        self.assertEqual(len(ow.RecentExaminations.from_json(recent_payload(ow.MAX_RECENT)).list(limit=ow.MAX_RECENT)), ow.MAX_RECENT)
        self.assertEqual(len(ow.NavigationHistory.from_json(history_payload(ow.MAX_HISTORY)).entries(limit=ow.MAX_HISTORY)), ow.MAX_HISTORY)
        self.assertEqual(len(ow.LayoutLibrary.from_json(layouts_payload(ow.MAX_LAYOUTS)).list()), ow.MAX_LAYOUTS)
        self.assertEqual(len(ow.WorkspacePanels.from_json(panels_payload(ow.MAX_PANELS)).state("WS")), ow.MAX_PANELS)

    def test_pin_and_move_respect_the_panel_cap(self) -> None:
        workspaces = ow.WorkspacePanels()
        for index in range(ow.MAX_PANELS):
            workspaces.pin("WS", f"p{index}")
        with self.assertRaises(PayloadTooLargeError):
            workspaces.pin("WS", "extra")
        with self.assertRaises(PayloadTooLargeError):
            workspaces.move("WS", "extra", side="right")
        self.assertEqual(workspaces.move("WS", "p0", side="right")["side"], "right")
        self.assertEqual(len(workspaces.state("WS")), ow.MAX_PANELS)

    def test_duplicate_investigation_is_rejected_on_load(self) -> None:
        with self.assertRaises(ValidationError):
            ow.TabWorkspace.from_json(tab_payload(2))
        self.assertEqual(len(ow.TabWorkspace.from_json(tab_payload(1)).list()), 1)


class MarkdownInertnessTests(unittest.TestCase):
    """The preview must not accept input that can forge its safe markup."""

    def test_control_characters_are_rejected(self) -> None:
        for raw in ("abc\x00def", "\x01", "linha\x7ffinal"):
            with self.subTest(raw=raw), self.assertRaises(ValidationError):
                ow.render_markdown(raw)

    def test_placeholder_forgery_does_not_duplicate_markup(self) -> None:
        preview = ow.render_markdown("`code` e **negrito**")
        self.assertIn("<code>code</code>", preview.html)
        self.assertIn("<strong>negrito</strong>", preview.html)
        self.assertNotIn("\x00", preview.html)
        self.assertEqual(preview.html.count("<code>"), 1)

    def test_safe_subset_still_works(self) -> None:
        preview = ow.render_markdown("# Titulo\n\n- um\n- **dois**\n\n[ok](https://example.org)\n")
        self.assertIn("<h1>Titulo</h1>", preview.html)
        self.assertIn("<strong>dois</strong>", preview.html)
        self.assertIn('href="https://example.org"', preview.html)
        self.assertNotIn("<script", preview.html)
        self.assertNotIn("<img", preview.html)


class OfflineAndNonGoalTests(unittest.TestCase):
    """No I/O, network or process while exercising every implemented ID."""

    def test_all_ids_run_under_io_network_and_process_guards(self) -> None:
        stamp = STAMP

        def exercise() -> list[object]:
            results: list[object] = []
            # G-1101
            results.append(ow.compare_binary(b"\x00\x01", bytearray(b"\x00\x02")))
            # G-1102
            results.append(ow.diff_text("a\nb\n", "a\nc\n", context=1))
            # G-1103 / G-1104
            first = ow.BookmarkCollection("CASE-1")
            bookmark = first.create(evidence_ref="file:///x", label="L", start_offset=1,
                                    end_offset=2, at=stamp, identifier="B1")
            results.append(bookmark.to_dict())
            results.append(first.overlapping("file:///x", 1, 2))
            second = ow.BookmarkCollection("CASE-1")
            results.append(ow.merge_bookmark_collections([first, second]).list())
            # G-1105
            recent = ow.RecentExaminations()
            results.append(recent.record(ref="file:///x", module="hex", label="X", at=stamp).to_dict())
            results.append(ow.RecentExaminations.from_json(recent.to_json()).list())
            # G-1106
            history = ow.NavigationHistory()
            results.append(history.visit(kind="evidence", ref="file:///x", label="X", at=stamp).to_dict())
            results.append(history.state())
            results.append(ow.NavigationHistory.from_json(history.to_json()).entries())
            # G-1107
            tabs = ow.TabWorkspace()
            results.append(tabs.open("INV-1", at=stamp).to_dict())
            results.append(ow.TabWorkspace.from_json(tabs.to_json()).list())
            # G-1108
            results.append(ow.compare_cases({"id": "CASE-1"}, {"id": "CASE-2"}))
            # G-1109 / G-1110
            library = ow.LayoutLibrary()
            results.append(library.save(name="hex", task="bytes", panels=[
                {"name": "hexview", "pinned": True, "side": "left", "order": 0,
                 "width": 320, "height": None},
            ], at=stamp).to_dict())
            panels = ow.WorkspacePanels()
            results.append(panels.restore("WS-1", library, "hex"))
            results.append(ow.WorkspacePanels.from_json(panels.to_json()).state("WS-1"))
            # G-1116
            results.append(ow.compare_json({"a": [1, 2]}, {"a": [2, 1]}))
            # G-1117
            results.append(ow.render_markdown("# Nota\n\ntexto").to_dict())
            results.append(ow.MarkdownNote.from_dict({"body": "# Nota", "updated_at": stamp}).to_dict())
            return results

        targets = (
            "socket.socket",
            "socket.create_connection",
            "urllib.request.urlopen",
            "urllib.request.urlretrieve",
            "subprocess.Popen",
            "subprocess.run",
            "os.system",
            "builtins.open",
            "pathlib.Path.read_bytes",
            "tempfile.NamedTemporaryFile",
        )
        with ExitStack() as stack:
            guards = [stack.enter_context(patch(target)) for target in targets]
            results = exercise()
        self.assertEqual(len(results), 19)
        for guard in guards:
            guard.assert_not_called()

    def test_block_uses_no_network_process_or_file_calls(self) -> None:
        source = (Path(ow.__file__).read_text(encoding="utf-8")).split(BLOCK_END, 1)[0]
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".")[0] for alias in node.names}
                self.assertFalse(names & {"socket", "urllib", "requests", "subprocess", "http", "ftplib"})
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                self.assertNotIn(root, {"socket", "urllib", "requests", "subprocess", "http", "ftplib"})
            elif isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                self.assertNotIn(name, {"urlopen", "urlretrieve", "Popen", "system", "open", "NamedTemporaryFile", "mkdtemp"})

    def test_operator_metadata_rejects_pii_but_evidence_text_is_not_profiled(self) -> None:
        for field in ("label", "note"):
            with self.subTest(field=field), self.assertRaises(ValidationError):
                kwargs = {"label": "ok", field: "user@example.com"}
                ow.make_bookmark(case_id="CASE-1", evidence_ref="file:///x", **kwargs)
        with self.assertRaises(ValidationError):
            ow.make_bookmark(case_id="CASE-1", evidence_ref="file:///x", label="123.456.789-01")
        diff = ow.diff_text("x\ncontact@example.com\n", "x\noutro@example.com\n", context=0)
        self.assertIn("example.com", diff["hunks"][0]["left_lines"][0]["text"])

    def test_no_file_paths_are_opened_and_exclusivity_is_relative(self) -> None:
        with self.assertRaises(ValidationError):
            ow.compare_binary("file:///x", b"bytes")
        compare = ow.compare_cases({"id": "CASE-1", "entities": ["a"]}, {"id": "CASE-2", "entities": ["b"]})
        self.assertIn("relative to the two supplied snapshots", compare["note"])
        self.assertEqual(compare["exclusive_a_entities"], ["a"])

    def test_unsafe_links_and_raw_html_are_never_emitted(self) -> None:
        preview = ow.render_markdown("<script>x</script>\n\n[j](javascript:alert(1))\n\n[d](data:text/html;base64,WA==)\n")
        self.assertNotIn("<script>", preview.html)
        self.assertIn("&lt;script&gt;", preview.html)
        self.assertNotIn('href="javascript', preview.html)
        self.assertNotIn('href="data:', preview.html)
        self.assertTrue(preview.warnings)


if __name__ == "__main__":
    unittest.main()
