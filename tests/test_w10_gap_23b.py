"""Regressions for the W10 gap closure of catalog block G-1118..G-1134.

The audit used ``git show orchestration/w3-23b:...`` as the canonical source and
found two exported-text defects (W4-AUDIT-08 finding 7 plus a local probe):
CSV/TSV formula injection with mid-line truncation, and Markdown injection
through snippet variables inside an exam report.  Both implementations that
carry this block in ``orchestration/wave-3`` are covered: the original
``workbench.py`` and the unified ``operator_workbench.py``.
"""

from __future__ import annotations

import ast
import csv
import io
import unittest
from pathlib import Path

from garbage_intel import operator_workbench as ow
from garbage_intel import workbench as wb

ROOT = Path(__file__).resolve().parent.parent
IDS = tuple(f"G-{number}" for number in range(1118, 1135))
IMPLEMENTED_IDS = tuple(
    identifier for identifier in IDS
    if identifier not in {"G-1122", "G-1123", "G-1124", "G-1125", "G-1126", "G-1134"}
)
MODULES = (wb, ow)


class ExportInertnessTests(unittest.TestCase):
    def test_formula_prefixes_are_neutralized_in_csv_and_tsv(self) -> None:
        values = ("=1+1", "+SUM(A1)", "-2+3", "@cmd", "  =TRIM(A1)")
        rows = [{"v": value} for value in values]
        for module in MODULES:
            for fmt, delimiter in (("csv", ","), ("tsv", "\t")):
                with self.subTest(module=module.__name__, fmt=fmt):
                    result = module.export_table(rows, [module.ColumnSpec("v", "V")], fmt=fmt)
                    cells = [row[0] for row in csv.reader(io.StringIO(result.text), delimiter=delimiter)]
                    self.assertEqual(cells[0], "V")
                    self.assertEqual(cells[1:], ["'" + value.strip() for value in values])

    def test_size_limit_cuts_at_a_complete_csv_line(self) -> None:
        values = [f"row{index:02d}-" + "x" * 60 for index in range(10)]
        rows = [{"v": value} for value in values]
        for module in MODULES:
            with self.subTest(module=module.__name__):
                result = module.export_table(
                    rows, [module.ColumnSpec("v", "V")], max_chars=100
                )
                self.assertTrue(result.truncated)
                cells = [row[0] for row in csv.reader(io.StringIO(result.text))]
                self.assertTrue(
                    all(cell == "V" or cell in values or cell == "…" for cell in cells),
                    cells,
                )

    def test_report_snippet_values_cannot_inject_markdown_structure(self) -> None:
        hostile = "imagem\n## INJECTED | pipe"
        for module in MODULES:
            with self.subTest(module=module.__name__):
                report = module.render_exam_report(
                    module.template_for_exam("file-hash"),
                    {
                        "artifact": "a.bin",
                        "sha256": "ab" * 32,
                        "size": "12",
                        "source": hostile,
                    },
                    snippets=module.DEFAULT_SNIPPETS,
                )
                snippet_text = report.markdown.split("Origem: ", 1)[1]
                self.assertNotIn("\n## INJECTED", snippet_text)
                self.assertTrue(all(not line.startswith("## ") for line in snippet_text.splitlines()))
                self.assertIn("imagem ## INJECTED \\| pipe", snippet_text)
                # Section fields keep their existing inline escaping.
                self.assertIn("- source: imagem ## INJECTED \\| pipe", report.markdown)


class BlockAuditTests(unittest.TestCase):
    def test_every_id_is_documented_and_the_modules_stay_offline(self) -> None:
        documentation = (ROOT / "docs" / "W3_23B.md").read_text(encoding="utf-8")
        for module in MODULES:
            source = Path(module.__file__).read_text(encoding="utf-8")
            header = source.split('"""', 2)[1]
            with self.subTest(module=module.__name__):
                for identifier in IDS:
                    self.assertIn(identifier, documentation)
                for identifier in IMPLEMENTED_IDS:
                    self.assertIn(identifier, header)
                self.assertIn("frontend", header)
                tree = ast.parse(source)
                imports = {
                    node.module.split(".")[0]
                    for node in ast.walk(tree)
                    if isinstance(node, ast.ImportFrom) and node.module
                }
                imports.update(
                    alias.name.split(".")[0]
                    for node in ast.walk(tree)
                    if isinstance(node, ast.Import)
                    for alias in node.names
                )
                self.assertFalse(
                    imports & {"socket", "urllib", "requests", "http", "subprocess", "db", "api", "web"}
                )
                called = {
                    node.func.id
                    for node in ast.walk(tree)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                }
                self.assertFalse(called & {"eval", "exec", "compile", "__import__"})

    def test_skipped_ideas_remain_in_the_frontend(self) -> None:
        evidence = {
            "G-1122": ("web/app.js", "commandActions"),
            "G-1123": ("web/keyboard.js", "conflict"),
            "G-1124": ("web/keyboard.js", "keydown"),
            "G-1125": ("web/a11y.js", "semanticText"),
            "G-1126": ("web/a11y.css", "a11y-high-contrast"),
            "G-1134": ("web/print.css", "@media print"),
        }
        for identifier, (relative, marker) in evidence.items():
            with self.subTest(identifier=identifier):
                self.assertIn(marker, (ROOT / relative).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
