"""W10 gap closure for the W3-16b block (G-0768..G-0784).

Per-ID verification that the offline implementation survived the wave-3
merges: every public callable exists in the unified
``garbage_intel.reverse_static`` module, its docstring cites the catalogue ID,
a nominal scenario returns a JSON-serializable report, and the module stays
stdlib-only/read-only.  The collision renames introduced by the
``w7-restore-lost`` unification (``__w3_16b`` / ``__w3_16c``) are also guarded.

Affected tests only::

    python3 -m unittest tests.test_w3_16a tests.test_w3_16b tests.test_w10_gap_16b
"""

from __future__ import annotations

import ast
import inspect
import json
import pathlib
import unittest

from garbage_intel import reverse_static

MODULE_PATH = pathlib.Path(reverse_static.__file__)
ROOT = MODULE_PATH.parent.parent

# G-0768..G-0784 -> public callable implementing the idea.
REQUIRED_IDS = {
    "G-0768": "analyze_authenticode",
    "G-0769": "compare_pe_imports",
    "G-0770": "pe_delay_imports",
    "G-0771": "pe_relocations",
    "G-0772": "pe_resources",
    "G-0773": "pe_manifests",
    "G-0774": "pe_subsystem_consistency",
    "G-0775": "macho_segments",
    "G-0776": "macho_fat_compare",
    "G-0777": "macho_entitlements",
    "G-0778": "macho_code_signature",
    "G-0779": "macho_libraries",
    "G-0780": "macho_rpaths",
    "G-0781": "compare_debug_uuid",
    "G-0782": "import_dwarf_symbols",
    "G-0783": "index_strings",
    "G-0784": "entropy_windows",
}

# Auxiliary public helpers of the block (no standalone ID).
AUXILIARY = ("pe_imports",)

# Unary readers can be exercised with benign bytes; the two comparators need
# a pair of inputs.
UNARY = (
    "analyze_authenticode",
    "pe_imports",
    "pe_delay_imports",
    "pe_relocations",
    "pe_resources",
    "pe_manifests",
    "pe_subsystem_consistency",
    "macho_segments",
    "macho_fat_compare",
    "macho_entitlements",
    "macho_code_signature",
    "macho_libraries",
    "macho_rpaths",
    "import_dwarf_symbols",
    "index_strings",
    "entropy_windows",
)
COMPARATORS = ("compare_pe_imports", "compare_debug_uuid")

FORBIDDEN_IMPORTS = {
    "http", "os", "pathlib", "requests", "shutil", "socket", "subprocess",
    "urllib.request",
}
FORBIDDEN_CALLS = {"open", "exec", "eval", "system", "popen", "urlopen"}


class GapClosureTests(unittest.TestCase):
    def test_public_callables_exist_and_cite_their_ids(self):
        """(a)+(b): implementation present and docstring tagged per ID."""
        for gap_id, name in REQUIRED_IDS.items():
            with self.subTest(id=gap_id, function=name):
                func = getattr(reverse_static, name, None)
                self.assertTrue(callable(func), f"{name} is missing")
                doc = inspect.getdoc(func) or ""
                self.assertIn(gap_id, doc, f"{name} must cite {gap_id}")
        for name in AUXILIARY:
            with self.subTest(auxiliary=name):
                self.assertTrue(callable(getattr(reverse_static, name, None)))

    def test_nominal_scenarios_are_serializable(self):
        """(c): a benign call per ID yields a bounded, JSON-safe report."""
        schema = reverse_static.SCHEMA__w3_16b
        for name in UNARY + COMPARATORS:
            with self.subTest(function=name):
                func = getattr(reverse_static, name)
                report = func(b"") if name in UNARY else func(b"", b"")
                self.assertIsInstance(report, dict)
                self.assertEqual(report.get("schema"), schema)
                json.dumps(report)

    def test_unified_collision_renames_are_preserved(self):
        """w7 unification: 16a keeps plain names, 16b/16c keep suffixes."""
        self.assertEqual(reverse_static.SCHEMA, "garbage-static-reverse/1")
        self.assertEqual(reverse_static.SCHEMA__w3_16b, "garbage-reverse-static/1")
        self.assertEqual(reverse_static.SCHEMA__w3_16c, "garbage-deep-static/1")
        for renamed in ("_cstring__w3_16b", "_pe_layout__w3_16b", "_cstring",
                        "_pe_layout", "SCHEMA__w3_16c", "_Truncated__w3_16c"):
            with self.subTest(symbol=renamed):
                self.assertTrue(hasattr(reverse_static, renamed), f"{renamed} lost")

    def test_module_is_offline_stdlib_only(self):
        """(d): no network/subprocess/filesystem imports or dynamic calls."""
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        imports: set[str] = set()
        calls: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.add(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                calls.add(node.func.id)
        self.assertFalse(imports & FORBIDDEN_IMPORTS, imports & FORBIDDEN_IMPORTS)
        self.assertFalse(calls & FORBIDDEN_CALLS, calls & FORBIDDEN_CALLS)

    def test_doc_and_test_files_cover_every_id(self):
        """(b)+(c): the restored doc/test files mention all 17 IDs."""
        doc = (ROOT / "docs" / "W3_16B.md").read_text(encoding="utf-8")
        suite = (ROOT / "tests" / "test_w3_16b.py").read_text(encoding="utf-8")
        for gap_id in REQUIRED_IDS:
            with self.subTest(id=gap_id):
                self.assertIn(gap_id, doc)
        self.assertIn("Não-objetivos", doc)
        self.assertGreater(suite.count("def test_"), 20)

    def test_non_objectives_are_declared_and_structural(self):
        """(e): structural-only reporting, no trust verdict is invented."""
        from tests.test_w3_16b import make_signed_pe

        report = reverse_static.analyze_authenticode(make_signed_pe())
        self.assertTrue(report["structure_valid"])
        self.assertEqual(report["errors"], [])
        self.assertTrue(report["entries"][0]["der_signed_data"])
        self.assertNotIn("verified", report)
        self.assertNotIn("trusted", report)


if __name__ == "__main__":
    unittest.main()
