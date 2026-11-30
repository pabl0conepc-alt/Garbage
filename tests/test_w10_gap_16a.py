"""W10 gap closure for the W3-16a block (G-0751..G-0767).

For every ID this module checks four things: the implementation exists, the
public API docstring cites the ID, a nominal scenario succeeds, and the two
host modules remain offline/stdlib-only. It also pins the two corrections made
during the gap review (ID tags on six callables and the G-0762 DT_FLAGS bug).
Affected tests::

    python3 -m unittest tests.test_reverse_export tests.test_w3_16a tests.test_w10_gap_16a

Every fixture is an in-memory mapping, byte string or short JSON/CSV document;
no sample is executed and no network is used.
"""

from __future__ import annotations

import ast
import inspect
import json
import struct
import unittest

from garbage_intel import reverse_export, reverse_static
from tests.test_reverse_export import sample_artifact
from tests.test_w3_16a import build_elf, build_pe

MODULE_PATHS = (
    "garbage_intel/reverse_export.py",
    "garbage_intel/reverse_static.py",
)
FORBIDDEN_IMPORTS = {
    "http", "os", "pathlib", "requests", "shutil", "socket",
    "subprocess", "urllib", "urllib.request",
}

# Public callables that must name the catalogue idea they implement.
REQUIRED_IDS = {
    "reverse_export": {
        "export_for_ghidra": ("G-0751",),
        "import_ghidra_json": ("G-0752",),
        "import_ghidra_csv": ("G-0752",),
        "map_functions_to_offsets": ("G-0753",),
    },
    "reverse_static": {
        "import_xrefs": ("G-0754",),
        "xrefs_for_function": ("G-0754",),
        "import_annotations": ("G-0755",),
        "compare_function_maps": ("G-0756",),
        "function_layout_changes": ("G-0757",),
        "import_binary_diff": ("G-0758",),
        "summarize_binary_diff": ("G-0758",),
        "index_symbols": ("G-0759",),
        "compare_import_tables": ("G-0760",),
        "elf_relocations": ("G-0761",),
        "elf_security_sections": ("G-0762",),
        "elf_dynamic": ("G-0763",),
        "elf_segment_anomalies": ("G-0764",),
        "elf_notes": ("G-0765",),
        "pe_data_directories": ("G-0766",),
        "pe_authenticode": ("G-0767",),
    },
}


class GapClosureTests(unittest.TestCase):
    def test_public_api_docstrings_cite_their_ids(self):
        for module_name, required in REQUIRED_IDS.items():
            module = {"reverse_export": reverse_export, "reverse_static": reverse_static}[module_name]
            for name, expected in required.items():
                doc = inspect.getdoc(getattr(module, name)) or ""
                for gap_id in expected:
                    self.assertIn(gap_id, doc, f"{module_name}.{name} must cite {gap_id}")

    def test_modules_are_offline_stdlib_only(self):
        for path in MODULE_PATHS:
            with open(path, encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertFalse(imported & FORBIDDEN_IMPORTS, (path, imported & FORBIDDEN_IMPORTS))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"open", "exec", "eval"}, (path, node.func.id))

    def test_g0751_export_manifest(self):
        manifest = reverse_export.export_for_ghidra(sample_artifact())
        self.assertEqual(manifest["count"], 1)
        self.assertIn("architecture", manifest["artifacts"][0])

    def test_g0752_json_and_csv_import(self):
        report = {"functions": [{"name": "main", "address": "0x1000", "size": 16}]}
        self.assertEqual(len(reverse_export.import_ghidra_json(json.dumps(report))), 1)
        self.assertEqual(len(reverse_export.import_ghidra_csv("Name,Address\nx,0x1000")), 1)

    def test_g0753_function_to_offset_mapping(self):
        sections = [{"name": ".text", "virtual_address": 0x1000,
                     "virtual_size": 0x100, "raw_pointer": 0x400}]
        mapped = reverse_export.map_functions_to_offsets(
            [{"name": "main", "address": 0x1010, "size": 16}], sections)
        self.assertEqual(mapped[0]["file_offset"], 0x410)
        self.assertTrue(mapped[0]["mapped"])

    def test_g0754_xrefs_and_lookup(self):
        report = {"xrefs": [{"source": {"address": 0x1000}, "target": {"address": 0x2000}}],
                  "functions": [{"name": "main", "address": 0x1000}]}
        result = reverse_static.import_xrefs(report, report["functions"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(len(reverse_static.xrefs_for_function(result, 0x1000)), 1)

    def test_g0755_annotations_ignore_authors(self):
        report = {"labels": [{"address": "0x1000", "text": "buffer", "author": "ignored"}]}
        result = reverse_static.import_annotations(report)
        self.assertEqual(result["count"], 1)
        self.assertNotIn("author", result["annotations"][0])

    def test_g0756_function_map_comparison(self):
        old = {"functions": [{"name": "main", "address": 0x1000, "size": 16}]}
        new = {"functions": [{"name": "main", "address": 0x2000, "size": 32}]}
        result = reverse_static.compare_function_maps(old, new)
        self.assertEqual(result["functions"][0]["status"], "size_changed")

    def test_g0757_layout_changes(self):
        comparison = {"functions": [{"name": "main", "status": "size_changed",
                                     "size_delta": 16, "file_offset_delta": 0,
                                     "old": {"size": 16}, "new": {"size": 32}}]}
        result = reverse_static.function_layout_changes(comparison)
        self.assertEqual(result["changes"][0]["size_delta"], 16)

    def test_g0758_binary_diff_summary(self):
        report = {"regions": [{"old_offset": 16, "new_offset": 32, "size": 8, "kind": "modified"}]}
        imported = reverse_static.import_binary_diff(report)
        summary = reverse_static.summarize_binary_diff(imported)
        self.assertEqual(imported["count"], 1)
        self.assertEqual(summary["total_bytes"], 8)

    def test_g0759_symbol_index(self):
        result = reverse_static.index_symbols(build_elf())
        self.assertEqual(result["format"], "elf")
        self.assertIn("main", [item["name"] for item in result["exported"]])

    def test_g0760_import_table_comparison(self):
        old = {"libraries": ["a.dll"], "imported": [{"library": "a.dll", "name": "f"}]}
        new = {"libraries": ["b.dll"], "imported": [{"library": "b.dll", "name": "g"}]}
        result = reverse_static.compare_import_tables(old, new)
        self.assertEqual(result["libraries_added"], ["b.dll"])
        self.assertEqual(result["symbols_removed"]["a.dll"], ["f"])

    def test_g0761_relocations(self):
        result = reverse_static.elf_relocations(build_elf())
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["relocations"][0]["symbol"], "main")

    def test_g0762_security_sections(self):
        result = reverse_static.elf_security_sections(build_elf())
        self.assertTrue(result["stack"]["present"])
        self.assertTrue(result["relro"]["present"])
        self.assertIn("IBT", result["property"]["features"])

    def test_g0762_dt_flags_without_bind_now_is_not_claimed(self):
        """Regression: DT_FLAGS presence alone used to set binding_now_requested.

        DF_BIND_NOW is bit 8 of DT_FLAGS; a table carrying only DF_ORIGIN must
        not claim that RELRO binding was requested. The result now agrees with
        ``elf_dynamic()['bind_now']`` for the same buffer.
        """
        data = bytearray(build_elf())
        original = struct.pack("<QQ", 0x6FFFFFFB, 0x40009)  # DT_FLAGS_1 NOW|ORIGIN|PIE
        position = bytes(data).find(original)
        self.assertNotEqual(position, -1)
        struct.pack_into("<QQ", data, position, 30, 0x1)  # DT_FLAGS=DF_ORIGIN only
        security = reverse_static.elf_security_sections(bytes(data))
        dynamic = reverse_static.elf_dynamic(bytes(data))
        self.assertFalse(security["relro"]["binding_now_requested"])
        self.assertFalse(dynamic["bind_now"])
        self.assertEqual(dynamic["flags"], ["ORIGIN"])

        struct.pack_into("<QQ", data, position, 30, 0x9)  # DT_FLAGS=ORIGIN|BIND_NOW
        self.assertTrue(reverse_static.elf_security_sections(bytes(data))["relro"]["binding_now_requested"])
        self.assertTrue(reverse_static.elf_dynamic(bytes(data))["bind_now"])

    def test_g0763_dynamic_entries(self):
        result = reverse_static.elf_dynamic(build_elf())
        self.assertEqual(result["dependencies"], ["libc.so.6"])
        self.assertIn("PIE", result["flags_1"])

    def test_g0764_segment_anomalies(self):
        data = bytearray(build_elf())
        struct.pack_into("<Q", data, 64 + 32, 0x200000)
        struct.pack_into("<Q", data, 64 + 40, 0x200000)
        kinds = {item["kind"] for item in reverse_static.elf_segment_anomalies(bytes(data))["anomalies"]}
        self.assertIn("overlapping_virtual_load_segments", kinds)

    def test_g0765_notes_build_id(self):
        result = reverse_static.elf_notes(build_elf())
        self.assertEqual(result["build_ids"], [bytes(range(20)).hex()])

    def test_g0766_data_directories(self):
        result = reverse_static.pe_data_directories(build_pe())
        self.assertEqual(result["count"], 16)
        by_name = {item["name"]: item for item in result["directories"]}
        self.assertEqual(by_name["SECURITY"]["file_offset"], 0x1400)

    def test_g0767_authenticode_separation(self):
        signed = reverse_static.pe_authenticode(build_pe())
        catalog = reverse_static.pe_authenticode(build_pe(), {"reference": "external.catalog"})
        self.assertEqual(signed["signature_location"], "embedded")
        self.assertEqual(catalog["signature_location"], "embedded_and_catalog_reference")
        self.assertFalse(catalog["catalog"]["embedded_in_pe"])


if __name__ == "__main__":
    unittest.main()
