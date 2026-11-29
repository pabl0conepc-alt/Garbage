"""Synthetic tests for the offline Ghidra bridge (G-0751..G-0753).

No sample is executed and no network is used: every input below is an
in-memory mapping, a byte string or a small JSON/CSV document.
"""

import hashlib
import json
import unittest

from garbage_intel import reverse_export


def sample_artifact():
    return {
        "id": "case-42-evidence-7",
        "file_name": "suspicious.bin",
        "file_format": "ELF",
        "size_bytes": 4096,
        "hashes": {
            "sha256": "a" * 64,
            "SHA-1": "b" * 40,
            "md5": "c" * 32,
            "tlsh": "T1DUMMY",
        },
        "structure": {
            "header": {"bits": 64, "endian": "little", "machine": "x86-64"},
            "sections": [
                {
                    "name": ".text",
                    "virtual_address": 0x1000,
                    "virtual_size": 0x100,
                    "raw_pointer": 0x400,
                },
                {
                    "name": ".rodata",
                    "start": 0x1100,
                    "raw_size": 0x40,
                    "file_offset": 0x500,
                },
            ],
        },
    }


class ExportForGhidraTests(unittest.TestCase):
    def test_exports_hashes_format_architecture_and_sections(self):
        manifest = reverse_export.export_for_ghidra([sample_artifact()])
        self.assertEqual(manifest["schema"], reverse_export.SCHEMA)
        self.assertEqual(manifest["count"], 1)
        entry = manifest["artifacts"][0]
        self.assertEqual(entry["id"], "case-42-evidence-7")
        self.assertEqual(entry["name"], "suspicious.bin")
        self.assertEqual(entry["file_format"], "elf")
        self.assertEqual(entry["architecture"], "x86-64")
        self.assertEqual(entry["hashes"]["sha256"], "a" * 64)
        self.assertEqual(entry["hashes"]["sha1"], "b" * 40)
        self.assertEqual(entry["hashes"]["md5"], "c" * 32)
        self.assertEqual(entry["hashes"]["tlsh"], "t1dummy")
        self.assertEqual(entry["architecture_details"]["bits"], 64)
        self.assertEqual(entry["architecture_details"]["endian"], "little")
        self.assertEqual(entry["architecture_details"]["ghidra_language"], "x86:LE:64:default")
        self.assertEqual(
            entry["sections"],
            [
                {"name": ".text", "address": 0x1000, "size": 0x100, "offset": 0x400},
                {"name": ".rodata", "address": 0x1100, "size": 0x40, "offset": 0x500},
            ],
        )
        # The manifest must be safe to send as JSON to an external tool.
        json.loads(json.dumps(manifest))

    def test_as_bytes_returns_utf8_json(self):
        payload = reverse_export.export_for_ghidra(sample_artifact(), as_bytes=True)
        self.assertIsInstance(payload, bytes)
        self.assertEqual(json.loads(payload.decode("utf-8"))["artifacts"][0]["file_format"], "elf")

    def test_raw_bytes_compute_hashes_locally(self):
        data = b"garbage offline bridge"
        manifest = reverse_export.export_for_ghidra(data)
        entry = manifest["artifacts"][0]
        self.assertEqual(entry["hashes"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(entry["hashes"]["sha1"], hashlib.sha1(data).hexdigest())
        self.assertEqual(entry["hashes"]["md5"], hashlib.md5(data).hexdigest())
        self.assertEqual(entry["file_format"], "unknown")
        self.assertEqual(entry["architecture"], "unknown")

    def test_explicit_hashes_win_over_computed_ones(self):
        data = b"sample"
        artifact = {"data": data, "hashes": {"sha256": "0" * 64}}
        entry = reverse_export.export_for_ghidra(artifact)["artifacts"][0]
        self.assertEqual(entry["hashes"]["sha256"], "0" * 64)
        self.assertEqual(entry["hashes"]["md5"], hashlib.md5(data).hexdigest())

    def test_empty_and_invalid_inputs(self):
        self.assertEqual(reverse_export.export_for_ghidra(None)["count"], 0)
        self.assertEqual(reverse_export.export_for_ghidra([])["artifacts"], [])
        with self.assertRaises(TypeError):
            reverse_export.export_for_ghidra(42)

    def test_architectures_from_pe_and_macho_headers(self):
        pe = {"format": "pe32", "structure": {"header": {"machine": "AArch64", "bits": 64, "endian": "little"}}}
        macho = {"format": "Mach-O", "structure": {"header": {"cpu": "x86", "bits": 32}}}
        exported = reverse_export.export_for_ghidra([pe, macho])["artifacts"]
        self.assertEqual((exported[0]["file_format"], exported[0]["architecture"]), ("pe", "aarch64"))
        self.assertEqual(exported[0]["architecture_details"]["ghidra_language"], "AARCH64:LE:64:v8A")
        self.assertEqual((exported[1]["file_format"], exported[1]["architecture"]), ("macho", "x86"))

    def test_architecture_from_explicit_mapping(self):
        artifact = {"architecture": {"machine": "PowerPC64", "bits": 32, "endian": "big"}}
        entry = reverse_export.export_for_ghidra(artifact)["artifacts"][0]
        self.assertEqual(entry["architecture"], "ppc64")
        self.assertEqual(entry["architecture_details"]["ghidra_language"], "PowerPC:BE:32:default")


class ImportGhidraJsonTests(unittest.TestCase):
    def test_imports_nested_function_list(self):
        payload = {
            "program": {
                "name": "suspicious.bin",
                "functions": [
                    {"name": "main", "address": "0x1000", "size": 32, "section": ".text"},
                    {"name": "FUN_00401234", "entryPoint": 0x401234, "length": "16", "memoryBlock": ".text"},
                ],
            }
        }
        self.assertEqual(
            reverse_export.import_ghidra_json(payload),
            [
                {"name": "main", "address": 0x1000, "size": 32, "section": ".text"},
                {"name": "FUN_00401234", "address": 0x401234, "size": 16, "section": ".text"},
            ],
        )

    def test_imports_json_text_and_bytes(self):
        text = '[{"name":"check","address":"00401000h","size":0,"section":"CODE"}]'
        expected = [{"name": "check", "address": 0x401000, "size": 0, "section": "CODE"}]
        self.assertEqual(reverse_export.import_ghidra_json(text), expected)
        self.assertEqual(reverse_export.import_ghidra_json(text.encode("utf-8")), expected)

    def test_decimal_addresses_and_nested_address_objects(self):
        payload = [
            {"symbol": "alpha", "addr": 4096, "bytes": 4},
            {"name": "beta", "address": {"value": "0x2000"}, "length": 8},
            {"name": "", "address": 1},
            {"address": 2},
        ]
        self.assertEqual(
            reverse_export.import_ghidra_json(payload),
            [
                {"name": "alpha", "address": 4096, "size": 4, "section": ""},
                {"name": "beta", "address": 0x2000, "size": 8, "section": ""},
            ],
        )

    def test_invalid_json_is_reported(self):
        with self.assertRaises(ValueError):
            reverse_export.import_ghidra_json("{not json")
        self.assertEqual(reverse_export.import_ghidra_json({"sections": []}), [])


class ImportGhidraCsvTests(unittest.TestCase):
    def test_imports_headed_csv_with_aliases_and_semicolons(self):
        text = "Function Name;Address;Length;Segment\nmain;0x1000;32;.text\nhelper;0x1020;8;.text\n"
        self.assertEqual(
            reverse_export.import_ghidra_csv(text),
            [
                {"name": "main", "address": 0x1000, "size": 32, "section": ".text"},
                {"name": "helper", "address": 0x1020, "size": 8, "section": ".text"},
            ],
        )

    def test_imports_headless_csv_and_skips_bad_rows(self):
        text = "main,0x1000,32,.text\n\n,0x2000,4,.text\nbroken,nope,4,.text\n"
        self.assertEqual(
            reverse_export.import_ghidra_csv(text),
            [{"name": "main", "address": 0x1000, "size": 32, "section": ".text"}],
        )

    def test_headless_address_first_and_tab_delimiter(self):
        text = "0x2000\tcheck\t16\tCODE\n"
        self.assertEqual(
            reverse_export.import_ghidra_csv(text),
            [{"name": "check", "address": 0x2000, "size": 16, "section": "CODE"}],
        )

    def test_bytes_and_empty_csv(self):
        text = "Name,Address,Size,Section\nfoo,4096,4,.text\n".encode("utf-8")
        self.assertEqual(reverse_export.import_ghidra_csv(text)[0]["address"], 4096)
        self.assertEqual(reverse_export.import_ghidra_csv(""), [])
        with self.assertRaises(TypeError):
            reverse_export.import_ghidra_csv(123)


class MapFunctionsToOffsetsTests(unittest.TestCase):
    def setUp(self):
        self.functions = reverse_export.import_ghidra_json(
            [
                {"name": "main", "address": "0x1010", "size": 16, "section": ".text"},
                {"name": "rodata_string", "address": "0x1110", "size": 4},
                {"name": "outside", "address": "0x9000", "size": 4, "section": ".text"},
            ]
        )
        self.sections = [
            {"name": ".text", "virtual_address": 0x1000, "virtual_size": 0x100, "raw_pointer": 0x400},
            {"name": ".rodata", "virtual_address": 0x1100, "virtual_size": 0x40, "raw_pointer": 0x500},
        ]

    def test_maps_addresses_to_file_offsets(self):
        mapped = reverse_export.map_functions_to_offsets(self.functions, self.sections)
        self.assertEqual(
            mapped,
            [
                {"name": "main", "address": 0x1010, "size": 16, "section": ".text", "file_offset": 0x410, "section_offset": 0x10, "mapped": True},
                {"name": "rodata_string", "address": 0x1110, "size": 4, "section": ".rodata", "file_offset": 0x510, "section_offset": 0x10, "mapped": True},
                {"name": "outside", "address": 0x9000, "size": 4, "section": ".text", "file_offset": None, "section_offset": None, "mapped": False},
            ],
        )

    def test_accepts_ghidra_memory_blocks_and_end_addresses(self):
        sections = {
            "memory_blocks": [
                {"name": ".text", "start": "0x1000", "end": "0x10ff", "offset": 0x400},
            ]
        }
        mapped = reverse_export.map_functions_to_offsets(self.functions[:1], sections)
        self.assertTrue(mapped[0]["mapped"])
        self.assertEqual(mapped[0]["file_offset"], 0x410)
        self.assertEqual(mapped[0]["section"], ".text")

    def test_narrowest_section_wins_on_overlap(self):
        sections = [
            {"name": "wide", "address": 0x1000, "size": 0x1000, "offset": 0},
            {"name": ".text", "address": 0x1000, "size": 0x100, "offset": 0x400},
        ]
        mapped = reverse_export.map_functions_to_offsets(self.functions[:1], sections)
        self.assertEqual(mapped[0]["section"], ".text")
        self.assertEqual(mapped[0]["file_offset"], 0x410)

    def test_unusable_sections_and_invalid_functions_are_skipped(self):
        sections = [
            {"name": "no-address", "offset": 0x400},
            {"name": "no-offset", "address": 0x1000, "size": 0x100},
            "not-a-section",
        ]
        mapped = reverse_export.map_functions_to_offsets(self.functions, sections)
        self.assertEqual(len(mapped), 3)
        self.assertTrue(all(not row["mapped"] for row in mapped))
        self.assertEqual(reverse_export.map_functions_to_offsets([None, {}, 3], self.sections), [])
        without_sections = reverse_export.map_functions_to_offsets(self.functions, [])
        self.assertEqual(len(without_sections), 3)
        self.assertTrue(all(not row["mapped"] for row in without_sections))


if __name__ == "__main__":
    unittest.main()
