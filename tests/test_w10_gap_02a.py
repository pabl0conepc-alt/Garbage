"""W10-GAP-02A: regression tests for the G-0051..G-0075 gap closure.

Stdlib-only and offline: every fixture is a byte string built in memory.
No file, device, subprocess, network or mount point is used.
"""

from __future__ import annotations

import ast
import pathlib
import struct
import unittest

from garbage_intel import filesystem_layout as fl
from garbage_intel import partition_tables as pt
from tests.test_w3_02a import (
    make_ext_image,
    make_fat12_image,
    make_logfile_image,
    make_md_image,
)

_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _make_usn_v3(name: str = "range.txt") -> bytes:
    encoded = name.encode("utf-16-le")
    length = (76 + len(encoded) + 7) // 8 * 8
    raw = bytearray(length)
    struct.pack_into("<IHH", raw, 0, length, 3, 0)
    raw[8:24] = bytes(range(16))          # 128-bit file reference
    raw[24:40] = bytes(range(16, 32))     # 128-bit parent reference
    struct.pack_into("<Q", raw, 40, 900)  # USN
    struct.pack_into("<Q", raw, 48, 132_000_000_500_000_000)
    struct.pack_into("<I", raw, 56, 0x00000100 | 0x00000200)
    struct.pack_into("<I", raw, 68, 0x20)  # file attributes
    struct.pack_into("<HH", raw, 72, len(encoded), 76)
    raw[76 : 76 + len(encoded)] = encoded
    return bytes(raw)


def _make_usn_v4() -> bytes:
    raw = bytearray(104)
    struct.pack_into("<IHH", raw, 0, 104, 4, 0)
    raw[8:24] = bytes(range(16))
    raw[24:40] = bytes(range(16, 32))
    struct.pack_into("<Q", raw, 40, 1200)  # USN
    struct.pack_into("<I", raw, 56, 0x00000200)
    struct.pack_into("<I", raw, 64, 1)     # remaining extents
    struct.pack_into("<HH", raw, 68, 1, 16)  # count, extent size
    struct.pack_into("<qq", raw, 72, 4096, 8192)
    return bytes(raw)


def _make_sparse_ntfs_image() -> bytes:
    """Minimal NTFS image with an allocated / sparse / allocated runlist."""
    image = bytearray(8 * 512)
    boot = memoryview(image)[0:512]
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 11, 512)
    boot[13] = 1
    struct.pack_into("<Q", boot, 48, 1)     # MFT at LCN 1
    struct.pack_into("<i", boot, 64, -10)   # 1024-byte MFT records
    image[510:512] = b"\x55\xaa"
    boot.release()

    record = bytearray(1024)
    record[0:4] = b"FILE"
    struct.pack_into("<HH", record, 4, 0x30, 3)  # update sequence array
    struct.pack_into("<H", record, 16, 1)
    struct.pack_into("<H", record, 18, 1)
    struct.pack_into("<H", record, 20, 0x38)
    struct.pack_into("<H", record, 22, 1)
    struct.pack_into("<I", record, 24, 0x38 + 0x80)
    struct.pack_into("<I", record, 28, 0x400)
    struct.pack_into("<H", record, 0x30, 0xAAAA)
    struct.pack_into("<H", record, 510, 0xAAAA)
    struct.pack_into("<H", record, 1022, 0xAAAA)

    at = 0x38
    struct.pack_into("<II", record, at, 0x80, 0x80)  # $DATA, non-resident
    record[at + 8] = 1
    struct.pack_into("<Q", record, at + 24, 3)
    struct.pack_into("<H", record, at + 32, 0x40)
    struct.pack_into("<Q", record, at + 48, 4 * 512)
    runs = bytes((0x11, 0x02, 0x10, 0x01, 0x03, 0x11, 0x01, 0x12, 0x00))
    record[at + 0x40 : at + 0x40 + len(runs)] = runs
    image[512 : 512 + 1024] = record
    return bytes(image)


class ArgumentGuardTests(unittest.TestCase):
    """G-0054/G-0055: invalid names must fail regardless of image content."""

    def test_g0055_efi_names_validated_without_efi_partition(self):
        partitions = [{"index": 1, "start_byte": 0, "size": 512}]
        data = b"\x00" * 512
        with self.assertRaises(TypeError):
            fl.classify_regions(partitions, data=data, efi_names="BOOTX64.EFI")
        with self.assertRaises(TypeError):
            fl.classify_regions(partitions, data=data, efi_names=[b"BOOTX64.EFI"])
        with self.assertRaises(TypeError):
            fl.identify_efi_content(data, names=(1,))
        report = fl.classify_regions(partitions, data=data, efi_names=["BOOTX64.EFI"])
        self.assertTrue(report["valid"])


class MetadataTests(unittest.TestCase):
    """G-0056/G-0057: public text parser and documented md role name."""

    def test_g0056_parse_lvm_text_is_public_and_nested(self):
        text = (
            '# operator note\nvolume_groups { vg0 {\n'
            '  id = "abc"\n'
            '  note = "a \\"quoted\\" value"\n'
            '  logical_volumes { lv0 { stripes = [ "pv0", 0, "pv1", 128 ] } }\n'
            '} }'
        )
        parsed = fl.parse_lvm_text(text)
        vg = parsed["volume_groups"]["vg0"]
        self.assertEqual(vg["note"], 'a "quoted" value')
        stripes = vg["logical_volumes"]["lv0"]["stripes"]
        self.assertEqual(stripes, ["pv0", "0", "pv1", "128"])
        with self.assertRaises(TypeError):
            fl.parse_lvm_text(b"not text")

    def test_g0057_dev_roles_matches_role_slots(self):
        image = bytearray(make_md_image())
        struct.pack_into("<H", image, 8192 + 256 + 2, 0xFFFF)  # slot 1 spare
        member = fl.parse_md_superblock(bytes(image))["member"]
        self.assertEqual(member["dev_roles"], member["role_slots"])
        self.assertEqual(member["dev_roles"][1]["role"], "spare")
        self.assertEqual(member["role_count"], 3)


class ExtTests(unittest.TestCase):
    """G-0059/G-0061: documented timestamp and extent details."""

    def test_g0059_i_size_high_and_extra_epoch_bits(self):
        image = bytearray(make_ext_image())
        inode = 5 * 4096 + 256
        struct.pack_into("<I", image, inode + 4, 0x1000)
        struct.pack_into("<I", image, inode + 108, 1)
        struct.pack_into("<I", image, inode + 16, 1)
        struct.pack_into("<I", image, inode + 152, 1)
        decoded = fl.parse_ext(bytes(image), inode_numbers=[2])["inodes"][0]
        self.assertEqual(decoded["i_size_high"], 1)
        self.assertEqual(decoded["size"], (1 << 32) + 0x1000)
        self.assertEqual(decoded["timestamps"]["modify"], "2106-02-07T06:28:17+00:00")

    def test_g0061_uninitialized_extent_is_flagged_not_allocated(self):
        area = struct.pack("<HHHHI", 0xF30A, 1, 1, 0, 0)
        area += struct.pack("<IHHI", 0, 0x8002, 0, 20)
        report = fl.parse_extent_tree(b"\x00" * 4096, area=area, block_size=512)
        extent = report["extents"][0]
        self.assertTrue(extent["uninitialized"])
        self.assertEqual(extent["blocks"], 2)
        self.assertEqual(report["summary"]["allocated_bytes"], 0)


class NtfsTests(unittest.TestCase):
    """G-0064/G-0066/G-0067: runlists, USN versions and logfile fields."""

    def test_g0064_sparse_run_survives_the_mft_parser(self):
        report = fl.parse_ntfs(_make_sparse_ntfs_image())
        stream = report["records"][0]["data_streams"][0]
        runs = stream["runs"]
        self.assertEqual([run["length_clusters"] for run in runs], [2, 3, 1])
        self.assertEqual([run["lcn"] for run in runs], [16, None, 34])
        self.assertTrue(runs[1]["sparse"])
        self.assertTrue(report["records"][0]["sparse"])
        gaps = fl.find_sparse_and_unallocated(runs=runs, cluster_size=512, file_size=4 * 512)
        self.assertEqual(gaps["sparse"], [
            {"source": "ntfs_runs", "start_byte": 1024, "length_bytes": 1536}
        ])

    def test_g0066_usn_v3_is_decoded_with_128_bit_layout(self):
        report = fl.parse_usn_journal(_make_usn_v3())
        self.assertEqual(len(report["records"]), 1)
        entry = report["records"][0]
        self.assertEqual(entry["version"], "3.0")
        self.assertEqual(entry["name"], "range.txt")
        self.assertEqual(entry["usn"], 900)
        self.assertEqual(entry["reason_codes"], ["FILE_CREATE", "FILE_DELETE"])
        self.assertIn("DIRECTORY", entry["file_attributes"])
        self.assertIsNotNone(entry["timestamp"])
        self.assertEqual(len(entry["file_reference_hex"]), 32)

    def test_g0066_usn_v4_extents_are_not_mistaken_for_a_name(self):
        report = fl.parse_usn_journal(_make_usn_v4())
        self.assertEqual(len(report["records"]), 1)
        entry = report["records"][0]
        self.assertEqual(entry["version"], "4.0")
        self.assertEqual(entry["usn"], 1200)
        self.assertEqual(entry["name"], "")
        self.assertIsNone(entry["timestamp"])
        self.assertEqual(entry["extents"], [{"offset": 4096, "length": 8192}])
        self.assertTrue(entry["partial"])

    def test_g0067_logfile_restart_area_fields_are_validated(self):
        image = bytearray(make_logfile_image())
        struct.pack_into("<HH", image, 0x30 + 0x24, 0x30, 0x28)
        report = fl.parse_ntfs_logfile(bytes(image))
        restart = report["restart_pages"][0]
        self.assertEqual(restart["record_header_length"], 0x30)
        self.assertEqual(restart["page_data_offset"], 0x28)
        self.assertEqual(len(report["records"]), 1)
        struct.pack_into("<H", image, 0x30 + 0x24, 4)
        broken = fl.parse_ntfs_logfile(bytes(image))
        self.assertFalse(broken["valid"])
        self.assertTrue(any("record header length" in issue for issue in broken["issues"]))


class FatTests(unittest.TestCase):
    """G-0071: the FAT table summary promised by the documentation."""

    def test_g0071_fat_area_summary(self):
        report = fl.parse_fat(make_fat12_image())
        area = report["fat_area"]
        self.assertEqual(area["offset"], 512)
        self.assertEqual(area["sectors"], 4)
        self.assertEqual(area["length_bytes"], 2048)
        self.assertEqual(len(area["sha256"]), 64)


class OfflineAndCoverageTests(unittest.TestCase):
    """Per-ID guards for the offline contract and implementation coverage."""

    IDS = {
        **{f"G-{number:04d}": name for number, name in (
            (51, "parse_mbr"), (52, "parse_gpt"), (53, "partition_report"),
        )},
        **{f"G-{number:04d}": name for number, name in (
            (54, "classify_regions"), (55, "identify_efi_content"),
            (56, "parse_lvm2"), (57, "parse_md_superblock"), (58, "parse_ext"),
            (59, "parse_ext"), (60, "parse_ext_journal"), (61, "parse_extent_tree"),
            (62, "parse_ext"), (63, "parse_ntfs"), (64, "parse_ntfs"),
            (65, "parse_ntfs"), (66, "parse_usn_journal"),
            (67, "parse_ntfs_logfile"), (68, "parse_ntfs"), (69, "parse_ntfs"),
            (70, "parse_refs"), (71, "parse_fat"), (72, "parse_fat"),
            (73, "parse_fat"), (74, "parse_exfat"),
            (75, "find_sparse_and_unallocated"),
        )},
    }

    def test_every_id_has_implementation_doc_and_test(self):
        partition_doc = (_ROOT / "docs" / "PARTITION_TABLES.md").read_text(encoding="utf-8")
        layout_doc = (_ROOT / "docs" / "W3_02A.md").read_text(encoding="utf-8")
        partition_tests = (_ROOT / "tests" / "test_partition_tables.py").read_text(encoding="utf-8")
        layout_tests = (_ROOT / "tests" / "test_w3_02a.py").read_text(encoding="utf-8")
        for identifier, function in self.IDS.items():
            with self.subTest(identifier=identifier):
                number = int(identifier.split("-")[1])
                module, doc, tests = (
                    (pt, partition_doc, partition_tests) if number <= 53
                    else (fl, layout_doc, layout_tests)
                )
                self.assertTrue(hasattr(module, function))
                self.assertIn(identifier, doc)
                token = function if number <= 53 else identifier.lower().replace("-", "")
                self.assertIn(token, tests)

    def test_modules_do_not_perform_io_or_spawn_processes(self):
        forbidden_calls = {"open", "exec", "eval", "system", "popen", "urlopen", "subprocess"}
        forbidden_imports = {"os", "subprocess", "socket", "urllib", "pathlib", "shutil"}
        for path in (
            _ROOT / "garbage_intel" / "partition_tables.py",
            _ROOT / "garbage_intel" / "filesystem_layout.py",
        ):
            with self.subTest(module=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                imports: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imports.update(alias.name.split(".")[0] for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imports.add(node.module.split(".")[0])
                    if isinstance(node, ast.Call):
                        name = (
                            node.func.id if isinstance(node.func, ast.Name)
                            else node.func.attr if isinstance(node.func, ast.Attribute)
                            else None
                        )
                        self.assertNotIn(name, forbidden_calls)
                self.assertFalse(imports & forbidden_imports)


if __name__ == "__main__":
    unittest.main()
