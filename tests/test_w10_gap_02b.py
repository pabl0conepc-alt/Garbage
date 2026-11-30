"""Regression tests for gap closure in W3-02B (G-0076..G-0100).

Inputs are synthetic bytes built here or returned by ``make_fixture``.
Only ``tests.test_w3_02b`` and this module are run for this change.
"""

import inspect
import struct
import unittest
from pathlib import Path

from garbage_intel import fs_structures as fs


class TestGapClosures(unittest.TestCase):
    """One regression per corrected ID."""

    def test_g0076_exfat_end_of_chain_is_not_a_loop(self):
        data = bytearray(fs.make_fixture("exfat.img"))
        # Root directory continues in cluster 5, which ends the chain with EOC.
        struct.pack_into("<I", data, 8 * 512 + 4 * 4, 5)
        struct.pack_into("<I", data, 8 * 512 + 5 * 4, 0xFFFFFFFF)
        data[15 * 512 : 16 * 512] = data[14 * 512 : 15 * 512]
        report = fs.parse_exfat(bytes(data))
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(report["files"][0]["path"], "NOTE.TXT")
        self.assertNotIn("root directory cluster chain loops", report["issues"])

    def test_g0076_fat16_variant_is_parsed(self):
        # FAT16 is listed in parser_catalog but had no direct test coverage.
        bps, fat_sectors, total = 512, 16, 4200
        image = bytearray((1 + 2 * fat_sectors + 1 + total) * bps)
        boot = bytearray(bps)
        struct.pack_into("<H", boot, 11, bps)
        boot[13] = 1                                    # sectors per cluster
        struct.pack_into("<H", boot, 14, 1)              # reserved sectors
        struct.pack_into("<H", boot, 16, 2)              # FAT count
        struct.pack_into("<H", boot, 17, 16)             # root entries
        struct.pack_into("<H", boot, 19, total)          # total sectors
        struct.pack_into("<H", boot, 22, fat_sectors)
        struct.pack_into("<H", boot, 510, 0xAA55)
        image[:bps] = boot
        fat = bytearray(fat_sectors * bps)
        for cluster, value in enumerate((0xFFF8, 0xFFFF, 0xFFFF)):
            struct.pack_into("<H", fat, cluster * 2, value)
        image[bps : bps + len(fat)] = fat
        image[bps + len(fat) : bps + 2 * len(fat)] = fat
        root = bytearray(bps)
        root[0:11] = b"TEST    TXT"
        struct.pack_into("<H", root, 26, 2)
        struct.pack_into("<I", root, 28, 4)
        root_at = bps + 2 * len(fat)
        image[root_at : root_at + bps] = root
        report = fs.parse_fat(bytes(image))
        self.assertEqual(report["variant"], "fat16")
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual([item["path"] for item in report["files"]], ["TEST.TXT"])

    def test_g0076_exfat_clusters_beyond_bitmap_are_unreadable(self):
        data = bytearray(fs.make_fixture("exfat.img"))
        struct.pack_into("<I", data, 52, 5000)  # more clusters than bitmap bits
        report = fs.parse_exfat(bytes(data))
        states = report["allocation_map"]["states"]
        self.assertEqual(states[4098], "unreadable")
        self.assertTrue(any("bitmap" in issue for issue in report["issues"]))

    def test_g0077_thread_record_keeps_file_metadata(self):
        report = fs.parse_hfs_catalog(fs.make_fixture("hfsplus.img"))
        note = next(item for item in report["files"] if item["path"] == "note.txt")
        self.assertEqual(note["size"], 9)
        self.assertEqual(note["permissions"], 0o644)
        self.assertEqual(note["flags"], 0)
        docs = next(item for item in report["files"] if item["path"] == "Docs")
        self.assertEqual(docs["permissions"], 0o755)
        self.assertTrue(docs["is_dir"])

    def test_g0079_canonical_snapshot_value_is_parsed(self):
        # j_snap_metadata_val_t: flags +40, name_len +44, UTF-8 name +48.
        name = b"canon\x00"
        key = struct.pack("<II", 100, 1 << 28)
        value = bytearray(48 + len(name))
        struct.pack_into("<Q", value, 0, 16)          # extentref tree
        struct.pack_into("<Q", value, 8, 8)           # volume superblock
        struct.pack_into("<Q", value, 16, 1_600_000_000_000_000_000)
        struct.pack_into("<Q", value, 24, 1_600_000_100_000_000_000)
        struct.pack_into("<I", value, 40, 1)          # flags
        struct.pack_into("<I", value, 44, len(name))
        value[48:] = name
        image = bytearray(64 * 4096)
        offset = 16 * 4096
        image[offset : offset + len(key + value)] = key + value
        report = fs.list_apfs_snapshots(bytes(image), snapshot_tree_offset=offset)
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(len(report["snapshots"]), 1)
        snapshot = report["snapshots"][0]
        self.assertEqual(snapshot["name"], "canon")
        self.assertEqual(snapshot["snapshot_id"], 100)
        self.assertEqual(snapshot["flags"], 1)

    def test_g0082_superblock_fields_follow_magic_offset(self):
        image = bytearray(16 * 1024)
        magic = 8196
        struct.pack_into(">I", image, magic, 0x00011954)
        struct.pack_into(">I", image, magic + 44, 7)     # cylinder groups
        struct.pack_into(">I", image, magic + 48, 4096)  # block size
        report = fs.parse_ufs_superblock(bytes(image))
        block = report["superblock"]
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(block["offset"], magic)
        self.assertEqual(block["cylinder_groups"], 7)
        self.assertEqual(block["block_size"], 4096)

    def test_g0083_dataset_names_reject_control_characters(self):
        payload = {"datasets": [{"name": "tank/ok"},
                                {"name": "tank/\x00evil"},
                                {"name": "tank/\nnewline"}]}
        report = fs.import_zfs_metadata(payload)
        self.assertEqual(len(report["imported"]), 1)
        self.assertEqual(len(report["rejected"]), 2)
        self.assertFalse(report["safe"])
        reasons = {item["reason"] for item in report["rejected"]}
        self.assertTrue(any("control" in reason for reason in reasons))

    def test_g0099_catalog_covers_public_readers(self):
        public = {item["function"] for item in fs.parser_catalog()}
        meta = {"parser_catalog", "fixture_catalog", "make_fixture", "write_fixtures"}
        missing = [name for name in fs.__all__
                   if callable(getattr(fs, name)) and name not in public and name not in meta]
        self.assertEqual(missing, [])
        for item in fs.parser_catalog():
            self.assertTrue(item["function"] and item["capabilities"] and item["limitations"])

    def test_documentation_covers_every_id(self):
        path = Path(__file__).resolve().parents[1] / "docs" / "W3_02B.md"
        text = path.read_text(encoding="utf-8")
        missing = [number for number in range(76, 101)
                   if f"G-{number:04d}" not in text]
        self.assertEqual(missing, [])

    def test_module_is_offline_and_has_no_write_helpers(self):
        source = inspect.getsource(fs)
        for token in ("subprocess", "socket", "urllib", "requests", "os.system",
                      "open(", "mount("):
            self.assertNotIn(token, source)
        writers = [name for name in fs.__all__ if "write" in name]
        self.assertEqual(writers, ["write_fixtures"])


if __name__ == "__main__":
    unittest.main()
