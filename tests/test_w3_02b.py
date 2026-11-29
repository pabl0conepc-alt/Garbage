"""Tests for W3-02B: read-only filesystem structures (G-0076..G-0100).

All inputs are synthetic bytes built in this module or returned by
``make_fixture``.  Only ``tests.test_w3_02b`` is run for this change.
"""

import json
import struct
import tempfile
import unittest
from pathlib import Path

from garbage_intel import fs_structures as fs
from garbage_intel.partition_tables import partition_report


def make_sd_image() -> bytes:
    """Two FAT12 partitions inside one tiny SD-card image."""
    image = bytearray(129 * 512)
    fat = fs.make_fixture("fat12.img")
    image[512 : 512 + len(fat)] = fat
    image[65 * 512 : 65 * 512 + len(fat)] = fat
    mbr = bytearray(512)
    for index, (start, count) in enumerate(((1, 64), (65, 64))):
        offset = 446 + index * 16
        mbr[offset + 4] = 0x0C
        struct.pack_into("<II", mbr, offset + 8, start, count)
    struct.pack_into(">H", mbr, 510, 0xAA55)
    image[:512] = mbr
    return bytes(image)


class TestFATAndClusterViewer(unittest.TestCase):
    """G-0076."""

    def test_fat12_bpb_directories_and_long_name(self):
        report = fs.parse_fat(fs.make_fixture("fat12.img"))
        self.assertEqual(report["variant"], "fat12")
        self.assertTrue(report["valid"], report["issues"])
        paths = [entry["path"] for entry in report["files"]]
        self.assertIn("Hi.txt", paths)
        self.assertIn("DOCS", paths)
        self.assertTrue(next(f for f in report["files"] if f["path"] == "DOCS")["is_dir"])
        cluster_map = report["allocation_map"]
        self.assertEqual(cluster_map["cluster_size"], 512)
        self.assertEqual(cluster_map["states"][0], "reserved")
        self.assertEqual(cluster_map["states"][2], "allocated")
        self.assertEqual(cluster_map["states"][5], "free")
        self.assertIn(3, cluster_map["orphan_clusters"])

    def test_fat32_root_cluster_and_offset(self):
        report = fs.parse_fat(fs.make_fixture("fat32.img"))
        self.assertEqual(report["variant"], "fat32")
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual([f["path"] for f in report["files"]], ["A.TXT"])
        self.assertEqual(report["files"][0]["cluster"], 3)

    def test_exfat_bitmap_drives_allocation_map(self):
        report = fs.parse_exfat(fs.make_fixture("exfat.img"))
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual([f["path"] for f in report["files"]], ["NOTE.TXT"])
        states = report["allocation_map"]["states"]
        self.assertEqual(states[2:8], ["free", "free", "free", "allocated",
                                       "allocated", "free"])
        self.assertEqual(report["allocation_map"]["bitmap_cluster"], 6)

    def test_cluster_map_viewer_renders_legend_and_rows(self):
        report = fs.parse_fat(fs.make_fixture("fat12.img"))
        rendered = fs.render_cluster_map(report["allocation_map"], width=8, start=2, end=10)
        self.assertIn("legend", rendered["text"])
        self.assertIn("#", rendered["text"])
        self.assertEqual(rendered["clusters_shown"], 8)
        self.assertEqual(rendered["counts"]["allocated"], 3)

    def test_malformed_fat_input_never_raises(self):
        for data in (b"", bytes(512), bytes(600), b"\x55\xaa" * 300):
            report = fs.parse_fat(data)
            self.assertFalse(report["valid"])
            self.assertTrue(report["issues"])
        with self.assertRaises(TypeError):
            fs.parse_fat("not bytes")
        with self.assertRaises(ValueError):
            fs.parse_fat(b"", offset=-1)


class TestHFSAndAPFS(unittest.TestCase):
    """G-0077..G-0081."""

    def test_hfs_catalog_paths_from_thread_records(self):
        report = fs.parse_hfs_catalog(fs.make_fixture("hfsplus.img"))
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(sorted(f["path"] for f in report["files"]), ["Docs", "note.txt"])
        self.assertEqual(report["records"], 4)
        self.assertEqual(report["volumes"][0]["block_size"], 512)

    def test_hfs_missing_signature_reports_issue(self):
        report = fs.parse_hfs_catalog(bytes(64 * 1024))
        self.assertFalse(report["valid"])
        self.assertTrue(any("signature" in issue for issue in report["issues"]))

    def test_apfs_container_fields(self):
        report = fs.parse_apfs_container(fs.make_fixture("apfs.img"))
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(report["container"]["block_size"], 4096)
        self.assertEqual(report["container"]["block_count"], 64)
        self.assertEqual(report["container"]["max_filesystems"], 4)
        self.assertEqual(len(report["volumes"]), 1)
        self.assertEqual(report["volumes"][0]["name"], "Data")
        self.assertEqual(report["volumes"][0]["num_snapshots"], 2)
        self.assertFalse(report["checksum_verified"])

    def test_apfs_container_requires_nxsb(self):
        report = fs.parse_apfs_container(bytes(4096))
        self.assertFalse(report["valid"])
        self.assertIn("NXSB", report["issues"][0])

    def test_apfs_snapshot_listing(self):
        report = fs.list_apfs_snapshots(fs.make_fixture("apfs.img"))
        names = [s["name"] for s in report["snapshots"]]
        self.assertEqual(names, ["before", "after"])
        self.assertEqual([s["snapshot_id"] for s in report["snapshots"]], [100, 101])
        self.assertEqual(report["snapshots"][0]["creation_time"], "2020-09-13T12:26:40Z")

    def test_apfs_snapshot_targeted_scan(self):
        report = fs.list_apfs_snapshots(fs.make_fixture("apfs.img"),
                                        snapshot_tree_offset=16 * 4096)
        self.assertEqual(report["scan_mode"], "targeted")
        self.assertEqual(len(report["snapshots"]), 2)

    def test_apfs_snapshot_comparison(self):
        before = {"snapshots": [{"name": "base", "flags": 0, "change_time_ns": 1,
                                 "files": [{"path": "a", "size": 5}, {"path": "old", "size": 2}]}]}
        after = {"snapshots": [{"name": "base", "flags": 1, "change_time_ns": 2,
                                "files": [{"path": "a", "size": 7}, {"path": "new", "size": 3}]},
                               {"name": "second", "flags": 0}]}
        report = fs.compare_apfs_snapshots(before, after)
        kinds = [(item["kind"], item.get("field")) for item in report["changes"]]
        self.assertIn(("added", None), kinds)
        self.assertIn(("metadata", "flags"), kinds)
        self.assertIn(("file_changed", "size"), kinds)
        self.assertIn(("file_added", None), kinds)
        self.assertIn(("file_removed", None), kinds)

    def test_fusion_drive_requires_corroborating_evidence(self):
        container = {"container": {"fusion_uuid": "AAAA-BBBB", "fusion_mid_tree_oid": 0}}
        partitions = [{"type_guid": "7C3457EF-0000-11AA-AA11-00306543ECAC",
                       "unique_guid": str(index)} for index in range(2)]
        report = fs.detect_fusion_drive(container, partitions)
        self.assertTrue(report["detected"])
        self.assertEqual(report["confidence"], "high")
        self.assertGreaterEqual(len(report["evidence"]), 3)
        self.assertFalse(fs.detect_fusion_drive({"container": {}}, [])["detected"])


class TestBSDAndZFS(unittest.TestCase):
    """G-0082, G-0083."""

    def test_ufs_superblock_fields(self):
        report = fs.parse_ufs_superblock(fs.make_fixture("ufs.img"))
        self.assertTrue(report["valid"], report["issues"])
        block = report["superblock"]
        self.assertEqual(block["variant"], "ufs1")
        self.assertEqual(block["block_size"], 4096)
        self.assertEqual(block["fragment_size"], 512)
        self.assertEqual(block["cylinder_groups"], 2)
        self.assertEqual(block["offset"], 8192)

    def test_ufs_little_endian_magic(self):
        image = bytearray(16 * 1024)
        struct.pack_into("<I", image, 8192, 0x19540119)
        struct.pack_into("<I", image, 8192 + 48, 8192)
        report = fs.parse_ufs_superblock(image)
        self.assertEqual(report["superblock"]["variant"], "ufs2")
        self.assertEqual(report["superblock"]["byte_order"], "little")

    def test_zfs_label_header_copies(self):
        report = fs.parse_zfs_label(fs.make_fixture("zfs.img"))
        self.assertTrue(report["valid"])
        self.assertEqual([label["offset"] for label in report["labels"]],
                         [0, 512, 262144, 262656])
        self.assertEqual(report["labels"][0]["txg"], 42)
        self.assertEqual(report["pool_names"], ["tank"])

    def test_zfs_metadata_import_rejects_unsafe_names(self):
        payload = {"datasets": [{"name": "tank/data"}, {"name": "../escape"},
                                {"name": "/absolute"}, {"name": 7}],
                   "snapshots": [{"name": "tank/data@snap", "readonly": True}]}
        report = fs.import_zfs_metadata(payload)
        self.assertEqual(len(report["imported"]), 2)
        self.assertEqual(len(report["rejected"]), 3)
        self.assertFalse(report["safe"])
        reasons = {item["reason"] for item in report["rejected"]}
        self.assertTrue(any("unsafe" in reason for reason in reasons))
        self.assertTrue(any("name" in reason for reason in reasons))


class TestBtrfs(unittest.TestCase):
    """G-0084, G-0085."""

    def test_btrfs_superblock_and_root_items(self):
        data = fs.make_fixture("btrfs.img")
        superblock = fs.parse_btrfs_superblock(data)
        self.assertTrue(superblock["valid"])
        self.assertEqual(superblock["superblock"]["generation"], 10)
        self.assertEqual(superblock["superblock"]["label"], "testfs")
        roots = fs.list_btrfs_subvolumes(data)
        self.assertEqual([r["name"] for r in roots["subvolumes"]], ["sub1", "snap1"])
        self.assertTrue(roots["subvolumes"][1]["is_snapshot"])

    def test_btrfs_subvolumes_from_metadata(self):
        roots = fs.list_btrfs_subvolumes(b"", metadata={"roots": [
            {"name": "data", "generation": 3, "flags": 0},
            {"name": "snap", "generation": 4, "flags": 1,
             "parent_uuid": "ab" * 16},
        ]})
        self.assertEqual([r["name"] for r in roots["subvolumes"]], ["data", "snap"])
        self.assertTrue(roots["subvolumes"][1]["readonly"])

    def test_btrfs_tree_comparison(self):
        before = {"subvolumes": [{"name": "data", "generation": 3, "flags": 0}]}
        after = {"subvolumes": [{"name": "data", "generation": 4, "flags": 1},
                                {"name": "snap", "generation": 4, "flags": 1}]}
        report = fs.compare_btrfs_trees(before, after)
        kinds = [(c["kind"], c.get("field")) for c in report["changes"]]
        self.assertIn(("added", None), kinds)
        self.assertIn(("changed", "generation"), kinds)
        self.assertIn(("changed", "flags"), kinds)


class TestOpticalAndCard(unittest.TestCase):
    """G-0086..G-0091."""

    def test_iso9660_joliet_and_records(self):
        report = fs.parse_iso9660(fs.make_fixture("iso9660.img"))
        self.assertTrue(report["valid"], report["issues"])
        self.assertTrue(report["joliet"])
        self.assertEqual(report["volumes"][0]["volume_identifier"], "TESTVOL")
        paths = [item["path"] for item in report["files"]]
        self.assertEqual(paths, ["README.TXT", "JOLIET.TXT"])
        self.assertTrue(any(item.get("joliet") for item in report["files"]))

    def test_el_torito_catalog_without_execution(self):
        report = fs.parse_el_torito(fs.make_fixture("iso9660.img"))
        self.assertTrue(report["valid"])
        self.assertTrue(report["boot_record"]["validation"]["key_bytes_valid"])
        self.assertEqual(report["boot_record"]["catalog_lba"], 22)
        entry = report["entries"][0]
        self.assertEqual(entry["media_type"], "1.44MB floppy")
        self.assertEqual(entry["image_lba"], 25)

    def test_el_torito_absent_is_reported(self):
        report = fs.parse_el_torito(fs.make_fixture("udf.img"))
        self.assertFalse(report["valid"])
        self.assertTrue(any("El Torito" in issue for issue in report["issues"]))

    def test_udf_anchor_and_partition_descriptor(self):
        report = fs.parse_udf(fs.make_fixture("udf.img"))
        self.assertTrue(report["valid"], report["issues"])
        self.assertEqual(report["anchor"]["main_sequence_lsn"], 300)
        self.assertEqual(report["partitions"][0]["contents"], "UDF")
        self.assertTrue(any(d.get("identifier") == "TESTVOL"
                            for d in report["descriptors"]))

    def test_sd_card_multiple_partitions_and_gaps(self):
        report = fs.analyze_sd_card(make_sd_image())
        self.assertEqual(report["scheme"], "mbr")
        self.assertEqual(len(report["partitions"]), 2)
        self.assertEqual([p["primary_filesystem"] for p in report["partitions"]],
                         ["fat", "fat"])
        self.assertEqual(report["classified"], 2)
        self.assertEqual(report["unclassified"], 0)
        self.assertEqual(report["gaps"], [])

    def test_android_guid_classification(self):
        partitions = partition_report(fs.make_fixture("gpt_android.img"))["partitions"]
        report = fs.classify_android_partitions(partitions)
        self.assertEqual([p["android_role"] for p in report["partitions"]],
                         ["android-boot", "android-recovery"])

    def test_recovery_partition_by_guid_and_name(self):
        partitions = [
            {"index": 1, "name": "", "type_guid": "de94bba4-06d1-4d40-a16a-bfd50179d6ac"},
            {"index": 2, "name": "Recovery", "type_guid": None},
            {"index": 3, "name": "Data", "type_guid": None},
        ]
        report = fs.classify_recovery_partitions(partitions)
        self.assertEqual(report["count"], 2)
        roles = [item["probable_role"] for item in report["partitions"]]
        self.assertIn("windows-recovery-environment", roles)
        self.assertIn("probable-recovery-by-name", roles)


class TestAnalysisAndExport(unittest.TestCase):
    """G-0092..G-0099."""

    def test_partition_space_view(self):
        partitions = [
            {"index": 1, "name": "one", "start_byte": 512, "sector_count": 100,
             "block_size": 512, "allocation_map": {
                 "cluster_size": 512,
                 "states": ["reserved", "reserved", "allocated", "free", "free"]}},
            {"index": 2, "name": "two", "start_byte": 512 + 100 * 512 + 512,
             "size_bytes": 5120, "allocated_bytes": 2048, "free_bytes": 3072},
        ]
        report = fs.partition_space_view(partitions, image_size=100 * 1024)
        self.assertEqual(report["partitions"][0]["allocated_bytes"], 512)
        self.assertEqual(report["partitions"][0]["free_bytes"], 1024)
        self.assertTrue(report["partitions"][0]["uninterpreted_bytes"] >= 0)
        self.assertEqual(len(report["gaps"]), 3)
        self.assertEqual(report["totals"]["gap_bytes"],
                         sum(g["size_bytes"] for g in report["gaps"]))

    def test_fragmentation_map(self):
        files = [{"path": "frag.bin", "size": 20,
                  "extents": [{"offset": 0, "length": 8},
                              {"offset": 16, "length": 4},
                              {"offset": 32, "length": 8}]},
                 {"path": "whole.bin", "size": 5,
                  "extents": [(10, 5)]}]
        report = fs.fragmentation_map(files)
        self.assertEqual(report["total_fragments"], 4)
        self.assertEqual(report["most_fragmented"]["path"], "frag.bin")
        self.assertEqual(len(report["files"][0]["gaps"]), 2)
        self.assertIn("run:8", report["files"][0]["map"])
        self.assertTrue(report["files"][1]["contiguous"])

    def test_duplicate_names_keep_distinct_paths(self):
        files = [{"path": "a/note.txt", "size": 4},
                 {"path": "b/note.txt", "size": 9},
                 {"path": "a/NOTE.TXT", "size": 1},
                 {"path": "a/unique.txt", "size": 2}]
        report = fs.find_duplicate_names(files)
        self.assertEqual(report["group_count"], 1)
        self.assertEqual(len(report["groups"][0]["members"]), 2)
        self.assertNotEqual(report["groups"][0]["members"][0]["path"],
                            report["groups"][0]["members"][1]["path"])
        self.assertEqual(fs.find_duplicate_names(files, case_sensitive=False)["groups"][0]["count"], 3)

    def test_directory_tree_comparison(self):
        left = [{"path": "a", "is_dir": True}, {"path": "a/x", "size": 4},
                {"path": "a/y", "size": 8}]
        right = [{"path": "a", "is_dir": True}, {"path": "a/x", "size": 5},
                 {"path": "a/z", "size": 2}]
        report = fs.compare_directory_trees(left, right, declared_origin="SRC",
                                            other_origin="SRC")
        self.assertEqual([item["path"] for item in report["added"]], ["a/z"])
        self.assertEqual([item["path"] for item in report["removed"]], ["a/y"])
        self.assertEqual(report["changed"][0]["changes"][0]["field"], "size")
        warned = fs.compare_directory_trees(left, right, declared_origin="A",
                                            other_origin="B")
        self.assertTrue(warned["issues"])

    def test_permission_and_flag_differences(self):
        left = [{"path": "a", "mode": 0o644, "flags": 0},
                {"path": "b", "mode": 0o600}]
        right = [{"path": "a", "mode": 0o600, "flags": 1},
                 {"path": "b", "mode": 0o600}]
        report = fs.compare_file_flags(left, right)
        self.assertEqual(report["count"], 2)
        self.assertEqual([d["field"] for d in report["differences"]], ["mode", "flags"])
        self.assertEqual(report["paths_compared"], 2)

    def test_consistency_rules_classify_violations(self):
        report = {
            "files": [{"path": "bad", "size": -3,
                       "extents": [{"offset": 10, "length": 20},
                                   {"offset": 20, "length": 5}]},
                      {"path": "dup", "size": 2}, {"path": "dup", "size": 3}],
            "partitions": [{"index": 1, "name": "p1", "start_byte": 0, "size_bytes": 100},
                           {"index": 2, "name": "p2", "start_byte": 50, "size_bytes": 100}],
            "allocation_map": {"cluster_size": 512,
                               "states": ["reserved", "reserved", "allocated", "free"],
                               "orphan_clusters": [2], "loop_clusters": [2],
                               "owners": {"1": "reserved-owner"}},
            "snapshots": [{"name": ""}],
            "subvolumes": [{"name": "empty", "generation": 0}],
        }
        result = fs.check_metadata_consistency(report)
        rules = {item["rule"] for item in result["findings"]}
        self.assertTrue({"FS001", "FS002", "FS003", "FS005", "FS008", "FS009",
                         "FS010", "FS011", "FS012"}.issubset(rules))
        self.assertGreater(result["by_severity"]["error"], 0)
        with self.assertRaises(TypeError):
            fs.check_metadata_consistency([1, 2])

    def test_jsonl_export_is_deterministic(self):
        inventory = {"volumes": [{"name": "v"}], "partitions": [{"index": 1}],
                     "files": [{"path": "a", "size": 2}], "snapshots": [{"name": "s"}]}
        output = fs.export_inventory_jsonl(inventory)
        self.assertEqual(output, fs.export_inventory_jsonl(inventory))
        lines = [json.loads(line) for line in output.splitlines()]
        self.assertEqual([line["record_type"] for line in lines],
                         ["volumes", "partitions", "files", "snapshots"])
        self.assertEqual(lines[2]["path"], "a")

    def test_parser_catalog_covers_formats(self):
        catalog = fs.parser_catalog()
        names = {item["filesystem"] for item in catalog}
        self.assertTrue({"fat12", "fat32", "exfat", "hfs+", "apfs", "ufs", "zfs",
                         "btrfs", "iso9660", "el-torito", "udf"}.issubset(names))
        for item in catalog:
            self.assertTrue(item["function"])
            self.assertTrue(item["limitations"])


class TestFixtures(unittest.TestCase):
    """G-0100."""

    def test_fixture_catalog_is_deterministic(self):
        catalog = fs.fixture_catalog()
        self.assertEqual(len(catalog), 11)
        self.assertEqual(catalog, fs.fixture_catalog())
        self.assertTrue(all(item["size_bytes"] > 0 for item in catalog))
        self.assertTrue(all("synthetic" in item["source"] for item in catalog))

    def test_fixtures_are_stable_bytes(self):
        for item in fs.fixture_catalog():
            data = fs.make_fixture(item["name"])
            self.assertEqual(len(data), item["size_bytes"])
            self.assertEqual(data, fs.make_fixture(item["name"]))
        with self.assertRaises(ValueError):
            fs.make_fixture("missing.img")

    def test_every_parser_runs_on_its_fixture(self):
        image = fs.make_fixture("fat12.img")
        parsers = (
            fs.parse_fat, fs.parse_exfat, fs.parse_hfs_catalog,
            fs.parse_apfs_container, fs.list_apfs_snapshots,
            fs.parse_ufs_superblock, fs.parse_zfs_label,
            fs.parse_btrfs_superblock, fs.list_btrfs_subvolumes,
            fs.parse_iso9660, fs.parse_el_torito, fs.parse_udf,
        )
        for parser in parsers:
            with self.subTest(parser=parser.__name__):
                self.assertIsInstance(parser(image), dict)

    def test_write_fixtures_respects_caller_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            written = fs.write_fixtures(directory)
            self.assertEqual(len(written), 11)
            self.assertEqual(Path(written[0]).read_bytes(),
                             fs.make_fixture(Path(written[0]).name))
            with self.assertRaises(FileExistsError):
                fs.write_fixtures(directory)
            fs.write_fixtures(directory, overwrite=True)

    def test_public_surface_has_no_device_or_write_helpers(self):
        public = set(fs.__all__)
        self.assertIn("parse_fat", public)
        self.assertIn("render_cluster_map", public)
        self.assertNotIn("mount", public)
        self.assertNotIn("write_image", public)


if __name__ == "__main__":
    unittest.main()
