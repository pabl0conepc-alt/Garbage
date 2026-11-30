"""W10 gap closure for the W3-01a block (G-0001..G-0017).

Covers the four checks applied to every ID: implementation present, public API
docstrings cite the ID, a nominal scenario exists, and the modules stay
offline/stdlib-only. Affected tests::

    python3 -m unittest tests.test_acquisition tests.test_w3_01a tests.test_w10_gap_01a
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import io
import struct
import unittest

from garbage_intel.acquisition import AcquisitionSource, parse_partition_table
from garbage_intel.errors import ValidationError
from garbage_intel.forensic_acquisition import (
    KINDS,
    AcquisitionManifest,
    AcquisitionTool,
    Authorization,
    BlockHashes,
    DigestSet,
    SourceSnapshot,
    acquire_bitwise,
    build_unreadable_report,
    describe_segment,
    digest_set_from_segments,
    from_json,
    hash_segments,
    hash_stream,
    inspect_aff4,
    inspect_e01,
    inspect_raw_segments,
    preflight_source,
    rebuild_from_manifest,
    to_json,
    validate_image_size,
    verify_block_hashes,
)
from tests.test_w3_01a import IMAGE, _make_aff4, _make_e01, _manifest_payload

MODULE_PATH = "garbage_intel/forensic_acquisition.py"
FORBIDDEN_IMPORTS = {
    "http", "os", "pathlib", "requests", "shutil", "socket", "subprocess",
    "urllib.request",
}

# Public callables that must name the catalogue idea they implement.
REQUIRED_IDS = {
    "to_json": ("G-0010",),
    "from_json": ("G-0010",),
    "AcquisitionTool": ("G-0001",),
    "Authorization": ("G-0012",),
    "SourceSnapshot": ("G-0002",),
    "preflight_source": ("G-0002",),
    "validate_image_size": ("G-0014",),
    "acquire_bitwise": ("G-0001",),
    "BlockDigest": ("G-0015",),
    "BlockHashes": ("G-0015",),
    "verify_block_hashes": ("G-0015",),
    "hash_stream": ("G-0016",),
    "SegmentDigest": ("G-0016",),
    "DigestSet": ("G-0016",),
    "hash_segments": ("G-0016",),
    "digest_set_from_segments": ("G-0016",),
    "SectorRange": ("G-0017",),
    "UnreadableSectors": ("G-0017",),
    "build_unreadable_report": ("G-0017",),
    "AcquisitionManifest": ("G-0010", "G-0011", "G-0012", "G-0013"),
    "ImageSegment": ("G-0008",),
    "describe_segment": ("G-0008",),
    "inspect_raw_segments": ("G-0008",),
    "rebuild_from_manifest": ("G-0009",),
    "E01SegmentInfo": ("G-0006",),
    "E01Metadata": ("G-0006",),
    "inspect_e01": ("G-0006",),
    "inspect_aff4": ("G-0007",),
}


class GapClosureTests(unittest.TestCase):
    def test_public_api_docstrings_cite_their_ids(self):
        """No public callable in the W3-01a module may lose its G-xxxx tag."""
        import garbage_intel.forensic_acquisition as module

        for name, expected in REQUIRED_IDS.items():
            doc = inspect.getdoc(getattr(module, name)) or ""
            for gap_id in expected:
                self.assertIn(gap_id, doc, f"{name} must cite {gap_id}")

    def test_acquisition_docstrings_cite_g0003_to_g0005(self):
        import garbage_intel.acquisition as module

        required = {
            "AcquisitionSource": ("G-0003", "G-0004"),
            "PartitionEntry": ("G-0005",),
            "PartitionTable": ("G-0005",),
            "parse_partition_table": ("G-0005",),
            "AcquisitionMetadata": ("G-0003", "G-0004", "G-0005"),
        }
        for name, expected in required.items():
            doc = inspect.getdoc(getattr(module, name)) or ""
            for gap_id in expected:
                self.assertIn(gap_id, doc, f"{name} must cite {gap_id}")

    def test_module_is_offline_stdlib_only(self):
        with open(MODULE_PATH, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & FORBIDDEN_IMPORTS, imported & FORBIDDEN_IMPORTS)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"open", "exec", "eval"}, node.func.id)

    def test_g0001_bitwise_copy_with_explicit_tool(self):
        tool = AcquisitionTool(name="op-imager", version="1")
        result = acquire_bitwise(io.BytesIO(IMAGE), io.BytesIO(), tool=tool, block_bytes=512)
        self.assertEqual(result["bytes"], len(IMAGE))
        self.assertEqual(result["tool"]["name"], "op-imager")

    def test_g0002_declared_write_protection_is_accepted(self):
        report = preflight_source(SourceSnapshot("MIDIA-01", "physical", True), require_write_protection=True)
        self.assertTrue(report["allowed"])

    def test_g0003_source_identity_is_preserved(self):
        source = AcquisitionSource("Example", "SSD-1", "SN-0001", 1024 * 1024, 512, 4096)
        self.assertEqual(source.to_dict()["serial_number"], "SN-0001")
        self.assertEqual(source.to_dict()["declared_capacity_bytes"], 1024 * 1024)

    def test_g0004_logical_and_physical_geometry(self):
        source = AcquisitionSource("Example", "SSD-1", "SN-0001", 1024 * 1024, 512, 4096)
        self.assertEqual((source.logical_sector_bytes, source.physical_sector_bytes), (512, 4096))
        with self.assertRaises(ValidationError):
            AcquisitionSource("Example", "SSD-1", "SN-0001", 1024 * 1024, 512, 768)

    def test_g0005_mbr_prefix_is_recorded(self):
        raw = bytearray(512)
        raw[450] = 0x07
        struct.pack_into("<II", raw, 454, 2048, 1024)
        raw[510:512] = b"\x55\xaa"
        raw = bytes(raw)
        table = parse_partition_table(raw)
        self.assertEqual(table.scheme, "mbr")
        self.assertEqual(table.entries[0].partition_type, "0x07")
        self.assertEqual(table.raw_table_sha256, hashlib.sha256(raw).hexdigest())

    def test_g0006_e01_metadata_is_imported(self):
        metadata = inspect_e01(_make_e01())
        self.assertTrue(metadata.integrity_ok)
        self.assertEqual(metadata.case_number, "CASO-123")
        self.assertEqual(metadata.image_size_bytes, 1024)

    def test_g0007_aff4_container_is_valid(self):
        report = inspect_aff4(_make_aff4())
        self.assertTrue(report["valid"], report["reasons"])
        self.assertTrue(all(item["crc_ok"] for item in report["components"]))

    def test_g0008_numbered_raw_segments_are_ordered(self):
        segments = [
            describe_segment("image.001", b"A" * 512),
            describe_segment("image.002", b"B" * 512),
        ]
        report = inspect_raw_segments(segments, expected_size_bytes=1024)
        self.assertTrue(report["valid"])
        self.assertEqual(report["ordered"], ["image.001", "image.002"])

    def test_g0009_manifest_reorders_without_inventing_parts(self):
        segments = [
            describe_segment("image.001", b"A" * 512),
            describe_segment("image.002", b"B" * 512),
        ]
        report = rebuild_from_manifest(
            [item.to_dict() for item in segments],
            [segments[1].to_dict(), segments[0].to_dict()],
        )
        self.assertTrue(report["complete"])
        self.assertEqual([item["index"] for item in report["ordered"]], [1, 2])

    def test_g0010_manifest_round_trip(self):
        manifest = AcquisitionManifest.from_dict(_manifest_payload())
        restored = from_json(to_json(manifest))
        self.assertEqual(restored.tool.version, "1.4.2")
        self.assertEqual(restored.started_at, "2026-11-29T13:00:00Z")
        self.assertEqual(restored.finished_at, "2026-11-29T13:00:05Z")

    def test_g0011_operator_id_is_an_opaque_token(self):
        payload = _manifest_payload()
        payload["operator_id"] = "OP-77"
        self.assertEqual(AcquisitionManifest.from_dict(payload).operator_id, "OP-77")
        payload["operator_id"] = "jane@example.org"
        with self.assertRaises(ValidationError):
            AcquisitionManifest.from_dict(payload)

    def test_g0012_authorization_nominal(self):
        authorization = Authorization(identifier="AUTH-01", scope="midia designada pelo operador")
        self.assertEqual(authorization.to_dict()["identifier"], "AUTH-01")
        payload = _manifest_payload()
        self.assertEqual(
            AcquisitionManifest.from_dict(payload).authorization.identifier,
            "AUTH-2026-0042",
        )

    def test_g0013_all_kinds_are_accepted(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                payload = _manifest_payload()
                payload["kind"] = kind
                self.assertEqual(AcquisitionManifest.from_dict(payload).kind, kind)
        payload = _manifest_payload()
        payload["kind"] = "snapshot"
        with self.assertRaises(ValidationError):
            AcquisitionManifest.from_dict(payload)

    def test_g0014_size_matches_declared_capacity_and_geometry(self):
        report = validate_image_size(1024, declared_size_bytes=1024, sector_count=2, bytes_per_sector=512)
        self.assertEqual(report["status"], "match")
        self.assertEqual(report["difference_bytes"], 0)

    def test_g0014_geometry_difference_is_reported(self):
        """Regression: geometry-only comparisons used to report no difference."""
        report = validate_image_size(2000, sector_count=4, bytes_per_sector=512)
        self.assertEqual(report["status"], "mismatch")
        self.assertEqual(report["difference_bytes"], -48)
        self.assertIn("-48", report["reasons"][0])

    def test_g0014_larger_logical_copy_is_not_called_smaller(self):
        """Regression: the logical note used to claim 'smaller' unconditionally."""
        report = validate_image_size(2000, declared_size_bytes=1000, kind="logical")
        self.assertEqual(report["status"], "not_applicable")
        self.assertEqual(report["difference_bytes"], 1000)
        self.assertIn("larger", report["reasons"][0])
        self.assertNotIn("smaller", report["reasons"][0])

    def test_g0015_hashes_survive_a_second_read(self):
        sink = io.BytesIO()
        result = acquire_bitwise(
            io.BytesIO(IMAGE), sink, tool=AcquisitionTool(name="imager", version="1"), block_bytes=512
        )
        report = verify_block_hashes(BlockHashes.from_acquisition(result), io.BytesIO(sink.getvalue()))
        self.assertTrue(report["match"])

    def test_g0016_segment_and_stream_digests_agree(self):
        totals = hash_segments([IMAGE])
        self.assertEqual(hash_stream(io.BytesIO(IMAGE)), {"bytes": len(IMAGE), **totals})
        segment = describe_segment("image.001", IMAGE)
        record = digest_set_from_segments(
            [segment], total_sha256=totals["sha256"], total_sha512=totals["sha512"]
        )
        self.assertIsInstance(record, DigestSet)
        self.assertEqual(record.total_size_bytes, len(IMAGE))

    def test_g0017_unreadable_report_is_nominal(self):
        report = build_unreadable_report(
            sector_bytes=512,
            total_sectors=8,
            entries=[{"start_sector": 1, "sector_count": 2, "reason": "unreadable"}],
        )
        payload = report.report()
        self.assertEqual(payload["ranges"][0]["byte_start"], 512)
        self.assertEqual(payload["ranges"][0]["byte_end"], 1536)
        self.assertEqual(payload["unavailable_bytes"], 1024)


if __name__ == "__main__":
    unittest.main()
