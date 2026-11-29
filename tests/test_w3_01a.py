"""W3-01a: offline acquisition/preservation ideas G-0001..G-0017.

Runs only this module::

    python3 -m unittest discover -s tests -p 'test_w3_01a.py' -v
"""

from __future__ import annotations

import hashlib
import io
import json
import struct
import unittest
import zipfile
import zlib

from garbage_intel.errors import ValidationError
from garbage_intel.forensic_acquisition import (
    AcquisitionManifest,
    AcquisitionTool,
    Authorization,
    BlockHashes,
    DigestSet,
    E01Metadata,
    ImageSegment,
    SourceSnapshot,
    UnreadableSectors,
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

VOLUME = "aff4://a2e14833-6020-44df-ba5e-3b224e102eb6"
IMAGE = b"A" * 600 + b"B" * 424


def _digests(data: bytes) -> dict[str, str]:
    return {"sha256": hashlib.sha256(data).hexdigest(), "sha512": hashlib.sha512(data).hexdigest()}


def _tool() -> dict:
    return {
        "name": "operator-selected-imager",
        "version": "1.4.2",
        "parameters": [{"name": "block-size", "value": "512"}, {"name": "verify", "value": "on"}],
    }


def _manifest_payload(data: bytes = IMAGE) -> dict:
    totals = hash_segments([data])
    return {
        "kind": "physical",
        "tool": _tool(),
        "started_at": "2026-11-29T10:00:00-03:00",
        "finished_at": "2026-11-29T13:00:05Z",
        "operator_id": "OP-77",
        "authorization": {
            "identifier": "AUTH-2026-0042",
            "scope": "midia removivel designada pelo operador",
            "granted_at": "2026-11-28T12:00:00Z",
        },
        "source_label": "MIDIA-01",
        "image_size_bytes": len(data),
        "digests": {
            "segments": [{"name": "image.001", "size_bytes": len(data), **_digests(data)}],
            "total_size_bytes": len(data),
            "total_sha256": totals["sha256"],
            "total_sha512": totals["sha512"],
        },
    }


def _e01_section(kind: str, payload: bytes, next_offset: int = 0, *, bad_crc: bool = False) -> bytes:
    descriptor = bytearray(76)
    descriptor[0:16] = kind.encode("ascii").ljust(16, b"\x00")
    struct.pack_into("<QQ", descriptor, 16, next_offset, 76 + len(payload))
    crc = zlib.adler32(descriptor[:72]) & 0xFFFFFFFF
    struct.pack_into("<I", descriptor, 72, crc + 1 if bad_crc else crc)
    return bytes(descriptor) + payload


def _e01_volume(*, sectors: int = 2, bad_crc: bool = False) -> bytes:
    payload = bytearray(94)
    struct.pack_into("<IIIII", payload, 0, 1, 4, 64, 512, sectors)
    payload[85:90] = b"EVF\x09\x0d"
    crc = zlib.adler32(payload[:90]) & 0xFFFFFFFF
    struct.pack_into("<I", payload, 90, crc + 1 if bad_crc else crc)
    return bytes(payload)


def _make_e01(
    *,
    header: str | None = None,
    bad_volume_crc: bool = False,
    bad_descriptor_crc: bool = False,
    last_section: str = "done",
) -> list[bytes]:
    header = header if header is not None else (
        "Case number: CASO-123\n"
        "Examiner name: Maria da Silva\n"
        "Description: Midia removivel\n"
        "Acquired on: 2026-11-29T10:00:00Z\n"
    )
    header_payload = zlib.compress(header.encode("utf-8"))
    first_specs = [("header", header_payload), ("volume", _e01_volume(bad_crc=bad_volume_crc)), ("next", b"")]
    offsets: list[int] = []
    offset = 13
    for _, payload in first_specs:
        offsets.append(offset)
        offset += 76 + len(payload)
    first = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<H", 1) + b"\x00\x00")
    for index, (kind, payload) in enumerate(first_specs):
        next_offset = offsets[index + 1] if index + 1 < len(offsets) else offsets[index]
        first += _e01_section(kind, payload, next_offset, bad_crc=bad_descriptor_crc and kind == "header")
    second = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<H", 2) + b"\x00\x00")
    second += _e01_section(last_section, b"", 13)
    return [bytes(first), bytes(second)]


def _aff4_turtle(stream_size: int = 1024) -> str:
    digest = hashlib.sha256(b"X" * stream_size).hexdigest()
    return (
        f"@prefix aff4: <http://aff4.org/Schema#> .\n"
        f"@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n"
        f"<{VOLUME}> a aff4:DiskImage, aff4:ContiguousImage, aff4:Image ;\n"
        f"    aff4:dataStream <{VOLUME}/00000000> ;\n"
        f'    aff4:size "{stream_size}"^^xsd:long ;\n'
        f'    aff4:hash "{digest}"^^aff4:SHA256 .\n\n'
        f"<{VOLUME}/00000000> a aff4:ImageStream ;\n"
        f'    aff4:size "{stream_size}"^^xsd:long ;\n'
        f'    aff4:chunkSize "1024"^^xsd:int .\n'
    )


def _make_aff4(
    *,
    include_stream: bool = True,
    include_turtle: bool = True,
    major: int = 1,
    stream_size: int = 1024,
) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("container.description", VOLUME + "\n")
        archive.writestr("version.txt", f"major={major}\nminor=0\ntool=offline-test 1.0\n")
        if include_turtle:
            archive.writestr("information.turtle", _aff4_turtle(stream_size))
        if include_stream:
            archive.writestr("00000000", b"X" * stream_size)
            archive.writestr("00000000.index", struct.pack("<QI", 0, stream_size))
        archive.comment = VOLUME.encode("utf-8")
    return buffer.getvalue()


class ToolAndPolicyTests(unittest.TestCase):
    def test_explicit_tool_selection_is_recorded(self):
        tool = AcquisitionTool.from_dict(_tool())
        self.assertTrue(tool.selected_explicitly)
        self.assertEqual(tool.name, "operator-selected-imager")
        self.assertEqual(tool.parameters, (("block-size", "512"), ("verify", "on")))

    def test_implicit_tool_selection_is_refused(self):
        with self.assertRaises(ValidationError):
            AcquisitionTool(name="dd", version="9", selected_explicitly=False)

    def test_tool_rejects_personal_data_and_bad_names(self):
        with self.assertRaises(ValidationError):
            AcquisitionTool(name="imager", version="1", parameters=(("operator", "jane@example.org"),))
        with self.assertRaises(ValidationError):
            AcquisitionTool(name="not a token", version="1")

    def test_write_protection_policy_refuses_physical_source(self):
        source = SourceSnapshot("MIDIA-01", "physical", write_protected=False)
        report = preflight_source(source, require_write_protection=True)
        self.assertFalse(report["allowed"])
        self.assertIn("write protector", report["reasons"][0])

    def test_write_protection_policy_accepts_protected_source(self):
        report = preflight_source(SourceSnapshot("MIDIA-01", "physical", True), require_write_protection=True)
        self.assertTrue(report["allowed"])

    def test_logical_copy_is_exempt_from_device_write_protection(self):
        report = preflight_source(SourceSnapshot("PASTA-01", "logical", False), require_write_protection=True)
        self.assertTrue(report["allowed"])
        self.assertIn("does not apply", report["reasons"][0])

    def test_invalid_source_kind_is_rejected(self):
        with self.assertRaises(ValidationError):
            SourceSnapshot("X", "magic", False)


class SizeValidationTests(unittest.TestCase):
    def test_size_matches_declared_capacity(self):
        report = validate_image_size(1024, declared_size_bytes=1024, kind="physical")
        self.assertEqual(report["status"], "match")

    def test_size_mismatch_reports_difference(self):
        report = validate_image_size(1000, declared_size_bytes=1024, kind="volume")
        self.assertEqual(report["status"], "mismatch")
        self.assertEqual(report["difference_bytes"], -24)

    def test_geometry_is_checked_too(self):
        report = validate_image_size(1024, sector_count=2, bytes_per_sector=512)
        self.assertEqual(report["status"], "match")
        mismatch = validate_image_size(1023, sector_count=2, bytes_per_sector=512)
        self.assertEqual(mismatch["status"], "mismatch")

    def test_missing_declaration_is_not_a_silent_match(self):
        report = validate_image_size(1024)
        self.assertEqual(report["status"], "not_assessed")

    def test_logical_size_difference_is_informational(self):
        report = validate_image_size(512, declared_size_bytes=1_000_000, kind="logical")
        self.assertEqual(report["status"], "not_applicable")


class BlockHashTests(unittest.TestCase):
    def test_bitwise_copy_hashes_each_block(self):
        result = acquire_bitwise(
            io.BytesIO(IMAGE), io.BytesIO(), tool=AcquisitionTool(name="imager", version="1"), block_bytes=512
        )
        self.assertEqual(result["bytes"], len(IMAGE))
        self.assertEqual([block.index for block in result["blocks"]], [1, 2])
        self.assertEqual(result["sha256"], hashlib.sha256(IMAGE).hexdigest())
        self.assertEqual(result["sha512"], hashlib.sha512(IMAGE).hexdigest())

    def test_hashes_after_write_match_hashes_during_copy(self):
        sink = io.BytesIO()
        result = acquire_bitwise(
            io.BytesIO(IMAGE), sink, tool=AcquisitionTool(name="imager", version="1"), block_bytes=512
        )
        report = verify_block_hashes(BlockHashes.from_acquisition(result), io.BytesIO(sink.getvalue()))
        self.assertTrue(report["match"])
        self.assertEqual(report["blocks_checked"], 2)

    def test_written_image_tampering_is_detected(self):
        sink = io.BytesIO()
        result = acquire_bitwise(
            io.BytesIO(IMAGE), sink, tool=AcquisitionTool(name="imager", version="1"), block_bytes=512
        )
        written = bytearray(sink.getvalue())
        written[600] ^= 0x01
        report = verify_block_hashes(BlockHashes.from_acquisition(result), io.BytesIO(bytes(written)))
        self.assertFalse(report["match"])
        fields = {item["field"] for item in report["mismatches"]}
        self.assertIn("sha256", fields)
        self.assertIn("total_sha512", fields)

    def test_truncated_written_image_is_detected(self):
        result = acquire_bitwise(
            io.BytesIO(IMAGE), io.BytesIO(), tool=AcquisitionTool(name="imager", version="1"), block_bytes=512
        )
        report = verify_block_hashes(BlockHashes.from_acquisition(result), io.BytesIO(IMAGE[:512]))
        self.assertFalse(report["match"])
        self.assertIn("presence", {item["field"] for item in report["mismatches"]})

    def test_block_hashes_round_trip(self):
        result = acquire_bitwise(
            io.BytesIO(b"C" * 512), io.BytesIO(), tool=AcquisitionTool(name="imager", version="1"), block_bytes=512
        )
        record = BlockHashes.from_acquisition(result)
        self.assertEqual(BlockHashes.from_dict(json.loads(json.dumps(record.to_dict()))).to_dict(), record.to_dict())

    def test_invalid_block_size_is_rejected(self):
        with self.assertRaises(ValidationError):
            acquire_bitwise(io.BytesIO(b"x"), io.BytesIO(), tool=AcquisitionTool(name="i", version="1"), block_bytes=10)

    def test_hash_stream_computes_both_algorithms(self):
        report = hash_stream(io.BytesIO(IMAGE), chunk_bytes=512)
        self.assertEqual(report, {"bytes": len(IMAGE), **_digests(IMAGE)})


class SegmentDigestTests(unittest.TestCase):
    def test_segment_digests_and_total(self):
        first, second = b"A" * 512, b"B" * 512
        segments = [
            describe_segment("image.001", first),
            describe_segment("image.002", second),
        ]
        self.assertEqual([item.index for item in segments], [1, 2])
        totals = hash_segments([first, second])
        record = digest_set_from_segments(segments, total_sha256=totals["sha256"], total_sha512=totals["sha512"])
        self.assertEqual(record.total_size_bytes, 1024)
        self.assertEqual(record.segments[0].sha256, hashlib.sha256(first).hexdigest())
        self.assertEqual(record.segments[1].sha512, hashlib.sha512(second).hexdigest())

    def test_total_must_match_segment_sum(self):
        segment = describe_segment("image.001", b"Z" * 512)
        with self.assertRaises(ValidationError):
            DigestSet(
                segments=(segment,),
                total_size_bytes=513,
                total_sha256="0" * 64,
                total_sha512="0" * 128,
            )

    def test_digest_width_is_validated(self):
        with self.assertRaises(ValidationError):
            ImageSegment(index=1, name="image.001", size_bytes=1, sha256="abc", sha512="0" * 128)

    def test_descriptor_rejects_index_that_disagrees_with_suffix(self):
        with self.assertRaises(ValidationError):
            describe_segment("image.001", b"x", index=2)


class UnreadableSectorTests(unittest.TestCase):
    def test_adjacent_ranges_are_merged_and_reported(self):
        report = build_unreadable_report(
            sector_bytes=512,
            total_sectors=8,
            entries=[
                {"start_sector": 1, "sector_count": 2, "reason": "unreadable"},
                {"start_sector": 3, "sector_count": 1, "reason": "unreadable", "note": "same cause"},
                {"start_sector": 6, "sector_count": 1, "reason": "skipped"},
            ],
        )
        payload = report.report()
        self.assertEqual(len(payload["ranges"]), 2)
        self.assertEqual(payload["ranges"][0]["sector_count"], 3)
        self.assertEqual(payload["ranges"][0]["byte_start"], 512)
        self.assertEqual(payload["ranges"][1]["reason"], "skipped")
        self.assertEqual(payload["unavailable_bytes"], 4 * 512)

    def test_overlapping_ranges_are_refused(self):
        with self.assertRaises(ValidationError):
            build_unreadable_report(
                sector_bytes=512,
                total_sectors=8,
                entries=[
                    {"start_sector": 1, "sector_count": 3, "reason": "unreadable"},
                    {"start_sector": 2, "sector_count": 1, "reason": "skipped"},
                ],
            )

    def test_range_beyond_geometry_is_refused(self):
        with self.assertRaises(ValidationError):
            build_unreadable_report(
                sector_bytes=512,
                total_sectors=4,
                entries=[{"start_sector": 4, "sector_count": 1, "reason": "unreadable"}],
            )

    def test_report_round_trip(self):
        report = build_unreadable_report(
            sector_bytes=512, total_sectors=4, entries=[{"start_sector": 0, "sector_count": 1, "reason": "not_acquired"}]
        )
        restored = UnreadableSectors.from_dict(json.loads(json.dumps(report.to_dict())))
        self.assertEqual(restored.to_dict(), report.to_dict())


class ManifestTests(unittest.TestCase):
    def test_manifest_round_trip_preserves_provenance(self):
        payload = _manifest_payload()
        result = acquire_bitwise(
            io.BytesIO(IMAGE), io.BytesIO(), tool=AcquisitionTool.from_dict(payload["tool"]), block_bytes=512
        )
        payload["block_hashes"] = BlockHashes.from_acquisition(result).to_dict()
        payload["unreadable"] = build_unreadable_report(
            sector_bytes=512,
            total_sectors=2,
            entries=[{"start_sector": 1, "sector_count": 1, "reason": "unreadable"}],
        ).report()
        payload["notes"] = "Midia removervel, sem identificacao de pessoas."
        manifest = AcquisitionManifest.from_dict(payload)
        raw = to_json(manifest)
        self.assertEqual(json.loads(raw)["format"], "garbage-forensic-acquisition/1")
        restored = from_json(raw)
        self.assertEqual(restored.kind, "physical")
        self.assertEqual(restored.tool.version, "1.4.2")
        self.assertEqual(restored.operator_id, "OP-77")
        self.assertEqual(restored.authorization.identifier, "AUTH-2026-0042")
        self.assertEqual(restored.digests.total_sha256, _digests(IMAGE)["sha256"])
        self.assertIsNotNone(restored.block_hashes)
        self.assertEqual(restored.unreadable.ranges[0].reason, "unreadable")
        self.assertEqual(from_json(raw).to_dict(), restored.to_dict())

    def test_timestamps_are_normalised_to_utc(self):
        manifest = AcquisitionManifest.from_dict(_manifest_payload())
        self.assertEqual(manifest.started_at, "2026-11-29T13:00:00Z")
        self.assertEqual(manifest.finished_at, "2026-11-29T13:00:05Z")

    def test_end_before_start_is_rejected(self):
        payload = _manifest_payload()
        payload["started_at"], payload["finished_at"] = payload["finished_at"], payload["started_at"]
        with self.assertRaises(ValidationError):
            AcquisitionManifest.from_dict(payload)

    def test_operator_must_be_an_opaque_token(self):
        payload = _manifest_payload()
        payload["operator_id"] = "jane@example.org"
        with self.assertRaises(ValidationError):
            AcquisitionManifest.from_dict(payload)

    def test_authorization_must_not_contain_personal_identifiers(self):
        payload = _manifest_payload()
        payload["authorization"]["scope"] = "processo 123.456.789-00"
        with self.assertRaises(ValidationError):
            AcquisitionManifest.from_dict(payload)

    def test_unknown_kind_and_schema_are_rejected(self):
        payload = _manifest_payload()
        payload["kind"] = "snapshot"
        with self.assertRaises(ValidationError):
            AcquisitionManifest.from_dict(payload)
        payload = _manifest_payload()
        payload["schema_version"] = 99
        with self.assertRaises(ValidationError):
            AcquisitionManifest.from_dict(payload)

    def test_block_hashes_must_cover_the_whole_image(self):
        payload = _manifest_payload()
        result = acquire_bitwise(
            io.BytesIO(IMAGE[:512]), io.BytesIO(), tool=AcquisitionTool(name="i", version="1"), block_bytes=512
        )
        payload["block_hashes"] = BlockHashes.from_acquisition(result).to_dict()
        with self.assertRaises(ValidationError):
            AcquisitionManifest.from_dict(payload)

    def test_from_json_rejects_non_utf8(self):
        with self.assertRaises(ValidationError):
            from_json(b"\xff\xfe")


class RawSegmentTests(unittest.TestCase):
    def setUp(self):
        self.segments = [
            describe_segment("image.001", b"A" * 512),
            describe_segment("image.002", b"B" * 512),
        ]

    def test_numbered_sequence_is_complete(self):
        report = inspect_raw_segments(self.segments, expected_size_bytes=1024)
        self.assertTrue(report["valid"])
        self.assertEqual(report["ordered"], ["image.001", "image.002"])
        self.assertEqual(report["total_bytes"], 1024)

    def test_gap_in_sequence_is_reported(self):
        segments = [self.segments[0], describe_segment("image.003", b"C" * 512)]
        report = inspect_raw_segments(segments)
        self.assertFalse(report["valid"])
        self.assertEqual(report["missing_indices"], [2])
        self.assertEqual(report["ordered"], [])

    def test_expected_size_mismatch_is_reported(self):
        report = inspect_raw_segments(self.segments, expected_size_bytes=1023)
        self.assertFalse(report["valid"])
        self.assertIn("sum to 1024", report["reasons"][0])

    def test_manifest_order_is_reconstructed_from_declared_indexes(self):
        manifest = [item.to_dict() for item in self.segments]
        available = [self.segments[1].to_dict(), self.segments[0].to_dict()]
        report = rebuild_from_manifest(manifest, available)
        self.assertTrue(report["complete"])
        self.assertEqual([item["index"] for item in report["ordered"]], [1, 2])

    def test_manifest_never_invents_a_missing_part(self):
        manifest = [item.to_dict() for item in self.segments]
        report = rebuild_from_manifest(manifest, [self.segments[0].to_dict()])
        self.assertFalse(report["complete"])
        self.assertEqual(report["missing"], [2])
        self.assertEqual(report["ordered"], [])
        self.assertIsNone(report["total_bytes"])

    def test_manifest_detects_hash_mismatch_and_unexpected_part(self):
        manifest = [item.to_dict() for item in self.segments]
        altered = describe_segment("image.002", b"X" * 512).to_dict()
        extra = describe_segment("image.003", b"C" * 512).to_dict()
        report = rebuild_from_manifest(manifest, [self.segments[0].to_dict(), altered, extra])
        self.assertFalse(report["complete"])
        self.assertEqual(report["unexpected"], [3])
        fields = {(item["index"], item["field"]) for item in report["mismatches"]}
        self.assertIn((2, "sha256"), fields)


class E01Tests(unittest.TestCase):
    def test_e01_metadata_is_preserved(self):
        metadata = inspect_e01(_make_e01())
        self.assertIsInstance(metadata, E01Metadata)
        self.assertEqual(metadata.case_number, "CASO-123")
        self.assertEqual(metadata.description, "Midia removivel")
        self.assertEqual(metadata.acquired_at, "2026-11-29T10:00:00Z")
        self.assertEqual(metadata.image_size_bytes, 1024)
        self.assertEqual([item.number for item in metadata.segments], [1, 2])
        self.assertTrue(metadata.integrity_ok)

    def test_e01_examiner_name_is_dropped(self):
        metadata = inspect_e01(_make_e01())
        serialised = json.dumps(metadata.to_dict(), ensure_ascii=False)
        self.assertNotIn("Maria", serialised)
        self.assertTrue(any("ignored" in note and "person" in note for note in metadata.notes))

    def test_e01_bad_volume_checksum_is_reported_without_rejecting(self):
        metadata = inspect_e01(_make_e01(bad_volume_crc=True))
        self.assertFalse(metadata.integrity_ok)
        self.assertTrue(any("volume" in note and "checksum" in note for note in metadata.notes))

    def test_e01_bad_descriptor_checksum_is_reported(self):
        metadata = inspect_e01(_make_e01(bad_descriptor_crc=True))
        self.assertFalse(metadata.integrity_ok)
        self.assertTrue(any("descriptor checksum" in note for note in metadata.notes))

    def test_e01_last_segment_marked_next_is_reported(self):
        metadata = inspect_e01(_make_e01(last_section="next"))
        self.assertFalse(metadata.integrity_ok)
        self.assertTrue(any("not supplied" in note for note in metadata.notes))

    def test_e01_rejects_wrong_signature_and_segment_count(self):
        segments = _make_e01()
        broken = bytearray(segments[0])
        broken[0] = ord("X")
        with self.assertRaises(ValidationError):
            inspect_e01([bytes(broken), segments[1]])
        with self.assertRaises(ValidationError):
            inspect_e01(segments, expected_segments=3)

    def test_e01_round_trip(self):
        metadata = inspect_e01(_make_e01())
        self.assertEqual(E01Metadata.from_dict(json.loads(json.dumps(metadata.to_dict()))).to_dict(), metadata.to_dict())


class AFF4Tests(unittest.TestCase):
    def test_valid_aff4_container(self):
        report = inspect_aff4(_make_aff4())
        self.assertTrue(report["valid"], report["reasons"])
        self.assertEqual(report["volume_uri"], VOLUME)
        self.assertEqual(report["version"]["major"], "1")
        self.assertEqual(report["image_size_bytes"], 1024)
        self.assertEqual(report["streams"][0]["hashes"]["sha256"], hashlib.sha256(b"X" * 1024).hexdigest())
        self.assertEqual(len(report["components"]), 5)
        self.assertTrue(all(item["crc_ok"] for item in report["components"]))

    def test_missing_stream_component_is_reported(self):
        report = inspect_aff4(_make_aff4(include_stream=False))
        self.assertFalse(report["valid"])
        self.assertTrue(any("missing" in reason for reason in report["reasons"]))

    def test_missing_turtle_is_reported(self):
        report = inspect_aff4(_make_aff4(include_turtle=False))
        self.assertFalse(report["valid"])
        self.assertTrue(any("information.turtle" in reason for reason in report["reasons"]))

    def test_unsupported_version_is_reported(self):
        report = inspect_aff4(_make_aff4(major=2))
        self.assertFalse(report["valid"])
        self.assertTrue(any("major version" in reason for reason in report["reasons"]))

    def test_bad_zip_data_is_rejected(self):
        with self.assertRaises(ValidationError):
            inspect_aff4(b"not a zip container")

    def test_per_segment_hashes_are_available_for_components(self):
        report = inspect_aff4(_make_aff4())
        component = next(item for item in report["components"] if item["name"] == "00000000")
        self.assertEqual(component["sha256"], hashlib.sha256(b"X" * 1024).hexdigest())
        self.assertEqual(component["sha512"], hashlib.sha512(b"X" * 1024).hexdigest())


if __name__ == "__main__":
    unittest.main()
