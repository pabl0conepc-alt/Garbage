"""Tests for acquisition workflow ideas G-0018..G-0034 (wave 3 / 01b).

Only the new ``garbage_intel.acquisition_workflow`` module is exercised. G-0021
and G-0022 already live in ``garbage_intel.bagit`` and are not repeated here.
All fixtures are generated in memory: no network, external tool, real device or
personal data is involved.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import acquisition_workflow as aw
from garbage_intel.errors import ValidationError


def _der(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        header = bytes((length,))
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes((0x80 | len(raw),)) + raw
    return bytes((tag,)) + header + value


def _int_der(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der(0x02, raw)


def _oid_der(dotted: str) -> bytes:
    arcs = [int(part) for part in dotted.split(".")]
    content = bytes((arcs[0] * 40 + arcs[1],))
    for arc in arcs[2:]:
        groups = [arc & 0x7F]
        arc >>= 7
        while arc:
            groups.append((arc & 0x7F) | 0x80)
            arc >>= 7
        content += bytes(reversed(groups))
    return _der(0x06, content)


def _octet_der(value: bytes) -> bytes:
    return _der(0x04, value)


def make_token(
    manifest: bytes,
    *,
    gen_time: bytes = b"20261129233000Z",
    imprint_oid: str = "2.16.840.1.101.3.4.2.1",
) -> bytes:
    """Build a minimal RFC 3161-shaped CMS token with a real SHA-256 imprint."""
    imprint = _der(
        0x30,
        _der(0x30, _oid_der(imprint_oid))
        + _octet_der(hashlib.sha256(manifest).digest()),
    )
    tst_info = _der(
        0x30,
        _int_der(1)
        + _oid_der("1.2.3.4.5")
        + imprint
        + _int_der(77)
        + _der(0x18, gen_time)
        + _int_der(1234)
        + _der(0x01, b"\xff"),
    )
    content_type = _oid_der("1.2.840.113549.1.7.2")
    tst_info_oid = _oid_der("1.2.840.113549.1.9.16.1.4")
    signed_data = _der(
        0x30,
        _int_der(1) + tst_info_oid + _der(0xA0, _octet_der(tst_info)),
    )
    return _der(0x30, content_type + _der(0xA0, signed_data))


def fake_pem_cert() -> str:
    """A structurally valid (not cryptographically valid) X.509-shaped PEM."""
    tbs = _der(0x30, _int_der(1))
    algorithm = _der(0x30, _oid_der("1.2.840.113549.1.1.11") + _octet_der(b"\x05\x00"))
    signature = _octet_der(b"\x00" * 32)
    der = _der(0x30, tbs + algorithm + signature)
    encoded = base64.b64encode(der).decode("ascii")
    lines = "\n".join(encoded[index : index + 64] for index in range(0, len(encoded), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"


DIGEST = "a" * 64


class BlockMapTests(unittest.TestCase):
    def test_g0019_all_four_states_are_mapped(self):
        table = aw.build_block_map(
            10_000,
            512,
            acquired=[(0, 1024)],
            ignored=[(1024, 512)],
            unreadable=[(1536, 512)],
            digests={0: DIGEST},
        )
        self.assertEqual(table.total_bytes, 10_000)
        self.assertEqual(table.bytes_for("acquired"), 1024)
        self.assertEqual(table.bytes_for("ignored"), 512)
        self.assertEqual(table.bytes_for("unreadable"), 512)
        self.assertEqual(table.bytes_for("pending"), 10_000 - 2048)
        self.assertEqual([span.state for span in table.spans[:3]],
                         ["acquired", "ignored", "unreadable"])
        self.assertEqual(table.spans[-1].start_byte + table.spans[-1].length_bytes, 10_000)
        restored = aw.BlockMap.from_dict(json.loads(aw.to_json(table)))
        self.assertEqual(restored.to_dict(), table.to_dict())

    def test_g0019_unaligned_overlapping_and_stray_digests_rejected(self):
        with self.assertRaises(ValidationError):
            aw.build_block_map(10000, 512, acquired=[(1, 512)])
        with self.assertRaises(ValidationError):
            aw.build_block_map(10000, 512, acquired=[(0, 1024)], unreadable=[(512, 512)])
        with self.assertRaises(ValidationError):
            aw.build_block_map(10000, 512, acquired=[(0, 512)], digests={512: DIGEST})
        with self.assertRaises(ValidationError):
            aw.build_block_map(10000, 512, acquired=[(0, 512)], digests={0: "xyz"})

    def test_g0019_last_short_block_is_allowed(self):
        table = aw.build_block_map(1000, 512, acquired=[(512, 488)])
        self.assertEqual(table.spans[-1].length_bytes, 488)

    def test_g0018_resume_plan_skips_verified_blocks(self):
        table = aw.build_block_map(4096, 512, acquired=[(0, 1024)], digests={0: DIGEST})
        plan = aw.resume_plan(table, observed_digests={0: DIGEST})
        self.assertTrue(plan["resumable"])
        self.assertEqual(plan["verified_spans"], 1)
        self.assertEqual(plan["next_offset"], 1024)
        self.assertEqual(plan["pending_bytes"], 3072)
        self.assertEqual(plan["digest_mismatches"], [])

    def test_g0018_mismatched_block_is_queued_for_reacquisition(self):
        table = aw.build_block_map(1024, 512, acquired=[(0, 512)], digests={0: DIGEST})
        plan = aw.resume_plan(table, observed_digests={0: "b" * 64})
        self.assertFalse(plan["resumable"])
        self.assertEqual(plan["pending_spans"][0]["reason"], "digest_mismatch")
        self.assertEqual(plan["digest_mismatches"][0]["expected"], DIGEST)
        self.assertEqual(plan["next_offset"], 0)
        self.assertEqual(table.spans[0].state, "acquired")

    def test_g0018_without_observation_trusts_the_map_as_recorded(self):
        table = aw.build_block_map(1024, 512, acquired=[(0, 512)], digests={0: DIGEST})
        plan = aw.resume_plan(table)
        self.assertTrue(plan["resumable"])
        self.assertEqual(plan["verified_spans"], 0)
        self.assertEqual(plan["next_offset"], 512)


class ConfigChangeTests(unittest.TestCase):
    def test_g0020_diff_reports_added_removed_and_modified(self):
        before = aw.config_snapshot(
            "attempt-1", tool="imager", tool_version="1.0",
            parameters={"block_size": "512", "hash": "sha256"},
            started_at="2026-11-29T10:00:00Z",
        )
        after = aw.config_snapshot(
            "attempt-2", tool="imager", tool_version="1.1",
            parameters={"block_size": "1024", "verify": "true"},
            started_at="2026-11-29T11:00:00Z",
        )
        diff = aw.diff_config_snapshots(before, after)
        self.assertTrue(diff["changed"])
        self.assertEqual(diff["before_attempt"], "attempt-1")
        self.assertEqual(diff["after_attempt"], "attempt-2")
        self.assertEqual([entry["key"] for entry in diff["modified"]],
                         ["parameters.block_size", "tool_version"])
        self.assertEqual(diff["added"][0]["key"], "parameters.verify")
        self.assertEqual(diff["removed"][0]["key"], "parameters.hash")
        self.assertEqual(diff["count"], 4)

    def test_g0020_identical_snapshots_have_no_changes(self):
        snapshot = aw.config_snapshot("a", tool="t", tool_version="1")
        diff = aw.diff_config_snapshots(snapshot, dict(snapshot))
        self.assertFalse(diff["changed"])
        self.assertEqual(diff["count"], 0)

    def test_g0020_invalid_keys_rejected(self):
        with self.assertRaises(ValidationError):
            aw.config_snapshot("a", tool="t", tool_version="1", settings={"bad key": "x"})
        with self.assertRaises(ValidationError):
            aw.config_snapshot("a", tool="t", tool_version="1", settings={"x": ["not scalar"]})


class SignatureTests(unittest.TestCase):
    def setUp(self):
        self.manifest = b'{"files": [{"name": "disk.raw", "sha256": "' + DIGEST.encode() + b'"}]}'
        self.key = "operator-controlled-secret-key"

    def test_g0023_detached_tag_covers_exact_bytes_and_hides_key(self):
        record = aw.detach_sign_manifest(
            self.manifest, key=self.key, signer="acquisition-operator"
        )
        self.assertEqual(record["algorithm"], "HMAC-SHA256")
        self.assertEqual(record["manifest_sha256"], hashlib.sha256(self.manifest).hexdigest())
        self.assertEqual(
            record["signature"],
            hmac.new(self.key.encode(), self.manifest, hashlib.sha256).hexdigest(),
        )
        self.assertNotIn(self.key, json.dumps(record))

    def test_g0024_hmac_record_verifies_and_rejects_wrong_key(self):
        record = aw.detach_sign_manifest(self.manifest, key=self.key, signer="operator")
        good = aw.verify_detached_signature(self.manifest, record, key=self.key)
        self.assertTrue(good["valid"])
        self.assertTrue(good["signature_valid"])
        self.assertEqual(good["status"], "verified")
        self.assertFalse(good["chain"]["used"])
        bad = aw.verify_detached_signature(self.manifest, record, key="another-secret-key-123")
        self.assertFalse(bad["valid"])
        self.assertFalse(bad["signature_valid"])
        tampered = aw.verify_detached_signature(self.manifest + b" ", record, key=self.key)
        self.assertFalse(tampered["valid"])
        self.assertIn("manifest digest", " ".join(tampered["issues"]))
        missing_key = aw.verify_detached_signature(self.manifest, record)
        self.assertEqual(missing_key["status"], "key_missing")

    def test_g0024_external_signature_reports_chain_without_claiming_trust(self):
        record = {
            "algorithm": "sha256WithRSAEncryption",
            "manifest_sha256": hashlib.sha256(self.manifest).hexdigest(),
            "signature": "303...",
            "certificate_chain": fake_pem_cert(),
        }
        result = aw.verify_detached_signature(self.manifest, record)
        self.assertIsNone(result["signature_valid"])
        self.assertEqual(result["status"], "unverified_offline")
        self.assertTrue(result["chain"]["used"])
        self.assertEqual(len(result["chain"]["entries"]), 1)
        self.assertEqual(
            result["chain"]["entries"][0]["signature_algorithm_oid"],
            "1.2.840.113549.1.1.11",
        )
        self.assertFalse(result["chain"]["trust_validated"])
        self.assertIn("trust path", " ".join(result["issues"]))

    def test_g0024_malformed_chain_is_reported_not_raised(self):
        result = aw.verify_detached_signature(
            self.manifest,
            {"algorithm": "external", "certificate_chain": "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----"},
        )
        self.assertFalse(result["chain"]["used"])
        self.assertTrue(result["chain"]["issues"])


class TimestampTests(unittest.TestCase):
    def setUp(self):
        self.manifest = b'{"manifest": "sha256 of acquisition"}'

    def test_g0025_request_record_contains_only_the_digest(self):
        request = aw.timestamp_request_record(self.manifest, nonce=99)
        self.assertEqual(request["algorithm"], "sha256")
        self.assertEqual(request["message_imprint_hex"], hashlib.sha256(self.manifest).hexdigest())
        self.assertEqual(request["nonce"], 99)
        self.assertNotIn(self.manifest.decode(), json.dumps(request))

    def test_g0025_token_is_parsed_and_imprint_matches(self):
        token = make_token(self.manifest)
        parsed = aw.parse_timestamp_token(token)
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(parsed["policy_oid"], "1.2.3.4.5")
        self.assertEqual(parsed["imprint_algorithm"], "sha256")
        self.assertEqual(parsed["serial_number"], 77)
        self.assertEqual(parsed["gen_time"], "2026-11-29T23:30:00Z")
        self.assertEqual(parsed["nonce"], 1234)
        result = aw.verify_timestamp_token(token, self.manifest)
        self.assertTrue(result["valid"])
        self.assertTrue(result["imprint_matches"])
        self.assertFalse(result["signature_verified"])

    def test_g0025_tampered_manifest_and_bad_token_are_rejected(self):
        token = make_token(self.manifest)
        result = aw.verify_timestamp_token(token, self.manifest + b"tampered")
        self.assertFalse(result["valid"])
        self.assertFalse(result["imprint_matches"])
        malformed = aw.verify_timestamp_token(b"\x30\x03\x02\x01\x01", self.manifest)
        self.assertFalse(malformed["valid"])
        self.assertTrue(malformed["issues"])

    def test_g0025_unsupported_imprint_algorithm_is_flagged(self):
        token = make_token(self.manifest, imprint_oid="2.16.840.1.101.3.4.2.9")
        parsed = aw.parse_timestamp_token(token)
        self.assertFalse(parsed["valid"])
        self.assertIsNone(parsed["imprint_algorithm"])
        self.assertTrue(any("unsupported messageImprint" in item for item in parsed["issues"]))
        self.assertFalse(aw.verify_timestamp_token(token, self.manifest)["valid"])
        request = aw.timestamp_request_record(self.manifest, algorithm="sha512")
        self.assertEqual(request["message_imprint_bytes"], 64)


class ClockAndCustodyTests(unittest.TestCase):
    def test_g0026_device_host_and_record_clocks_are_distinct(self):
        result = aw.time_provenance(
            "2026-11-29T10:00:10+00:00",
            "2026-11-29T10:00:00+00:00",
            recorded_at="2026-11-29T10:00:03+00:00",
            timezone_name="America/Sao_Paulo",
        )
        self.assertEqual(result["device"]["reported"], "2026-11-29T10:00:10+00:00")
        self.assertEqual(result["device"]["source"], "device")
        self.assertEqual(result["host"]["source"], "host")
        self.assertEqual(result["record"]["source"], "local_record")
        self.assertEqual(result["device_minus_host_seconds"], 10)
        self.assertEqual(result["record_minus_host_seconds"], 3)
        self.assertEqual(result["timezone"], "America/Sao_Paulo")
        with self.assertRaises(ValidationError):
            aw.time_provenance("2026-11-29T10:00:00", "2026-11-29T10:00:00Z")

    def test_g0028_transfer_receipt_round_trip_and_check(self):
        receipt = aw.TransferReceipt(
            receipt_id="TR-001",
            case_reference="CASE-1",
            source_custodian="origin-custodian",
            destination_custodian="receiving-custodian",
            handed_over_at="2026-11-29T10:00:00Z",
            items=(aw.TransferItem("disk-01.img", DIGEST, 4096),),
            received_at="2026-11-29T11:00:00Z",
            seal_numbers=("SL-1",),
        )
        restored = aw.TransferReceipt.from_dict(json.loads(aw.to_json(receipt)))
        self.assertEqual(restored.to_dict(), receipt.to_dict())
        good = aw.verify_receipt(receipt, {"disk-01.img": DIGEST})
        self.assertTrue(good["consistent"])
        self.assertEqual(good["matches"], ["disk-01.img"])
        bad = aw.verify_receipt(receipt, {"disk-01.img": "b" * 64})
        self.assertFalse(bad["consistent"])
        self.assertEqual(bad["mismatches"][0]["expected"], DIGEST)
        missing = aw.verify_receipt(receipt, {})
        self.assertEqual(missing["missing"], ["disk-01.img"])

    def test_g0029_seals_are_grouped_by_condition(self):
        seals = [
            aw.Seal("SL-1", "envelope", "intact", "2026-11-29T10:00:00Z", observed_by="op-1"),
            aw.Seal("SL-2", "device", "broken", "2026-11-29T10:05:00Z"),
            aw.Seal("SL-1", "envelope", "intact", "2026-11-29T11:00:00Z"),
        ]
        inventory = aw.seal_inventory(seals)
        self.assertEqual(inventory["count"], 3)
        self.assertEqual(inventory["by_condition"]["intact"], 2)
        self.assertEqual(inventory["duplicate_numbers"], ["SL-1"])
        with self.assertRaises(ValidationError):
            aw.Seal("SL-3", "envelope", "unseen", "2026-11-29T10:00:00Z")

    def test_g0030_envelope_inspection_before_and_after(self):
        before = aw.EnvelopeInspection(
            phase="before", envelope_id="ENV-1",
            inspected_at="2026-11-29T10:00:00Z",
            checks=(
                aw.InspectionCheck("outer_seal", "ok"),
                aw.InspectionCheck("corners", "ok"),
            ),
            inspected_by="op-1",
        )
        after = aw.EnvelopeInspection.from_dict(
            {
                "phase": "after", "envelope_id": "ENV-1",
                "inspected_at": "2026-11-29T11:00:00Z",
                "checks": [
                    {"name": "outer_seal", "result": "not_ok", "notes": "seal torn"},
                    {"name": "corners", "result": "ok"},
                ],
                "inspected_by": "op-2", "notes": "",
            }
        )
        report = aw.compare_inspections(before, after)
        self.assertTrue(report["changed"])
        self.assertEqual(report["differences"], [
            {"name": "outer_seal", "before": "ok", "after": "not_ok"}
        ])
        unchanged_after = aw.EnvelopeInspection(
            phase="after", envelope_id="ENV-1",
            inspected_at="2026-11-29T11:00:00Z",
            checks=tuple(before.checks),
        )
        same = aw.compare_inspections(before, unchanged_after)
        self.assertFalse(same["changed"])
        with self.assertRaises(ValidationError):
            aw.compare_inspections(after, before)
        other = aw.EnvelopeInspection(
            phase="after", envelope_id="ENV-2", inspected_at="2026-11-29T11:00:00Z",
            checks=(aw.InspectionCheck("outer_seal", "ok"),),
        )
        with self.assertRaises(ValidationError):
            aw.compare_inspections(before, other)

    def test_g0031_each_photo_has_its_own_hash(self):
        first = aw.hash_photo(
            b"\xff\xd8\xffphoto-one", photo_id="P-1", reference="front.jpg",
            captured_at="2026-11-29T10:00:00Z", media_type="image/jpeg",
        )
        second = aw.hash_photo(
            b"\xff\xd8\xffphoto-two", photo_id="P-2", reference="back.jpg",
            captured_at="2026-11-29T10:01:00Z",
        )
        self.assertEqual(first.sha256, hashlib.sha256(b"\xff\xd8\xffphoto-one").hexdigest())
        self.assertNotEqual(first.sha256, second.sha256)
        inventory = aw.photo_inventory([first, second, first])
        self.assertEqual(inventory["count"], 3)
        self.assertEqual(inventory["unique_hashes"], 2)
        self.assertEqual(inventory["duplicate_hashes"], [first.sha256])
        with self.assertRaises(ValidationError):
            aw.hash_photo(b"", photo_id="P-3", reference="x", captured_at="2026-11-29T10:00:00Z")


class PreparationTests(unittest.TestCase):
    def test_g0032_checklist_preparation_and_status(self):
        checklist = aw.build_media_checklist()
        self.assertFalse(aw.checklist_status(checklist)["ready"])
        updated = aw.update_media_checklist(
            checklist,
            {
                item["id"]: {"status": "done", "notes": "checked"}
                for item in checklist["items"]
            },
        )
        self.assertTrue(aw.checklist_status(updated)["ready"])
        self.assertEqual(checklist["items"][0]["status"], "pending")
        with self.assertRaises(ValidationError):
            aw.update_media_checklist(checklist, {"missing": {"status": "done"}})
        with self.assertRaises(ValidationError):
            aw.update_media_checklist(checklist, {"power": {"status": "maybe"}})

    def test_g0033_adapters_include_identifiers(self):
        adapters = [
            aw.Adapter("ADP-SN-001", "usb-c", "source to workstation"),
            aw.Adapter("ADP-SN-001", "usb-c", "second attempt"),
            aw.Adapter("ADP-SN-002", "sata", "destination"),
        ]
        inventory = aw.adapter_inventory(adapters)
        self.assertEqual(inventory["count"], 3)
        self.assertEqual(inventory["by_kind"], {"sata": 1, "usb-c": 2})
        self.assertEqual(inventory["duplicate_identifiers"], ["ADP-SN-001"])
        with self.assertRaises(ValidationError):
            aw.Adapter("", "usb-c")

    def test_g0034_capacity_check_from_caller_and_from_filesystem(self):
        enough = aw.check_destination_capacity(1000, available_bytes=2000, reserve_bytes=500)
        self.assertTrue(enough["sufficient"])
        self.assertEqual(enough["headroom_bytes"], 500)
        short = aw.check_destination_capacity(1000, available_bytes=1000, reserve_bytes=1)
        self.assertFalse(short["sufficient"])
        self.assertEqual(short["shortfall_bytes"], 1)
        with tempfile.TemporaryDirectory() as folder:
            real = aw.check_destination_capacity(1, folder)
            self.assertTrue(real["sufficient"])
            self.assertEqual(real["source"], "disk_usage")
            self.assertEqual(real["destination"], folder)
        with self.assertRaises(ValidationError):
            aw.check_destination_capacity(1)
        with self.assertRaises(ValidationError):
            aw.check_destination_capacity(0, available_bytes=10)


class ScopeTests(unittest.TestCase):
    def test_module_is_offline_and_independent_of_application_layers(self):
        source = Path(aw.__file__).read_text(encoding="utf-8")
        for forbidden in (
            "import socket", "import urllib.request", "import subprocess",
            "from .db import", "from .api import", "from .web import",
        ):
            self.assertNotIn(forbidden, source)

    def test_to_json_only_accepts_workflow_records(self):
        with self.assertRaises(ValidationError):
            aw.to_json({"not": "a record"})

    def test_inventories_are_bounded(self):
        with self.assertRaises(ValidationError):
            aw.adapter_inventory(
                [aw.Adapter(f"ADP-{index}", "usb") for index in range(aw.MAX_ITEMS + 1)]
            )


if __name__ == "__main__":
    unittest.main()
