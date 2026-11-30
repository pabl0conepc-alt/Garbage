"""Regression tests for the G-0018..G-0034 gap closure (W10 / 01b).

Covers the two defects confirmed by ``W4_AUDIT_01``/``W5_VERIFY_01`` that were
still open on the wave-3 line, the ineffective G-0025 test, and the
``from_dict()`` error-contract gap shared by the workflow records.

Stdlib only; every fixture is built in memory. No network, device, external
tool, protected document or personal data is involved.
"""

from __future__ import annotations

import hashlib
import unittest

from garbage_intel import acquisition_workflow as aw
from garbage_intel.errors import ValidationError


def _der(tag: int, value: bytes) -> bytes:
    length = len(value)
    header = bytes((length,)) if length < 0x80 else bytes(
        (0x80 | (length.bit_length() + 7) // 8,)
    ) + length.to_bytes((length.bit_length() + 7) // 8, "big")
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


def _token_with_imprint_oid(manifest: bytes, oid: str) -> bytes:
    """Minimal RFC 3161-shaped token with a caller-chosen imprint OID."""
    imprint = _der(
        0x30,
        _der(0x30, _oid_der(oid)) + _der(0x04, hashlib.sha256(manifest).digest()),
    )
    info = _der(
        0x30,
        _int_der(1) + _oid_der("1.2.3.4.5") + imprint + _int_der(77)
        + _der(0x18, b"20261129233000Z") + _int_der(1234),
    )
    signed = _der(
        0x30,
        _int_der(1) + _oid_der("1.2.840.113549.1.9.16.1.4")
        + _der(0xA0, _der(0x04, info)),
    )
    return _der(0x30, _oid_der("1.2.840.113549.1.7.2") + _der(0xA0, signed))


class SignatureStatusRegressionTests(unittest.TestCase):
    """G-0024: status must never claim verification when valid is False."""

    def setUp(self) -> None:
        self.manifest = b'{"manifest": "sha256 of acquisition"}'
        self.key = "operator-controlled-secret-key"
        self.record = aw.detach_sign_manifest(
            self.manifest, key=self.key, signer="operator"
        )

    def test_g0024_missing_manifest_digest_is_not_reported_as_verified(self):
        record = dict(self.record)
        record.pop("manifest_sha256")
        result = aw.verify_detached_signature(self.manifest, record, key=self.key)
        self.assertFalse(result["valid"])
        self.assertNotEqual(result["status"], "verified")
        self.assertEqual(result["status"], "manifest_digest_missing")
        self.assertEqual(result["manifest_declared_sha256"], "")
        self.assertTrue(any("does not declare" in item for item in result["issues"]))

    def test_g0024_invalid_manifest_digest_is_not_reported_as_verified(self):
        record = dict(self.record, manifest_sha256="not-a-digest")
        result = aw.verify_detached_signature(self.manifest, record, key=self.key)
        self.assertFalse(result["valid"])
        self.assertNotEqual(result["status"], "verified")
        self.assertEqual(result["status"], "manifest_digest_missing")
        self.assertTrue(result["issues"])

    def test_g0024_mismatched_digest_and_wrong_key_are_unverified(self):
        record = dict(self.record, manifest_sha256="b" * 64)
        result = aw.verify_detached_signature(self.manifest, record, key=self.key)
        self.assertFalse(result["valid"])
        self.assertEqual(result["status"], "unverified_offline")
        self.assertTrue(any("does not match" in item for item in result["issues"]))

    def test_g0024_fully_valid_record_still_reports_verified(self):
        result = aw.verify_detached_signature(self.manifest, self.record, key=self.key)
        self.assertTrue(result["valid"])
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["issues"], [])

    def test_g0024_key_missing_still_reports_key_missing(self):
        result = aw.verify_detached_signature(self.manifest, self.record)
        self.assertFalse(result["valid"])
        self.assertEqual(result["status"], "key_missing")
        self.assertIsNone(result["signature_valid"])


class ChecklistRegressionTests(unittest.TestCase):
    """G-0032: malformed checklists raise ValidationError, never TypeError."""

    def test_g0032_non_serialisable_notes_raise_validation_error(self):
        checklist = aw.build_media_checklist()
        checklist["items"][0]["notes"] = object()
        with self.assertRaises(ValidationError):
            aw.update_media_checklist(checklist, {"power": "done"})

    def test_g0032_non_mapping_item_raises_validation_error(self):
        checklist = aw.build_media_checklist()
        checklist["items"].append("junk")
        with self.assertRaises(ValidationError):
            aw.update_media_checklist(checklist, {"power": "done"})

    def test_g0032_missing_item_id_and_duplicate_ids_raise_validation_error(self):
        checklist = aw.build_media_checklist()
        checklist["items"][0].pop("id")
        with self.assertRaises(ValidationError):
            aw.update_media_checklist(checklist, {"power": "done"})
        checklist = aw.build_media_checklist()
        checklist["items"][1]["id"] = checklist["items"][0]["id"]
        with self.assertRaises(ValidationError):
            aw.update_media_checklist(checklist, {})

    def test_g0032_invalid_existing_status_raises_validation_error(self):
        checklist = aw.build_media_checklist()
        checklist["items"][0]["status"] = "maybe"
        with self.assertRaises(ValidationError):
            aw.update_media_checklist(checklist, {})

    def test_g0032_valid_update_is_unchanged_and_input_is_untouched(self):
        checklist = aw.build_media_checklist()
        before = [dict(item) for item in checklist["items"]]
        updated = aw.update_media_checklist(checklist, {"power": {"status": "done", "notes": "ok"}})
        self.assertEqual(checklist["items"], before)
        self.assertEqual(updated["items"][0]["status"], "done")
        self.assertEqual(updated["items"][0]["notes"], "ok")
        self.assertEqual(updated["items"][1]["status"], "pending")
        self.assertEqual(aw.checklist_status(updated)["counts"]["done"], 1)


class TimestampTestRegressionTests(unittest.TestCase):
    """G-0025: the unsupported-algorithm branch is now really exercised."""

    def test_g0025_unsupported_imprint_algorithm_is_flagged(self):
        manifest = b'{"manifest": "sha256 of acquisition"}'
        token = _token_with_imprint_oid(manifest, "2.16.840.1.101.3.4.2.9")
        parsed = aw.parse_timestamp_token(token)
        self.assertFalse(parsed["valid"])
        self.assertEqual(parsed["imprint_algorithm"], None)
        self.assertTrue(any("unsupported messageImprint" in item for item in parsed["issues"]))
        verified = aw.verify_timestamp_token(token, manifest)
        self.assertFalse(verified["valid"])
        self.assertFalse(verified["imprint_matches"])

    def test_g0025_supported_imprint_still_verifies(self):
        manifest = b'{"manifest": "sha256 of acquisition"}'
        token = _token_with_imprint_oid(manifest, "2.16.840.1.101.3.4.2.1")
        result = aw.verify_timestamp_token(token, manifest)
        self.assertTrue(result["valid"])
        self.assertTrue(result["imprint_matches"])


class FromDictContractRegressionTests(unittest.TestCase):
    """G-0019/G-0028..G-0033: incomplete records raise ValidationError."""

    RECORDS = (
        aw.BlockSpan, aw.BlockMap, aw.TransferItem, aw.TransferReceipt,
        aw.Seal, aw.InspectionCheck, aw.EnvelopeInspection, aw.PhotoRecord,
        aw.Adapter,
    )

    def test_from_dict_empty_mapping_raises_validation_error(self):
        for record_type in self.RECORDS:
            with self.subTest(record_type=record_type.__name__):
                with self.assertRaises(ValidationError):
                    record_type.from_dict({})

    def test_from_dict_missing_single_field_names_it(self):
        with self.assertRaises(ValidationError) as caught:
            aw.BlockSpan.from_dict({"start_byte": 0, "length_bytes": 512})
        self.assertIn("state", str(caught.exception))

    def test_from_dict_unknown_fields_still_rejected(self):
        with self.assertRaises(ValidationError):
            aw.Adapter.from_dict({"identifier": "A", "kind": "usb", "extra": 1})

    def test_from_dict_full_round_trip_still_works(self):
        record = aw.PhotoRecord(
            photo_id="P-1", reference="front.jpg", sha256="a" * 64,
            size_bytes=10, captured_at="2026-11-29T10:00:00Z",
        )
        restored = aw.PhotoRecord.from_dict(record.to_dict())
        self.assertEqual(restored, record)


if __name__ == "__main__":
    unittest.main()
