"""Offline tests for CTI validation and integrity (ETAPA 004 / T005).

``garbage_intel.cti_bundle_model`` is owned by T001. While it is not on disk,
this module installs a small contract-faithful stub in memory only (the same
pattern used by ``tests/test_series_integrity.py``); once the real module exists
it is used unchanged. No file outside this test is modified.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
import types
import unittest
from dataclasses import dataclass, field
from pathlib import Path

from garbage_intel.errors import ValidationError as SharedValidationError


def _install_cti_bundle_model_stub() -> None:
    """Provide the shared CTI contract in memory only when it is absent."""
    try:
        import garbage_intel.cti_bundle_model  # noqa: F401

        return
    except ImportError:
        pass

    import garbage_intel

    module = types.ModuleType("garbage_intel.cti_bundle_model")

    class ValidationError(ValueError):
        code = "CTI_VALIDATION_ERROR"

    class CtiLimitError(ValidationError):
        code = "CTI_LIMIT_EXCEEDED"

        def __init__(self, kind, value, limit, detail=""):
            self.kind = kind
            self.value = value
            self.limit = limit
            self.detail = detail
            message = f"{kind} limit exceeded: {value} > {limit}"
            super().__init__(message + (f" ({detail})" if detail else ""))

    @dataclass
    class Result:
        valid: bool = True
        issues: list = field(default_factory=list)
        notes: list = field(default_factory=list)
        totals: dict = field(default_factory=dict)

        def as_dict(self):
            return {
                "valid": self.valid,
                "issues": list(self.issues),
                "notes": list(self.notes),
                "totals": dict(self.totals),
            }

    @dataclass
    class CtiBundle:
        objects: tuple = ()
        source: str = "memory"

        def as_dict(self):
            return {"objects": [dict(item) for item in self.objects]}

    MAX_OBJECTS = 20_000

    def _canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)

    def coerce_bundle(value):
        if isinstance(value, CtiBundle):
            return CtiBundle(tuple(dict(item) for item in value.objects))
        if isinstance(value, (str, bytes, bytearray, os.PathLike)):
            if isinstance(value, os.PathLike):
                text = Path(value).read_text(encoding="utf-8")
            else:
                text = (
                    bytes(value).decode("utf-8")
                    if isinstance(value, (bytes, bytearray))
                    else value
                )
            try:
                parsed = json.loads(text)
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValidationError("bundle must be valid UTF-8 JSON") from exc
            return coerce_bundle(parsed)
        if isinstance(value, dict):
            for key in ("objects", "records", "items"):
                if isinstance(value.get(key), (list, tuple)):
                    return coerce_bundle(value[key])
            return CtiBundle((dict(value),))
        if isinstance(value, (list, tuple)):
            return CtiBundle(
                tuple(dict(item) for item in value[:MAX_OBJECTS] if isinstance(item, dict))
            )
        raise TypeError("bundle must be a CtiBundle, mapping, sequence, JSON or path")

    def stable_id(value):
        if isinstance(value, CtiBundle):
            value = value.objects
        parts = sorted(_canonical(item) for item in value)
        digest = hashlib.sha256()
        for part in parts:
            encoded = part.encode("utf-8")
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
        return "sha256:" + digest.hexdigest()

    module.__dict__.update(
        {
            "ValidationError": ValidationError,
            "CtiLimitError": CtiLimitError,
            "Result": Result,
            "CtiBundle": CtiBundle,
            "coerce_bundle": coerce_bundle,
            "stable_id": stable_id,
            "MAX_OBJECTS": MAX_OBJECTS,
        }
    )
    sys.modules["garbage_intel.cti_bundle_model"] = module
    garbage_intel.cti_bundle_model = module  # type: ignore[attr-defined]


_install_cti_bundle_model_stub()

from garbage_intel import cti_bundle_integrity as mod  # noqa: E402
from garbage_intel.cti_bundle_integrity import (  # noqa: E402
    INTEGRITY_NOTES,
    REASON_CODES,
    cti_digest,
    reason,
    reason_counts,
    seal_cti,
    validate_cti,
    verify_cti_integrity,
)


def _records() -> list[dict]:
    """Two synthetic STIX-like records; no people data, no external source."""
    return [
        {
            "type": "indicator",
            "id": "indicator--11111111-1111-4111-8111-111111111111",
            "created": "2026-01-01T00:00:00Z",
            "modified": "2026-01-01T00:00:00Z",
            "name": "hash-a",
            "labels": ["malicious-activity"],
        },
        {
            "type": "indicator",
            "id": "indicator--22222222-2222-4222-8222-222222222222",
            "created": "2026-01-02T00:00:00Z",
            "modified": "2026-01-02T00:00:00Z",
            "name": "hash-b",
            "labels": ["malicious-activity"],
        },
    ]


def _bundle() -> dict:
    return {"type": "bundle", "spec_version": "2.1", "objects": _records()}


def _codes(report) -> set[str]:
    return {reason(text) for text in report.issues} - {""}


class ValidateTests(unittest.TestCase):
    def test_valid_bundle_has_no_issues(self):
        report = validate_cti(_bundle())
        self.assertIsInstance(report, mod.CtiValidationResult)
        self.assertTrue(report.valid, report.issues)
        self.assertEqual(report.issues, [])
        self.assertEqual(report.records, 2)
        self.assertEqual(report.totals["valid_records"], 2)
        self.assertTrue(report.bundle_id)
        self.assertTrue(report.bundle_id.removeprefix("sha256:").isalnum())

    def test_missing_required_field_is_per_record_and_stable(self):
        records = _records()
        del records[1]["type"]
        report = validate_cti({"objects": records})
        self.assertFalse(report.valid)
        self.assertTrue(any("record[1]" in text for text in report.issues))
        self.assertIn("MISSING_REQUIRED_FIELD", _codes(report))
        self.assertEqual(report.reason_counts["MISSING_REQUIRED_FIELD"], 1)
        self.assertEqual(report.totals["invalid_records"], 1)

    def test_invalid_timestamp_and_field_type(self):
        records = _records()
        records[0]["created"] = "yesterday-ish"
        records[1]["id"] = 123
        report = validate_cti(records)
        self.assertFalse(report.valid)
        codes = _codes(report)
        self.assertIn("INVALID_TIMESTAMP", codes)
        self.assertIn("FIELD_TYPE_INVALID", codes)
        self.assertTrue(any("record[0]" in text for text in report.issues))
        self.assertTrue(any("record[1]" in text for text in report.issues))

    def test_duplicate_id_reported(self):
        records = _records()
        records[1]["id"] = records[0]["id"]
        report = validate_cti(records)
        self.assertFalse(report.valid)
        self.assertIn("DUPLICATE_ID", _codes(report))
        self.assertTrue(any("record[1]" in text for text in report.issues))

    def test_invalid_spec_version_reported(self):
        bundle = _bundle()
        bundle["spec_version"] = "9.9"
        report = validate_cti(bundle)
        self.assertFalse(report.valid)
        self.assertIn("INVALID_SPEC_VERSION", _codes(report))

    def test_personal_field_reported(self):
        records = _records()
        records[0]["username"] = "analyst"
        report = validate_cti(records)
        self.assertFalse(report.valid)
        self.assertIn("PERSONAL_FIELD", _codes(report))

    def test_unknown_field_only_with_explicit_schema(self):
        records = _records()
        records[0]["x_custom"] = "value"
        self.assertTrue(validate_cti(records).valid)
        report = validate_cti(
            records,
            schema={
                "allowed": (
                    "type", "id", "created", "modified", "name", "labels",
                )
            },
        )
        self.assertFalse(report.valid)
        self.assertIn("UNKNOWN_FIELD", _codes(report))

    def test_malformed_record_never_raises(self):
        report = validate_cti([_records()[0], 42, None, "junk"])
        self.assertFalse(report.valid)
        self.assertIn("RECORD_TYPE_INVALID", _codes(report))

    def test_cyclic_nested_content_never_raises(self):
        record = _records()[0]
        record["self"] = record
        report = validate_cti({"objects": [record]})
        self.assertTrue(report.valid, report.issues)
        self.assertEqual(report.records, 1)

    def test_malformed_json_never_raises(self):
        report = validate_cti("{not json")
        self.assertFalse(report.valid)
        self.assertTrue(report.issues)

    def test_cyclic_relationship_is_reported_without_raising(self):
        records = _records()
        first = records[0]["id"]
        second = records[1]["id"]
        records.extend(
            [
                {
                    "type": "relationship",
                    "id": "relationship--33333333-3333-4333-8333-333333333333",
                    "created": "2026-01-03T00:00:00Z",
                    "modified": "2026-01-03T00:00:00Z",
                    "relationship_type": "related-to",
                    "source_ref": first,
                    "target_ref": second,
                },
                {
                    "type": "relationship",
                    "id": "relationship--44444444-4444-4444-8444-444444444444",
                    "created": "2026-01-04T00:00:00Z",
                    "modified": "2026-01-04T00:00:00Z",
                    "relationship_type": "related-to",
                    "source_ref": second,
                    "target_ref": first,
                },
            ]
        )
        report = validate_cti(records)
        self.assertFalse(report.valid)
        self.assertIn("RELATIONSHIP_CYCLE", _codes(report))

    def test_json_text_and_bytes_validate(self):
        text = json.dumps(_bundle(), sort_keys=True)
        self.assertTrue(validate_cti(text).valid)
        self.assertTrue(validate_cti(text.encode("utf-8")).valid)

    def test_read_only_filesystem_path_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.json"
            path.write_text(json.dumps(_bundle()), encoding="utf-8")
            report = validate_cti(path)
            self.assertTrue(report.valid, report.issues)

    def test_input_is_never_mutated(self):
        bundle = _bundle()
        before = copy.deepcopy(bundle)
        validate_cti(bundle)
        self.assertEqual(bundle, before)

    def test_oversized_bundle_fails_closed(self):
        model = sys.modules.get("garbage_intel.cti_bundle_model")
        if model is None:  # pragma: no cover - stub lacks a hard ceiling
            return
        limit = int(getattr(model, "MAX_OBJECTS", 20_000))
        bundle = model.CtiBundle(
            objects=[{"id": f"x--{index}", "type": "x"} for index in range(limit + 1)]
        )
        with self.assertRaises(ValueError):
            validate_cti(bundle)

    def test_wrong_argument_types_fail_closed(self):
        with self.assertRaises(TypeError):
            validate_cti(123)
        with self.assertRaises(TypeError):
            validate_cti(_bundle(), schema=["id"])
        with self.assertRaises(ValueError):
            validate_cti(_bundle(), max_issues=0)

    def test_source_is_provenance_only(self):
        bundle = _bundle()
        before = copy.deepcopy(bundle)
        report = validate_cti(bundle, source="operator-label")
        self.assertTrue(report.valid, report.issues)
        self.assertTrue(any("operator-label" in note for note in report.notes))
        self.assertEqual(bundle, before)

    def test_reason_codes_are_stable_and_exported(self):
        for code in ("MISSING_REQUIRED_FIELD", "RELATIONSHIP_CYCLE", "HEAD_MISMATCH"):
            self.assertIn(code, REASON_CODES)
        self.assertEqual(reason("record[0]: reason=DUPLICATE_ID detail=x"), "DUPLICATE_ID")
        self.assertEqual(
            reason_counts(["record[0]: reason=DUPLICATE_ID"]), {"DUPLICATE_ID": 1}
        )

    def test_unresolved_references_are_order_independent(self):
        first, second = _records()
        relationship = {
            "type": "relationship",
            "id": "relationship--33333333-3333-4333-8333-333333333333",
            "source_ref": first["id"],
            "target_ref": second["id"],
        }
        forward = validate_cti([relationship, first, second])
        backward = validate_cti([first, second, relationship])
        self.assertEqual(forward.totals["unresolved_references"], 0)
        self.assertEqual(forward.totals["unresolved_references"], backward.totals["unresolved_references"])
        missing = validate_cti([relationship])
        self.assertEqual(missing.totals["unresolved_references"], 2)


class IntegrityTests(unittest.TestCase):
    def test_seal_has_head_chain_and_notes(self):
        seal = seal_cti(_bundle())
        self.assertIsInstance(seal, mod.CtiIntegrityResult)
        self.assertTrue(seal.valid, seal.issues)
        self.assertEqual(seal.count, 2)
        self.assertEqual(len(seal.chain), 2)
        self.assertTrue(seal.head.startswith("sha256:"))
        self.assertEqual(seal.head, cti_digest(_bundle()))
        for note in INTEGRITY_NOTES:
            self.assertIn(note, seal.notes)
        self.assertTrue(any("not a signature" in note for note in seal.notes))
        self.assertTrue(any("tamper evidence" in note.lower() for note in seal.notes))
        data = seal.as_dict()
        self.assertIsNone(data["first_mismatch"])
        self.assertIsNone(data["first_mismatch_index"])

    def test_head_stable_across_key_order(self):
        records = _records()
        swapped = [{key: record[key] for key in reversed(list(record))} for record in records]
        self.assertEqual(cti_digest(records), cti_digest(swapped))

    def test_identical_bundle_verifies(self):
        seal = seal_cti(_bundle())
        report = verify_cti_integrity(_bundle(), seal.as_dict())
        self.assertTrue(report.valid, report.issues)
        self.assertIsNone(report.first_mismatch)
        self.assertIsNone(report.first_mismatch_index)
        self.assertEqual(report.head, seal.head)
        self.assertEqual(report.first_mismatch, report.first_mismatch_index)

    def test_edit_sets_first_mismatch(self):
        records = _records()
        seal = seal_cti(records)
        records[1]["name"] = "tampered"
        report = verify_cti_integrity(records, seal)
        self.assertFalse(report.valid)
        self.assertEqual(report.first_mismatch, 1)
        self.assertEqual(report.first_mismatch_index, 1)
        self.assertIn("HEAD_MISMATCH", _codes(report))
        self.assertIn("CHAIN_MISMATCH", _codes(report))

    def test_delete_and_add_are_reported(self):
        records = _records()
        seal = seal_cti(records)
        missing = verify_cti_integrity(records[:1], seal)
        self.assertFalse(missing.valid)
        self.assertEqual(missing.first_mismatch, 1)
        self.assertIn("RECORD_MISSING", _codes(missing))

        added_records = _records()
        added_records.append(
            {
                "type": "indicator",
                "id": "indicator--55555555-5555-4555-8555-555555555555",
                "created": "2026-01-05T00:00:00Z",
                "modified": "2026-01-05T00:00:00Z",
            }
        )
        added = verify_cti_integrity(added_records, seal)
        self.assertFalse(added.valid)
        self.assertEqual(added.first_mismatch, 2)
        self.assertIn("RECORD_ADDED", _codes(added))

    def test_bare_digest_and_override(self):
        seal = seal_cti(_bundle())
        self.assertTrue(verify_cti_integrity(_bundle(), seal.head).valid)
        report = verify_cti_integrity(
            _bundle(), seal, declared_digest="sha256:" + "0" * 64
        )
        self.assertFalse(report.valid)
        self.assertIn("HEAD_MISMATCH", _codes(report))
        bad = verify_cti_integrity(_bundle(), seal, declared_digest="not-a-digest")
        self.assertFalse(bad.valid)
        self.assertIn("DECLARED_DIGEST_INVALID", _codes(bad))

    def test_malformed_seal_declaration_never_raises(self):
        records = _records()
        seal = seal_cti(records).as_dict()
        seal["head"] = "wrong"
        seal["chain"] = ["bad", "also-bad"]
        seal["count"] = "two"
        seal["bundle_id"] = 7
        seal["algorithm"] = "md5"
        report = verify_cti_integrity(records, seal)
        self.assertFalse(report.valid)
        codes = _codes(report)
        self.assertTrue(
            {"HEAD_INVALID", "CHAIN_INVALID", "COUNT_INVALID", "BUNDLE_ID_INVALID"}
            <= codes
        )
        self.assertIn("ALGORITHM_INVALID", codes)

    def test_malformed_bundle_never_raises_on_verify(self):
        seal = seal_cti(_bundle())
        report = verify_cti_integrity("{not json", seal)
        self.assertFalse(report.valid)
        self.assertTrue(report.issues)

    def test_declared_digests_from_bundle_and_api_keywords(self):
        records = _records()
        seal = seal_cti(records)
        declared = {"head": seal.head, "sha256": seal.head}
        bundle = {"objects": records, "declared_digests": declared}
        same = verify_cti_integrity(bundle)
        self.assertTrue(same.valid, same.issues)
        self.assertIsNone(same.first_mismatch)
        # The read-only API sends declarations as keywords, not as a seal.
        via_api = verify_cti_integrity(
            {"objects": records},
            declared_digests=declared,
            declared_hashes=declared,
            algorithm="sha256",
        )
        self.assertTrue(via_api.valid, via_api.issues)
        changed = _records()
        changed[0]["name"] = "changed"
        mismatch = verify_cti_integrity(
            {"objects": changed}, declared_digests=declared, algorithm="sha256"
        )
        self.assertFalse(mismatch.valid)
        self.assertIn("HEAD_MISMATCH", _codes(mismatch))

    def test_object_level_declared_digests_report_first_mismatch(self):
        records = _records()
        model = sys.modules.get("garbage_intel.cti_bundle_model")
        if callable(getattr(model, "stable_id", None)):
            declared = {str(index): model.stable_id(record) for index, record in enumerate(records)}
        else:  # pragma: no cover - only with an unknown shared contract
            declared = {}
        if declared:
            same = verify_cti_integrity(records, declared)
            self.assertTrue(same.valid, same.issues)
            tampered = _records()
            tampered[1]["name"] = "tampered"
            report = verify_cti_integrity(tampered, declared)
            self.assertFalse(report.valid)
            self.assertEqual(report.first_mismatch, 1)

    def test_verify_does_not_mutate_input(self):
        bundle = _bundle()
        seal = seal_cti(bundle).as_dict()
        before_bundle = copy.deepcopy(bundle)
        before_seal = copy.deepcopy(seal)
        verify_cti_integrity(bundle, seal)
        self.assertEqual(bundle, before_bundle)
        self.assertEqual(seal, before_seal)

    def test_algorithm_argument_validation(self):
        with self.assertRaises(TypeError):
            seal_cti(_bundle(), algorithm=1)
        with self.assertRaises(ValueError):
            cti_digest(_bundle(), algorithm="md5")
        with self.assertRaises(TypeError):
            verify_cti_integrity(_bundle(), 42)

    def test_verify_reports_truncation_once(self):
        model = sys.modules.get("garbage_intel.cti_bundle_model")
        limit = int(getattr(model, "MAX_OBJECTS", 20_000))
        records = [
            {"type": "indicator", "id": f"indicator--{index:08d}-1111-4111-8111-111111111111"}
            for index in range(limit + 1)
        ]
        report = verify_cti_integrity(records, {"head": "sha256:" + "0" * 64})
        self.assertEqual(
            sum(1 for text in report.issues if reason(text) == "RECORDS_TRUNCATED"), 1
        )

    def test_object_digests_align_by_stable_id_when_counts_differ(self):
        model = sys.modules.get("garbage_intel.cti_bundle_model")
        self.assertTrue(callable(getattr(model, "stable_id", None)))
        records = _records()
        declared = {}
        for index, record in enumerate(records):
            sid = model.stable_id(record)
            declared[sid] = sid
        # An extra declared object that is not in the supplied records is a
        # missing record at position 2, not a mismatch at record 0/1.
        declared["!extra"] = "sha256:" + "0" * 64
        report = verify_cti_integrity(records, declared)
        self.assertFalse(report.valid)
        self.assertIn("RECORD_MISSING", _codes(report))
        self.assertEqual(report.first_mismatch, 2)


if __name__ == "__main__":
    unittest.main()
