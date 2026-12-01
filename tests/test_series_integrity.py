"""Offline tests for the series integrity seal (ETAPA 003 / T005).

``garbage_intel.series_common`` is owned by T001. While it is not on disk, this
module installs a small contract-faithful stub in memory only (exactly like
``tests/test_git_integrity.py`` does for ``git_model``); once the real module
exists it is used unchanged. No file outside this test is modified.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import types
import unittest
from dataclasses import dataclass, field
from unittest.mock import patch

def _install_series_common_stub() -> None:
    """Provide the shared series contract in memory only when it is absent."""
    try:
        import garbage_intel.series_common  # noqa: F401

        return
    except ImportError:
        pass

    import garbage_intel

    module = types.ModuleType("garbage_intel.series_common")

    class ValidationError(ValueError):
        code = "SERIES_VALIDATION_ERROR"

    class SeriesLimitError(ValidationError):
        code = "SERIES_LIMIT_EXCEEDED"

    MAX_EVENTS = 20_000
    MAX_SERIES = 500
    MAX_TEXT = 512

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
    class Coerced:
        records: list = field(default_factory=list)
        totals: dict = field(default_factory=dict)
        truncated: bool = False

    def coerce_events(value):
        if isinstance(value, (str, bytes, bytearray)):
            try:
                text = (
                    bytes(value).decode("utf-8")
                    if isinstance(value, (bytes, bytearray))
                    else value
                )
                parsed = json.loads(text)
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValidationError("events must be valid UTF-8 JSON") from exc
            return coerce_events(parsed)
        if isinstance(value, dict) and "events" in value:
            return coerce_events(value["events"])
        if isinstance(value, dict):
            value = [value]
        if not isinstance(value, (list, tuple)):
            raise TypeError("events must be a list, mapping, JSON text or bytes")
        records = []
        skipped = 0
        for item in value[:MAX_EVENTS]:
            if isinstance(item, dict):
                records.append(dict(item))
            else:
                skipped += 1
        return Coerced(
            records=records,
            totals={"skipped": skipped},
            truncated=len(value) > MAX_EVENTS,
        )

    def series_id(records):
        parts = sorted(
            json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
            for record in records
        )
        digest = hashlib.sha256()
        for part in parts:
            encoded = part.encode("utf-8")
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
        return "sha256:" + digest.hexdigest()

    module.__dict__.update(
        {
            "ValidationError": ValidationError,
            "SeriesLimitError": SeriesLimitError,
            "Result": Result,
            "MAX_EVENTS": MAX_EVENTS,
            "MAX_SERIES": MAX_SERIES,
            "MAX_TEXT": MAX_TEXT,
            "coerce_events": coerce_events,
            "series_id": series_id,
        }
    )
    sys.modules["garbage_intel.series_common"] = module
    garbage_intel.series_common = module  # type: ignore[attr-defined]


_install_series_common_stub()

from garbage_intel import series_integrity  # noqa: E402
from garbage_intel.series_integrity import (  # noqa: E402
    INTEGRITY_NOTES,
    REASON_CODES,
    IntegrityResult,
    seal_series,
    series_digest,
    verify_series_seal,
)


def _events() -> list[dict]:
    """Four synthetic, ordered events; no people data, no external source."""
    return [
        {"ts": "2026-01-01T00:00:00Z", "value": 1, "sensor": "a"},
        {"ts": "2026-01-01T00:01:00Z", "value": 5, "sensor": "a"},
        {"ts": "2026-01-01T00:02:00Z", "value": 3, "sensor": "b"},
        {"ts": "2026-01-01T00:03:00Z", "value": 9, "sensor": "b"},
    ]


def _reason_codes(report) -> set[str]:
    codes = set()
    for issue in report.issues:
        for part in issue.split():
            if part.startswith("reason="):
                codes.add(part.split("=", 1)[1])
    return codes


class SealTests(unittest.TestCase):
    def test_seal_is_valid_and_carries_head_and_chain(self):
        events = _events()
        seal = seal_series(events)
        self.assertIsInstance(seal, IntegrityResult)
        self.assertTrue(seal.valid, seal.issues)
        self.assertEqual(seal.issues, [])
        self.assertRegex(seal.head, r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(len(seal.chain), len(events))
        self.assertEqual(seal.count, len(events))
        self.assertEqual(seal.algorithm, "sha256")
        self.assertTrue(seal.series_id)
        payload = seal.as_dict()
        self.assertEqual(payload["head"], seal.head)
        self.assertEqual(payload["chain"], seal.chain)
        self.assertEqual(payload["first_mismatch_index"], None)
        self.assertEqual(payload["totals"]["events"], len(events))

    def test_seal_does_not_mutate_input(self):
        events = _events()
        before = copy.deepcopy(events)
        seal_series(events)
        verify_series_seal(events, seal_series(events))
        self.assertEqual(events, before)

    def test_head_is_stable_across_dict_key_order(self):
        first = [
            {"a": 1, "b": 2, "ts": "2026-01-01T00:00:00Z"},
            {"c": 3, "d": 4, "ts": "2026-01-01T00:01:00Z"},
        ]
        reordered = [
            {"ts": "2026-01-01T00:00:00Z", "b": 2, "a": 1},
            {"d": 4, "ts": "2026-01-01T00:01:00Z", "c": 3},
        ]
        self.assertEqual(series_digest(first), series_digest(reordered))
        self.assertEqual(seal_series(first).head, seal_series(reordered).head)
        self.assertEqual(seal_series(first).chain, seal_series(reordered).chain)

    def test_series_digest_matches_seal_head(self):
        events = _events()
        self.assertEqual(series_digest(events), seal_series(events).head)

    def test_container_forms_produce_same_head(self):
        events = _events()
        expected = series_digest(events)
        self.assertEqual(series_digest({"events": events}), expected)
        self.assertEqual(series_digest(json.dumps(events)), expected)
        self.assertEqual(
            series_digest(json.dumps(events).encode("utf-8")), expected
        )

    def test_empty_series_can_be_sealed_and_verified(self):
        seal = seal_series([])
        self.assertTrue(seal.valid, seal.issues)
        self.assertEqual(seal.chain, [])
        self.assertEqual(seal.count, 0)
        report = verify_series_seal([], seal)
        self.assertTrue(report.valid, report.issues)
        self.assertIsNone(report.first_mismatch_index)

    def test_notes_explain_limits_and_no_mutation(self):
        events = _events()
        notes = seal_series(events).notes + verify_series_seal(
            events, seal_series(events)
        ).notes
        joined = " ".join(notes)
        self.assertIn("digital signature", joined)
        self.assertIn("trusted timestamp", joined)
        self.assertIn("Tamper evidence only", joined)
        self.assertTrue(set(INTEGRITY_NOTES).issubset(set(notes)))
        self.assertEqual(events, _events())

    def test_skipped_records_are_reported_not_raised(self):
        events = _events() + ["not-a-record"]
        seal = seal_series(events)
        self.assertFalse(seal.valid)
        self.assertIn("RECORD_SKIPPED", _reason_codes(seal))
        self.assertEqual(seal.count, 4)
        self.assertEqual(seal.totals["skipped"], 1)

    def test_truncation_is_reported_with_a_bound(self):
        events = [{"ts": f"t{i}", "value": i} for i in range(6)]
        with patch.object(series_integrity, "MAX_EVENTS", 3):
            seal = seal_series(events)
            report = verify_series_seal(events, seal)
        self.assertIn("EVENTS_TRUNCATED", _reason_codes(seal))
        self.assertEqual(seal.count, 3)
        self.assertEqual(seal.totals["truncated"], 1)
        self.assertIn("EVENTS_TRUNCATED", _reason_codes(report))

    def test_invalid_arguments_raise(self):
        with self.assertRaises(TypeError):
            seal_series(42)
        with self.assertRaises(ValueError):
            seal_series(_events(), algorithm="md5")
        with self.assertRaises(TypeError):
            verify_series_seal(_events(), 123)
        with self.assertRaises(TypeError):
            series_digest(_events(), algorithm=None)

    def test_malformed_json_is_a_data_issue_not_an_exception(self):
        report = seal_series("{not json")
        self.assertFalse(report.valid)
        self.assertTrue(report.issues)
        self.assertRegex(series_digest("{not json"), r"^sha256:[0-9a-f]{64}$")


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.events = _events()
        self.seal = seal_series(self.events)

    def test_unmodified_series_verifies(self):
        report = verify_series_seal(self.events, self.seal)
        self.assertTrue(report.valid, report.issues)
        self.assertEqual(report.issues, [])
        self.assertIsNone(report.first_mismatch_index)
        self.assertEqual(report.head, self.seal.head)
        self.assertEqual(report.totals["events"], len(self.events))

    def test_edit_record_finds_first_mismatch_index(self):
        edited = copy.deepcopy(self.events)
        edited[2]["value"] = 99
        report = verify_series_seal(edited, self.seal)
        self.assertFalse(report.valid)
        self.assertEqual(report.first_mismatch_index, 2)
        self.assertEqual(report.totals["first_mismatch_index"], 2)
        self.assertIn("CHAIN_MISMATCH", _reason_codes(report))
        self.assertNotEqual(series_digest(edited), self.seal.head)

    def test_reorder_records_finds_first_mismatch_index(self):
        reordered = copy.deepcopy(self.events)
        reordered[0], reordered[1] = reordered[1], reordered[0]
        report = verify_series_seal(reordered, self.seal)
        self.assertFalse(report.valid)
        self.assertEqual(report.first_mismatch_index, 0)
        self.assertIn("CHAIN_MISMATCH", _reason_codes(report))

    def test_delete_record_finds_first_mismatch_index(self):
        cases = ((0, 0), (2, 2), (3, 3))
        for removed, expected in cases:
            with self.subTest(removed=removed):
                shrunk = copy.deepcopy(self.events)
                del shrunk[removed]
                report = verify_series_seal(shrunk, self.seal)
                self.assertFalse(report.valid)
                self.assertEqual(report.first_mismatch_index, expected)
                self.assertTrue(
                    {"CHAIN_MISMATCH", "RECORD_MISSING"} & _reason_codes(report)
                )

    def test_insert_record_finds_first_mismatch_index(self):
        grown = copy.deepcopy(self.events)
        grown.append({"ts": "2026-01-01T00:04:00Z", "value": 7, "sensor": "b"})
        report = verify_series_seal(grown, self.seal)
        self.assertFalse(report.valid)
        self.assertEqual(report.first_mismatch_index, 4)
        self.assertIn("RECORD_ADDED", _reason_codes(report))

    def test_declared_head_mismatch_is_an_issue(self):
        tampered = self.seal.as_dict()
        tampered["head"] = "sha256:" + "0" * 64
        report = verify_series_seal(self.events, tampered)
        self.assertFalse(report.valid)
        self.assertIn("HEAD_MISMATCH", _reason_codes(report))
        self.assertIsNone(report.first_mismatch_index)

    def test_declared_digest_argument_mismatch_is_an_issue(self):
        report = verify_series_seal(
            self.events, self.seal, declared_digest="sha256:" + "1" * 64
        )
        self.assertFalse(report.valid)
        self.assertIn("HEAD_MISMATCH", _reason_codes(report))

    def test_malformed_declared_digest_is_an_issue_not_an_exception(self):
        report = verify_series_seal(self.events, self.seal, declared_digest="nope")
        self.assertFalse(report.valid)
        self.assertIn("DECLARED_DIGEST_INVALID", _reason_codes(report))

    def test_tampered_chain_entry_is_an_issue(self):
        tampered = self.seal.as_dict()
        tampered["chain"][1] = "sha256:" + "2" * 64
        report = verify_series_seal(self.events, tampered)
        self.assertFalse(report.valid)
        self.assertEqual(report.first_mismatch_index, 1)
        self.assertIn("CHAIN_MISMATCH", _reason_codes(report))

    def test_missing_record_is_reported_without_chain(self):
        head_only = {"head": self.seal.head, "count": len(self.events)}
        report = verify_series_seal(self.events[:-1], head_only)
        self.assertFalse(report.valid)
        self.assertIn("COUNT_MISMATCH", _reason_codes(report))
        self.assertIn("HEAD_MISMATCH", _reason_codes(report))
        self.assertIsNone(report.first_mismatch_index)

    def test_bare_digest_seal_verifies_head_only(self):
        report = verify_series_seal(self.events, self.seal.head)
        self.assertTrue(report.valid, report.issues)
        self.assertIsNone(report.first_mismatch_index)

    def test_json_round_trip_of_seal_still_verifies(self):
        payload = json.loads(json.dumps(self.seal.as_dict()))
        report = verify_series_seal(self.events, payload)
        self.assertTrue(report.valid, report.issues)
        self.assertEqual(report.head, self.seal.head)

    def test_headless_seal_does_not_verify(self):
        # A mapping without a declared head cannot be checked at all: it must
        # fail closed instead of accepting any series as verified.
        for seal in ({}, {"head": None}, {"chain": self.seal.chain}):
            with self.subTest(seal=seal):
                report = verify_series_seal(self.events, seal)
                self.assertFalse(report.valid)
                self.assertIn("HEAD_INVALID", _reason_codes(report))
                self.assertIsNone(report.first_mismatch_index)

    def test_invalid_algorithm_does_not_hide_record_tampering(self):
        declared = self.seal.as_dict()
        declared["algorithm"] = "md5"
        edited = copy.deepcopy(self.events)
        edited[2]["value"] = 99
        report = verify_series_seal(edited, declared)
        self.assertFalse(report.valid)
        self.assertIn("ALGORITHM_INVALID", _reason_codes(report))
        self.assertIn("CHAIN_MISMATCH", _reason_codes(report))
        self.assertEqual(report.first_mismatch_index, 2)

    def test_all_reason_codes_are_documented(self):
        edited = copy.deepcopy(self.events)
        edited[1]["value"] = -1
        bad_seal = self.seal.as_dict()
        bad_seal["head"] = "sha256:" + "3" * 64
        bad_seal["chain"] = ["nope"]
        bad_seal["count"] = "four"
        bad_seal["series_id"] = 42
        bad_seal["algorithm"] = "md5"
        report = verify_series_seal(edited, bad_seal, declared_digest="nope")
        self.assertFalse(report.valid)
        self.assertTrue(_reason_codes(report))
        self.assertTrue(_reason_codes(report).issubset(REASON_CODES))

    def test_verify_does_not_mutate_events_or_seal(self):
        events_before = copy.deepcopy(self.events)
        seal_before = self.seal.as_dict()
        verify_series_seal(self.events, self.seal)
        self.assertEqual(self.events, events_before)
        self.assertEqual(self.seal.as_dict(), seal_before)


if __name__ == "__main__":
    unittest.main()
