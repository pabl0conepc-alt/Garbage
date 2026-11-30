"""Tests for the offline, rule-based series classifier (ETAPA 003 / T006).

Every fixture is synthetic and in-memory: no file, socket, subprocess or
third-party package is involved.
"""

from __future__ import annotations

import copy
import inspect
import json
import unittest
from datetime import datetime, timedelta, timezone

from garbage_intel import series_classifier as sc


BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _stamp(second: int) -> str:
    return (BASE + timedelta(seconds=second)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _events(seconds: list[int], prefix: str = "evt") -> list[dict]:
    return [
        {
            "timestamp": _stamp(second),
            "native_id": f"{prefix}-{position}",
            "kind": "auth",
        }
        for position, second in enumerate(seconds)
    ]


def _flat() -> list[dict]:
    return _events([0, 60, 120, 180, 240], "flat")


def _spiky() -> list[dict]:
    return _events([0, 60, 120, 180, 240, 241, 242, 243, 244], "spike")


def _falling() -> list[dict]:
    seconds = [0, 1, 2, 3, 60, 61, 62, 63, 120, 121, 122, 123, 180, 240]
    return _events(seconds, "fall")


def _gappy() -> list[dict]:
    return _events([0, 60, 120, 600, 660, 720], "gap")


class ClassificationTests(unittest.TestCase):
    def test_flat_fixture(self):
        report = sc.classify_series(_flat(), bucket_seconds=60)
        self.assertEqual(report["classification"], "flat")
        self.assertIn("COUNTS_WITHIN_THRESHOLD", report["reason_codes"])
        self.assertEqual(report["evidence"]["buckets"], 5)
        self.assertEqual(report["evidence"]["dated"], 5)
        self.assertEqual(report["evidence"]["spikes"], 0)
        self.assertEqual(report["evidence"]["drops"], 0)
        self.assertEqual(report["evidence"]["gaps"], 0)

    def test_spike_fixture(self):
        report = sc.classify_series(_spiky(), bucket_seconds=60)
        self.assertEqual(report["classification"], "spiky")
        self.assertIn("SPIKE_ABOVE_THRESHOLD", report["reason_codes"])
        self.assertEqual(report["evidence"]["spikes"], 1)
        self.assertGreaterEqual(report["evidence"]["events"], 9)

    def test_drop_fixture(self):
        report = sc.classify_series(_falling(), bucket_seconds=60)
        self.assertEqual(report["classification"], "falling")
        self.assertIn("DROP_BELOW_THRESHOLD", report["reason_codes"])
        self.assertGreaterEqual(report["evidence"]["drops"], 1)
        self.assertEqual(report["evidence"]["gaps"], 0)

    def test_gap_fixture(self):
        report = sc.classify_series(_gappy(), bucket_seconds=60)
        self.assertEqual(report["classification"], "gappy")
        self.assertIn("GAP_EXCEEDS_FACTOR", report["reason_codes"])
        self.assertEqual(report["evidence"]["gaps"], 1)
        self.assertEqual(report["gaps"][0]["missing_buckets"], 7)

    def test_too_few_samples_is_insufficient(self):
        report = sc.classify_series(_events([0, 60], "few"), bucket_seconds=60)
        self.assertEqual(report["classification"], "insufficient")
        self.assertIn("TOO_FEW_SAMPLES", report["reason_codes"])
        self.assertEqual(report["evidence"]["dated"], 2)

    def test_single_bucket_is_insufficient(self):
        report = sc.classify_series(_events([0, 1, 2, 3], "one"), bucket_seconds=60)
        self.assertEqual(report["classification"], "insufficient")
        self.assertIn("TOO_FEW_BUCKETS", report["reason_codes"])
        self.assertEqual(report["evidence"]["buckets"], 1)

    def test_rising_fixture(self):
        report = sc.classify_series(
            _events([0, 60, 61, 120, 121, 122, 180, 181, 182, 183], "rise"),
            bucket_seconds=60,
            threshold=3.0,
        )
        self.assertEqual(report["classification"], "rising")
        self.assertIn("RISING_COUNT_TREND", report["reason_codes"])
        self.assertEqual(report["evidence"]["rise_steps"], 3)
        self.assertEqual(report["evidence"]["spikes"], 0)

    def test_every_class_carries_reason_codes_and_evidence_counts(self):
        fixtures = {
            "flat": _flat(),
            "spiky": _spiky(),
            "falling": _falling(),
            "gappy": _gappy(),
            "insufficient": _events([0], "few"),
        }
        expected = {
            "flat": "flat",
            "spiky": "spiky",
            "falling": "falling",
            "gappy": "gappy",
            "insufficient": "insufficient",
        }
        for name, events in fixtures.items():
            with self.subTest(name=name):
                report = sc.classify_series(events, bucket_seconds=60)
                self.assertEqual(report["classification"], expected[name])
                self.assertTrue(report["reason_codes"])
                self.assertTrue(all(code in sc.REASON_CODES for code in report["reason_codes"]))
                self.assertTrue(report["evidence"])
                self.assertEqual(report["evidence"], report["evidence_counts"])
                self.assertEqual(report["class"], report["classification"])
                self.assertEqual(report["category"], report["classification"])


class ArgumentTests(unittest.TestCase):
    def test_non_positive_bucket_seconds_raise(self):
        for value in (0, -1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                sc.classify_series(_flat(), bucket_seconds=value)

    def test_non_positive_window_raises(self):
        for value in (0, -3):
            with self.subTest(value=value), self.assertRaises(ValueError):
                sc.classify_series(_flat(), bucket_seconds=60, window=value)

    def test_non_positive_threshold_raises(self):
        for value in (0, -0.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                sc.classify_series(_flat(), bucket_seconds=60, threshold=value)

    def test_non_numeric_argument_raises_value_error(self):
        with self.assertRaises(ValueError):
            sc.classify_series(_flat(), bucket_seconds="60")
        with self.assertRaises(ValueError):
            sc.classify_series(_flat(), bucket_seconds=60, window=1.5)

    def test_unsupported_event_type_raises_type_error(self):
        with self.assertRaises(TypeError):
            sc.classify_series(12345)


class DeterminismTests(unittest.TestCase):
    def test_repeated_runs_are_identical(self):
        events = _gappy()
        first = sc.classify_series(events, bucket_seconds=60)
        second = sc.classify_series(events, bucket_seconds=60)
        self.assertEqual(first.as_dict(), second.as_dict())
        self.assertEqual(json.dumps(first.as_dict(), sort_keys=True), json.dumps(second.as_dict(), sort_keys=True))

    def test_input_is_not_mutated(self):
        events = _spiky()
        before = copy.deepcopy(events)
        sc.classify_series(events, bucket_seconds=60)
        self.assertEqual(events, before)

    def test_json_text_and_bytes_match_the_list(self):
        events = _flat()
        baseline = sc.classify_series(events, bucket_seconds=60)
        for value in (json.dumps(events), json.dumps(events).encode("utf-8"), {"events": events}):
            with self.subTest(value=type(value).__name__):
                report = sc.classify_series(value, bucket_seconds=60)
                self.assertEqual(report["classification"], baseline["classification"])
                self.assertEqual(report["evidence"], baseline["evidence"])

    def test_dict_key_order_does_not_change_the_series_id(self):
        first = [{"timestamp": _stamp(0), "kind": "auth", "native_id": "a"}]
        second = [{"native_id": "a", "kind": "auth", "timestamp": _stamp(0)}]
        self.assertEqual(
            sc.classify_series(first)["series_id"],
            sc.classify_series(second)["series_id"],
        )

    def test_report_as_dict_is_a_fresh_json_copy(self):
        report = sc.classify_series(_flat(), bucket_seconds=60)
        payload = report.as_dict()
        payload["evidence"]["events"] = -1
        self.assertNotEqual(payload["evidence"]["events"], report["evidence"]["events"])
        self.assertIsInstance(json.dumps(report), str)


class EvidenceTests(unittest.TestCase):
    def test_undated_events_are_counted_but_not_bucketted(self):
        events = _flat() + [{"native_id": "no-time", "kind": "auth"}]
        report = sc.classify_series(events, bucket_seconds=60)
        self.assertEqual(report["evidence"]["events"], 6)
        self.assertEqual(report["evidence"]["dated"], 5)
        self.assertEqual(report["evidence"]["undated"], 1)
        self.assertIn("UNDATED_EVENTS", report["reason_codes"])
        self.assertEqual(report["totals"]["undated"], 1)
        self.assertTrue(any("UNDATED_EVENTS" in note for note in report["notes"]))

    def test_non_mapping_entries_are_skipped_and_counted(self):
        events = _flat() + ["not a mapping", 42]
        report = sc.classify_series(events, bucket_seconds=60)
        self.assertEqual(report["evidence"]["skipped"], 2)
        self.assertTrue(any(item.startswith("MALFORMED_ENTRY_SKIPPED:") for item in report["issues"]))

    def test_oversized_input_is_bounded(self):
        events = _events([0] * (sc.MAX_EVENTS + 5), "large")
        report = sc.classify_series(events, bucket_seconds=60)
        self.assertLessEqual(report["evidence"]["events"], sc.MAX_EVENTS)
        self.assertTrue(any(item.startswith("INPUT_TRUNCATED:") for item in report["issues"]))

    def test_skipped_entries_are_reported_for_json_and_bytes_sources(self):
        events = _flat() + ["not a mapping", 42]
        baseline = sc.classify_series(events, bucket_seconds=60)
        for value in (json.dumps(events), json.dumps(events).encode("utf-8"), {"events": events}):
            with self.subTest(value=type(value).__name__):
                report = sc.classify_series(value, bucket_seconds=60)
                self.assertEqual(report["evidence"]["skipped"], 2)
                self.assertEqual(report["evidence"], baseline["evidence"])
                self.assertTrue(
                    any(item.startswith("MALFORMED_ENTRY_SKIPPED:") for item in report["issues"])
                )

    def test_truncation_is_reported_and_not_mislabelled_as_skipped(self):
        events = _events([0] * (sc.MAX_EVENTS + 5), "large")
        for value in (events, json.dumps(events), json.dumps(events).encode("utf-8")):
            with self.subTest(value=type(value).__name__):
                report = sc.classify_series(value, bucket_seconds=60)
                self.assertEqual(report["evidence"]["events"], sc.MAX_EVENTS)
                self.assertEqual(report["evidence"]["skipped"], 0)
                self.assertTrue(
                    any(item.startswith("INPUT_TRUNCATED:") for item in report["issues"])
                )
                self.assertFalse(
                    any(item.startswith("MALFORMED_ENTRY_SKIPPED:") for item in report["issues"])
                )

    def test_notes_state_review_lead_and_no_ml_dependency(self):
        notes = " ".join(sc.classify_series(_flat(), bucket_seconds=60)["notes"])
        self.assertIn("Lead for review", notes)
        self.assertIn("not attribution", notes)
        self.assertIn("scikit-learn", notes)

    def test_module_does_not_import_scikit_learn(self):
        source = inspect.getsource(sc)
        forbidden = [
            line.strip()
            for line in source.splitlines()
            if line.strip().startswith(("import sklearn", "from sklearn", "import scikit", "from scikit"))
        ]
        self.assertEqual(forbidden, [])

    def test_contract_result_conversion(self):
        report = sc.classify_series(_flat(), bucket_seconds=60)
        converted = sc.as_contract_result(report)
        self.assertTrue(converted.valid)
        self.assertEqual(converted.issues, report["issues"])
        self.assertEqual(converted.notes, report["notes"])
        self.assertEqual(converted.totals["events"], report["totals"]["events"])


class SeriesSetTests(unittest.TestCase):
    def test_set_is_stable_sorted_and_counts_every_class(self):
        payload = {
            "series-b": _spiky(),
            "series-a": _flat(),
            "series-c": _gappy(),
        }
        first = sc.classify_series_set(payload, bucket_seconds=60)
        second = sc.classify_series_set(dict(reversed(list(payload.items()))), bucket_seconds=60)
        self.assertEqual(first.as_dict(), second.as_dict())
        self.assertEqual([row["series_id"] for row in first["series"]], ["series-a", "series-b", "series-c"])
        self.assertEqual(
            [row["classification"] for row in first["series"]],
            ["flat", "spiky", "gappy"],
        )
        self.assertEqual(first["counts"]["flat"], 1)
        self.assertEqual(first["counts"]["insufficient"], 0)
        self.assertEqual(set(first["counts"]), set(sc.CLASSES))
        self.assertEqual(first["totals"]["series"], 3)

    def test_catalog_shaped_report_is_accepted(self):
        payload = {
            "series": [
                {"series_id": "s2", "events": _gappy()},
                {"series_id": "s1", "events": _flat()},
            ]
        }
        report = sc.classify_series_set(payload, bucket_seconds=60)
        self.assertEqual([row["series_id"] for row in report["series"]], ["s1", "s2"])
        self.assertEqual([row["classification"] for row in report["series"]], ["flat", "gappy"])

    def test_series_limit_is_respected(self):
        payload = {f"s-{index:04d}": _flat() for index in range(sc.MAX_SERIES + 1)}
        report = sc.classify_series_set(payload, bucket_seconds=60)
        self.assertEqual(report["totals"]["series"], sc.MAX_SERIES)
        self.assertTrue(any(item.startswith("SERIES_LIMIT_REACHED:") for item in report["issues"]))

    def test_input_is_not_mutated(self):
        payload = {"s1": _flat(), "s2": _spiky()}
        before = copy.deepcopy(payload)
        sc.classify_series_set(payload, bucket_seconds=60)
        self.assertEqual(payload, before)


if __name__ == "__main__":
    unittest.main()
