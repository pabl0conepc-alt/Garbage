"""Offline tests for series schema validation (ETAPA 003, P04).

Everything is synthetic and in memory: no file, socket, subprocess or database
is touched. The tests exercise the public contract of
``garbage_intel.series_validation`` with both valid and deliberately malformed
records, and assert that reason codes stay stable and deterministic.
"""

from __future__ import annotations

import copy
import json
import unittest
from unittest.mock import patch

from garbage_intel import series_validation as sv
from garbage_intel.series_validation import (
    DUPLICATE_ID,
    INPUT_TRUNCATED,
    INVALID_TIMESTAMP,
    MAX_EVENTS,
    MISSING_REQUIRED_FIELD,
    REASON_CODES,
    RECORD_TYPE_INVALID,
    UNKNOWN_FIELD,
    SchemaReport,
    assert_parseable_series,
    schema_report_json,
    series_schema_report,
    validate_series,
)


def _codes(report) -> set[str]:
    return {
        part.split("=", 1)[1]
        for issue in report.issues
        for part in issue.split()
        if part.startswith("reason=")
    }


def _events() -> list[dict]:
    return [
        {
            "event_id": "e-1",
            "timestamp": "2026-01-01T00:00:00Z",
            "source": "host-a",
        },
        {
            "event_id": "e-2",
            "timestamp": "2026-01-01T00:01:00+00:00",
            "source": "host-a",
        },
    ]


class ValidateSeriesTests(unittest.TestCase):
    def test_valid_series_passes_without_mutating_input(self):
        events = _events()
        before = copy.deepcopy(events)
        report = validate_series(events)
        self.assertTrue(report.valid, report.issues)
        self.assertEqual(report.issues, [])
        self.assertEqual(events, before)
        self.assertEqual(report.totals["records_valid"], 2)
        self.assertEqual(report.totals["truncated"], 0)

    def test_invalid_timestamp_maps_to_documented_code(self):
        events = _events()
        events[1]["timestamp"] = "not-a-timestamp"
        report = validate_series(events)
        self.assertFalse(report.valid)
        self.assertIn(INVALID_TIMESTAMP, _codes(report))
        self.assertIn(INVALID_TIMESTAMP, REASON_CODES)
        self.assertTrue(
            any("record[1]" in issue for issue in report.issues)
        )

    def test_missing_required_fields_map_to_documented_code(self):
        events = [
            {"timestamp": "2026-01-01T00:00:00Z"},
            {"event_id": "e-2"},
        ]
        report = validate_series(events)
        self.assertFalse(report.valid)
        codes = _codes(report)
        self.assertIn(MISSING_REQUIRED_FIELD, codes)
        self.assertEqual(
            sum(1 for issue in report.issues if "reason=missing_required_field" in issue),
            2,
        )

    def test_unknown_field_maps_to_documented_code(self):
        events = _events()
        events[0]["unexpected_field"] = "x"
        report = validate_series(events)
        codes = _codes(report)
        self.assertIn(UNKNOWN_FIELD, codes)
        self.assertTrue(any("unexpected_field" in issue for issue in report.issues))

    def test_duplicate_id_maps_to_documented_code(self):
        events = _events()
        events[1]["event_id"] = events[0]["event_id"]
        report = validate_series(events)
        self.assertIn(DUPLICATE_ID, _codes(report))
        self.assertTrue(any("record[1]" in issue for issue in report.issues))

    def test_malformed_records_never_raise(self):
        events = _events() + [None, 42, "garbage", [], ["nested"]]
        report = validate_series(events)
        self.assertFalse(report.valid)
        self.assertEqual(
            sum(1 for issue in report.issues if "reason=record_type_invalid" in issue),
            5,
        )
        self.assertIn(RECORD_TYPE_INVALID, REASON_CODES)
        self.assertEqual(report.totals["malformed"], 5)

    def test_malformed_json_lines_are_reported_not_raised(self):
        good = json.dumps(_events()[0])
        text = good + "\nthis is not json\n"
        report = validate_series(text)
        self.assertEqual(report.totals["validated"], 2)
        self.assertEqual(report.totals["malformed"], 1)
        self.assertIn(RECORD_TYPE_INVALID, _codes(report))

    def test_list_wrapper_json_text_and_bytes_agree(self):
        events = _events()
        direct = validate_series(events)
        wrapped = validate_series({"events": events})
        as_text = validate_series(json.dumps(events))
        as_bytes = validate_series(json.dumps(events).encode("utf-8"))
        for report in (wrapped, as_text, as_bytes):
            self.assertEqual(report.issues, direct.issues)
            self.assertEqual(report.totals, direct.totals)
            self.assertEqual(report.valid, direct.valid)

    def test_oversized_input_is_truncated_with_a_counter(self):
        events = [
            {
                "event_id": f"e-{index}",
                "timestamp": "2026-01-01T00:00:00Z",
            }
            for index in range(MAX_EVENTS + 7)
        ]
        report = validate_series(events)
        self.assertEqual(report.totals["received"], MAX_EVENTS + 7)
        self.assertEqual(report.totals["validated"], MAX_EVENTS)
        self.assertEqual(report.totals["truncated"], 7)
        self.assertIn(INPUT_TRUNCATED, _codes(report))

    def test_timezone_declarations_cross_checked_read_only(self):
        events = [
            {
                "event_id": "tz-1",
                "timestamp": "2026-01-01T10:00:00+00:00",
                "source": "host-a",
                "timezone": "+00:00",
            },
            {
                "event_id": "tz-2",
                "timestamp": "2026-01-01T10:00:00-03:00",
                "source": "host-a",
                "timezone": "-03:00",
            },
        ]
        before = copy.deepcopy(events)
        report = validate_series(events)
        self.assertEqual(events, before)
        self.assertGreaterEqual(report.totals["timezone_divergences"], 1)
        self.assertFalse(report.valid)
        self.assertTrue(
            any("reason=timezone_divergence" in issue for issue in report.issues)
        )

    def test_unresolved_timezone_declaration_is_flagged(self):
        events = [
            {
                "event_id": "tz-3",
                "timestamp": "2026-01-01T00:00:00Z",
                "source": "host-b",
                "timezone": "not-a-known-zone",
            }
        ]
        report = validate_series(events)
        self.assertGreaterEqual(report.totals["timezone_unresolved"], 1)
        self.assertTrue(
            any("reason=timezone_unresolved" in issue for issue in report.issues)
        )

    def test_bad_argument_types_fail_closed(self):
        for bad in (None, 123, 3.14, object()):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                validate_series(bad)
        with self.assertRaises(TypeError):
            validate_series(_events(), source=7)
        with self.assertRaises(ValueError):
            validate_series(_events(), source="   ")
        with self.assertRaises(TypeError):
            validate_series(_events(), max_issues=True)
        with self.assertRaises(ValueError):
            validate_series(_events(), max_issues=0)

    def test_bad_schema_arguments_fail_closed(self):
        with self.assertRaises(TypeError):
            validate_series(_events(), schema=[("required", ["timestamp"])])
        with self.assertRaises(ValueError):
            validate_series(_events(), schema={"unexpected": []})
        with self.assertRaises(TypeError):
            validate_series(_events(), schema={"required": "timestamp"})
        with self.assertRaises(ValueError):
            validate_series(_events(), schema={"required": [1]})

    def test_custom_schema_controls_required_and_allowed_fields(self):
        events = [
            {"event_id": "e-1", "timestamp": "2026-01-01T00:00:00Z", "ticket": "T-1"}
        ]
        strict = validate_series(events)
        self.assertIn(UNKNOWN_FIELD, _codes(strict))
        custom = validate_series(
            events,
            schema={
                "allowed": tuple(sorted(set(sv.DEFAULT_ALLOWED_FIELDS) | {"ticket"})),
            },
        )
        self.assertTrue(custom.valid, custom.issues)
        missing = validate_series(
            events, schema={"required": ("timestamp", "event_id", "ticket"),
                            "allowed": tuple(sorted(set(sv.DEFAULT_ALLOWED_FIELDS) | {"ticket"}))}
        )
        self.assertTrue(missing.valid, missing.issues)
        no_ticket = validate_series(
            [{"event_id": "e-1", "timestamp": "2026-01-01T00:00:00Z"}],
            schema={"required": ("timestamp", "event_id", "ticket")},
        )
        self.assertIn(MISSING_REQUIRED_FIELD, _codes(no_ticket))

    def test_conflicting_timestamp_fields_are_flagged(self):
        events = [
            {
                "event_id": "e-1",
                "timestamp": "2026-01-01T00:00:00Z",
                "ts": "2026-01-02T00:00:00Z",
            }
        ]
        report = validate_series(events)
        self.assertTrue(any("reason=conflicting_timestamp" in issue for issue in report.issues))

    def test_result_is_json_ready_and_codes_are_documented(self):
        events = _events()
        events[0]["timestamp"] = "bad"
        report = validate_series(events)
        payload = json.loads(json.dumps(report.as_dict(), sort_keys=True))
        self.assertEqual(payload["issues"], report.issues)
        for code in _codes(report):
            self.assertIn(code, REASON_CODES)

    def test_unknown_field_values_are_not_echoed(self):
        events = [dict(_events()[0], user="sensitive-person-name")]
        report = validate_series(events)
        self.assertIn(UNKNOWN_FIELD, _codes(report))
        self.assertNotIn("sensitive-person-name", json.dumps(report.as_dict()))

    def test_issue_limit_is_bounded(self):
        events = [
            {"event_id": f"e-{index}", "timestamp": "bad"} for index in range(50)
        ]
        report = validate_series(events, max_issues=5)
        self.assertEqual(len(report.issues), 5)
        self.assertTrue(any("issue_limit_reached" in note for note in report.notes))

    def test_reason_counts_read_the_first_code_not_text_in_details(self):
        events = [
            {
                "event_id": "e-1",
                "timestamp": "2026-01-01T00:00:00Z",
                "x reason=evil": "v",
            }
        ]
        report = series_schema_report(events)
        self.assertIn(UNKNOWN_FIELD, report["reason_counts"])
        self.assertNotIn("evil", report["reason_counts"])
        self.assertEqual(sum(report["reason_counts"].values()), len(report["issues"]))
        for code in report["reason_counts"]:
            self.assertIn(code, REASON_CODES)

    def test_hostile_key_objects_never_abort_validation(self):
        class Broken:
            def __str__(self):
                raise RuntimeError("boom")

        events = [
            {Broken(): "v", "event_id": "e-1", "timestamp": "2026-01-01T00:00:00Z"}
        ]
        report = validate_series(events)
        self.assertFalse(report.valid)
        self.assertIn(UNKNOWN_FIELD, _codes(report))
        self.assertNotIn("boom", json.dumps(report.as_dict()))

    def test_malformed_timezone_review_becomes_a_note(self):
        broken = {
            "reviewed_sources": "not-a-number",
            "divergences": None,
            "unresolved": None,
        }
        with patch.object(
            sv.temporal_hunt, "review_timezone_divergence", return_value=broken
        ):
            report = validate_series(_events())
        self.assertEqual(report.issues, [])
        self.assertTrue(any("timezone_review_failed" in note for note in report.notes))


class SeriesSchemaReportTests(unittest.TestCase):
    def test_aggregates_counts_deterministically(self):
        events = _events() + [
            {"event_id": "e-1", "timestamp": "bad", "unknown": 1},
            "garbage",
        ]
        first = series_schema_report(events)
        second = series_schema_report(events)
        self.assertEqual(first, second)
        self.assertEqual(first, series_schema_report(validate_series(events)))
        self.assertEqual(first["reason_counts"], first["by_reason"])
        self.assertEqual(first["reason_counts"]["duplicate_id"], 1)
        self.assertEqual(first["reason_counts"]["invalid_timestamp"], 1)
        self.assertEqual(first["reason_counts"]["record_type_invalid"], 1)
        self.assertEqual(list(first["reason_counts"]), sorted(first["reason_counts"]))
        self.assertEqual(first["records"]["validated"], 4)

    def test_report_totals_are_consistent(self):
        events = _events() + [None]
        data = series_schema_report(events)
        self.assertEqual(data["records"]["received"], 3)
        self.assertEqual(data["records"]["valid"], 2)
        self.assertEqual(data["records"]["invalid"], 1)
        self.assertEqual(sum(data["reason_counts"].values()), len(data["issues"]))
        self.assertEqual(data["totals"]["truncated"], 0)

    def test_schema_report_json_is_stable(self):
        report = validate_series(_events())
        payload = series_schema_report(report)
        record = SchemaReport(
            valid=payload["valid"],
            reason_counts=payload["reason_counts"],
            totals=payload["totals"],
            records=payload["records"],
            issues=payload["issues"],
            notes=payload["notes"],
        )
        first = schema_report_json(record)
        self.assertEqual(json.loads(first), record.to_dict())
        self.assertEqual(first, schema_report_json(record))
        with self.assertRaises(TypeError):
            schema_report_json({})


class AssertParseableSeriesTests(unittest.TestCase):
    def test_returns_result_for_a_valid_series(self):
        result = assert_parseable_series(_events())
        self.assertEqual(result.issues, [])
        self.assertTrue(result.valid)

    def test_raises_validation_error_for_an_invalid_series(self):
        events = _events()
        events[0]["timestamp"] = "bad"
        with self.assertRaises(ValueError) as ctx:
            assert_parseable_series(events)
        self.assertIn("not parseable", str(ctx.exception))

    def test_accepts_an_existing_report(self):
        report = validate_series(_events())
        self.assertIs(assert_parseable_series(report=report), report)
        bad = validate_series([{"event_id": "x", "timestamp": "bad"}])
        with self.assertRaises(ValueError):
            assert_parseable_series(report=bad)
        with self.assertRaises(TypeError):
            assert_parseable_series(report={"valid": True})


if __name__ == "__main__":
    unittest.main()
