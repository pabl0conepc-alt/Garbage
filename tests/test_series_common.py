"""Synthetic tests for the shared, offline series primitives (ETAPA 003/T001).

All fixtures are built in memory: no network, no subprocess, no file writes and
no execution of caller-supplied data.
"""

from __future__ import annotations

import copy
import inspect
import json
import re
import unittest
from dataclasses import fields
from datetime import datetime, timedelta, timezone

from garbage_intel import series_common
from garbage_intel.errors import PayloadTooLargeError
from garbage_intel.errors import ValidationError as AppValidationError
from garbage_intel.series_common import (
    MAX_EVENTS,
    MAX_INDEX_BYTES,
    MAX_SERIES,
    MAX_TEXT,
    Result,
    SeriesLimitError,
    ValidationError,
    bounds_check,
    canonical,
    canonical_events,
    coerce_events,
    event_digest,
    event_totals,
    issue,
    normalise_timestamp,
    reason,
    series_id,
    series_key,
    validate_events,
)


def sample_events():
    return [
        {"timestamp": "2024-01-02T03:04:05Z", "value": 1,
         "provenance": {"system": "fixture"}},
        {"timestamp": "2024-01-02T04:04:05Z", "value": 2,
         "provenance": {"system": "fixture"}},
    ]


class ContractTests(unittest.TestCase):
    def test_constants_match_the_shared_contract(self):
        self.assertEqual(MAX_EVENTS, 20_000)
        self.assertEqual(MAX_SERIES, 500)
        self.assertEqual(MAX_TEXT, 100_000)
        self.assertEqual(MAX_INDEX_BYTES, 10_485_760)

    def test_validation_error_is_pinned_and_limit_error_is_api_compatible(self):
        self.assertIs(ValidationError, AppValidationError)
        self.assertTrue(issubclass(SeriesLimitError, PayloadTooLargeError))
        self.assertTrue(issubclass(SeriesLimitError, ValueError))
        error = SeriesLimitError("events", MAX_EVENTS + 1, MAX_EVENTS, "fixture")
        self.assertEqual(error.code, "SERIES_LIMIT_EXCEEDED")
        self.assertEqual((error.kind, error.value, error.limit), ("events", 20001, 20000))
        self.assertIn("20001 > 20000", str(error))
        self.assertEqual(error.as_dict()["status"], 413)

    def test_result_fields_and_detached_as_dict(self):
        self.assertEqual([item.name for item in fields(Result)],
                         ["valid", "issues", "notes", "totals"])
        fresh = Result()
        self.assertTrue(fresh.valid)
        self.assertEqual((fresh.issues, fresh.notes, fresh.totals), ([], [], {}))
        result = Result(valid=False, issues=["EVENT_INVALID: x"], notes=["note"],
                        totals={"skipped": 1, "nested": {"a": 1}})
        payload = result.as_dict()
        payload["issues"].append("other")
        payload["totals"]["nested"]["a"] = 2
        self.assertEqual(result.issues, ["EVENT_INVALID: x"])
        self.assertEqual(result.totals["nested"], {"a": 1})

    def test_issue_and_reason_are_stable(self):
        text = issue("TIMESTAMP_INVALID", "index 0: timestamp")
        self.assertEqual(text, "TIMESTAMP_INVALID: index 0: timestamp")
        self.assertEqual(reason(text), "TIMESTAMP_INVALID")
        self.assertEqual(reason("not a code"), "")
        with self.assertRaises(ValueError):
            issue("bad-code", "detail")
        with self.assertRaises(TypeError):
            issue("CODE", 1)
        with self.assertRaises(TypeError):
            reason(1)

    def test_module_is_stdlib_offline_and_never_executes_input(self):
        source = inspect.getsource(series_common)
        forbidden = re.compile(
            r"^\s*(?:import|from)\s+(?:subprocess|socket|urllib|requests)\b",
            re.MULTILINE,
        )
        self.assertIsNone(forbidden.search(source))
        for call in ("eval(", "exec(", "os.system(", "Popen("):
            with self.subTest(call=call):
                self.assertNotIn(call, source)

    def test_no_people_fields_are_introduced(self):
        forbidden = ("author", "committer", "user", "username", "person", "email")
        public_names = {name.lower() for name in series_common.__all__}
        for name in forbidden:
            with self.subTest(name=name):
                self.assertFalse(any(name in item for item in public_names))
        record = coerce_events(sample_events())[0]
        for name in forbidden:
            with self.subTest(record_field=name):
                self.assertFalse(any(name in key.lower() for key in record))


class CoercionTests(unittest.TestCase):
    def test_four_representations_give_identical_canonical_records(self):
        events = sample_events()
        wrapper = {"events": copy.deepcopy(events)}
        text = json.dumps(events)
        raw = text.encode("utf-8")
        from_list = coerce_events(events)
        self.assertIsInstance(from_list, list)
        self.assertEqual(from_list, coerce_events(wrapper))
        self.assertEqual(from_list, coerce_events(text))
        self.assertEqual(from_list, coerce_events(raw))
        self.assertTrue(all(isinstance(item, dict) for item in from_list))

    def test_inputs_are_never_mutated(self):
        events = sample_events()
        snapshot = copy.deepcopy(events)
        wrapper = {"events": copy.deepcopy(events)}
        wrapper_snapshot = copy.deepcopy(wrapper)
        text = json.dumps(events)
        raw = text.encode("utf-8")
        records = coerce_events(events)
        coerce_events(wrapper)
        coerce_events(text)
        coerce_events(raw)
        self.assertEqual(events, snapshot)
        self.assertEqual(wrapper, wrapper_snapshot)
        self.assertEqual(text, json.dumps(snapshot))
        records[0]["provenance"]["system"] = "changed"
        records[0]["value"] = 99
        self.assertEqual(events, snapshot)

    def test_json_wrapper_text_and_bytes_round_trip(self):
        text = json.dumps({"events": sample_events()})
        self.assertEqual(coerce_events(text), coerce_events(text.encode("utf-8")))
        self.assertEqual(coerce_events(text), coerce_events(sample_events()))

    def test_wrapper_memoryview_matches_bytes_and_bytearray(self):
        payload = json.dumps(sample_events()).encode("utf-8")
        expected = coerce_events(sample_events())
        for source in (payload, bytearray(payload), memoryview(payload)):
            with self.subTest(source=type(source).__name__):
                self.assertEqual(coerce_events({"events": source}), expected)

    def test_non_finite_floats_are_flagged_but_keep_identity_usable(self):
        events = [{"timestamp": float("nan"), "value": float("inf")}]
        result = validate_events(events)
        self.assertEqual(result.totals["events"], 1)
        self.assertEqual([reason(item) for item in result.issues],
                         ["TIMESTAMP_INVALID", "NON_FINITE_FLOAT"])
        record = coerce_events(events)[0]
        self.assertEqual((record["timestamp"], record["value"]), ("nan", "inf"))
        key = series_key(events)
        self.assertRegex(key, r"^[0-9a-f]{64}$")
        self.assertEqual(key, series_key(list(reversed(events))))

    def test_timestamp_fields_are_normalised_to_utc_iso(self):
        events = [
            {"timestamp": "2024-01-02T03:04:05+02:00", "value": 1},
            {"timestamp": datetime(2024, 1, 2, 3, 4, 5), "value": 2},
            {"@timestamp": 0, "value": 3},
        ]
        records = coerce_events(events)
        self.assertEqual(records[0]["timestamp"], "2024-01-02T01:04:05.000000Z")
        self.assertEqual(records[1]["timestamp"], "2024-01-02T03:04:05.000000Z")
        self.assertEqual(records[2]["@timestamp"], "1970-01-01T00:00:00.000000Z")
        for record in records:
            self.assertTrue(record["timestamp" in record and "timestamp" or "@timestamp"].endswith("Z"))

    def test_malformed_entries_are_counted_in_totals_skipped(self):
        events = [sample_events()[0], "not a mapping", 42, None]
        result = validate_events(events)
        self.assertEqual(result.totals["events"], 1)
        self.assertEqual(result.totals["skipped"], 3)
        self.assertEqual(result.totals["input_entries"], 4)
        self.assertFalse(result.valid)
        self.assertTrue(all(reason(item) == "EVENT_INVALID" for item in result.issues))

    def test_invalid_json_lines_are_counted_and_coded(self):
        text = "\n".join([
            json.dumps({"timestamp": "2024-01-01T00:00:00Z", "value": 1}),
            "{broken json",
            json.dumps({"timestamp": "2024-01-01T01:00:00Z", "value": 2}),
        ])
        result = validate_events(text)
        self.assertEqual(result.totals["events"], 2)
        self.assertEqual(result.totals["skipped"], 1)
        self.assertEqual(result.totals["input_entries"], 3)
        self.assertIn("LINE_INVALID", [reason(item) for item in result.issues])
        self.assertEqual(len(coerce_events(text)), 2)

    def test_non_bytes_or_text_sources_raise_type_error(self):
        for value in (123, 3.5, None, set(), {"a", "b"}):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    coerce_events(value)

    def test_malformed_wrappers_and_json_roots_raise_validation_error(self):
        for value in ({"nope": []}, {"events": 5}, "42"):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    coerce_events(value)

    def test_oversized_input_is_truncated_at_max_events(self):
        start = datetime(2024, 1, 1, tzinfo=timezone.utc)
        events = [{"timestamp": (start + timedelta(seconds=index)).isoformat(),
                   "value": index} for index in range(MAX_EVENTS + 1)]
        result = validate_events(events)
        self.assertIs(result.totals["truncated"], True)
        self.assertEqual(result.totals["truncated_events"], 1)
        self.assertEqual(result.totals["events"], MAX_EVENTS)
        self.assertEqual(len(coerce_events(events)), MAX_EVENTS)
        self.assertTrue(result.valid)
        self.assertIn("TRUNCATED", [reason(item) for item in result.notes])

    def test_long_text_is_clipped_and_counted(self):
        events = [{"timestamp": "2024-01-01T00:00:00Z", "message": "x" * (MAX_TEXT + 5)}]
        result = validate_events(events)
        self.assertEqual(result.totals["text_truncated"], 1)
        self.assertEqual(len(result.issues), 1)
        self.assertEqual(reason(result.issues[0]), "TEXT_TRUNCATED")
        self.assertEqual(len(coerce_events(events)[0]["message"]), MAX_TEXT)

    def test_invalid_timestamp_is_issue_but_record_is_kept(self):
        events = [{"timestamp": "not-a-date", "value": 1}]
        result = validate_events(events)
        self.assertEqual(result.totals["events"], 1)
        self.assertEqual(result.totals["timestamp_invalid"], 1)
        self.assertEqual([reason(item) for item in result.issues], ["TIMESTAMP_INVALID"])
        self.assertEqual(coerce_events(events)[0]["timestamp"], "not-a-date")

    def test_empty_sources_are_valid(self):
        for value in ([], "", b""):
            with self.subTest(value=repr(value)):
                result = validate_events(value)
                self.assertTrue(result.valid)
                self.assertEqual(result.totals["events"], 0)
                self.assertEqual(result.totals["skipped"], 0)
                self.assertIs(result.totals["truncated"], False)

    def test_event_totals_matches_result_and_is_detached(self):
        events = sample_events() + ["bad"]
        totals = event_totals(events)
        self.assertEqual(totals, validate_events(events).totals)
        totals["skipped"] = 999
        self.assertEqual(event_totals(events)["skipped"], 1)

    def test_source_bytes_are_counted_for_text_and_bytes(self):
        text = json.dumps(sample_events())
        self.assertEqual(event_totals(text)["source_bytes"], len(text.encode("utf-8")))
        self.assertEqual(event_totals(text.encode("utf-8"))["source_bytes"], len(text.encode("utf-8")))


class TimestampTests(unittest.TestCase):
    def test_normalise_timestamp_variants(self):
        cases = {
            "2024-01-02T03:04:05Z": "2024-01-02T03:04:05.000000Z",
            "2024-01-02T03:04:05.123456789Z": "2024-01-02T03:04:05.123456Z",
            "2024-01-02T05:34:05+02:30": "2024-01-02T03:04:05.000000Z",
            "2024-01-02 03:04:05": "2024-01-02T03:04:05.000000Z",
            b"2024-01-02T03:04:05Z": "2024-01-02T03:04:05.000000Z",
            0: "1970-01-01T00:00:00.000000Z",
            datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc): "2024-01-02T03:04:05.000000Z",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(normalise_timestamp(value), expected)

    def test_normalise_timestamp_empty_invalid_and_wrong_types(self):
        for value in (None, "", "   ", b""):
            with self.subTest(value=value):
                self.assertEqual(normalise_timestamp(value), "")
        with self.assertRaises(ValidationError) as caught:
            normalise_timestamp("not-a-date")
        self.assertEqual(reason(str(caught.exception)), "TIMESTAMP_INVALID")
        with self.assertRaises(ValidationError):
            normalise_timestamp(float("nan"))
        for value in ([], {}, True):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    normalise_timestamp(value)

    def test_extreme_datetime_offsets_are_validation_errors_not_overflow(self):
        moments = (
            datetime.min.replace(tzinfo=timezone(timedelta(hours=14))),
            datetime.max.replace(tzinfo=timezone(timedelta(hours=-14))),
        )
        for moment in moments:
            with self.subTest(moment=moment):
                with self.assertRaises(ValidationError) as caught:
                    normalise_timestamp(moment)
                self.assertEqual(reason(str(caught.exception)), "TIMESTAMP_INVALID")
                with self.assertRaises(ValueError):
                    canonical({"t": moment})


class IdentityTests(unittest.TestCase):
    def test_series_key_is_stable_across_key_and_record_order(self):
        left = sample_events()
        right = [dict(reversed(list(event.items()))) for event in reversed(left)]
        left_key = series_key(left)
        self.assertEqual(left_key, series_key(right))
        self.assertEqual(left_key, series_id(left))
        self.assertEqual(left_key, series_common.stable_id(left))
        self.assertRegex(left_key, r"^[0-9a-f]{64}$")

    def test_provenance_is_part_of_the_identity_but_not_fused(self):
        left = [{"timestamp": "2024-01-01T00:00:00Z", "provenance": {"system": "one"}}]
        right = [{"timestamp": "2024-01-01T00:00:00Z", "provenance": {"system": "two"}}]
        self.assertNotEqual(series_key(left), series_key(right))
        record = coerce_events(left)[0]
        self.assertEqual(record["provenance"], {"system": "one"})

    def test_canonical_events_and_event_digest_are_order_independent(self):
        left, right = sample_events(), list(reversed(sample_events()))
        self.assertEqual(canonical_events(left), canonical_events(right))
        event = {"b": 2, "a": {"y": 1, "x": 0}}
        self.assertEqual(event_digest(event), event_digest({"a": {"x": 0, "y": 1}, "b": 2}))

    def test_canonical_is_deterministic_for_bytes_sets_and_datetimes(self):
        first = canonical({"b": b"\x00", "a": {"y": 2, "x": 1}, "t": datetime(2024, 1, 1)})
        second = canonical({"a": {"x": 1, "y": 2}, "t": "2024-01-01T00:00:00.000000Z",
                            "b": b"\x00"})
        self.assertEqual(first, second)
        self.assertNotIn(" ", first)
        self.assertEqual(canonical({3, 1, 2}), "[1,2,3]")
        self.assertNotEqual(canonical(b"\x00"), canonical("\x00"))

    def test_canonical_rejects_unsupported_cyclic_and_non_finite_values(self):
        with self.assertRaises(TypeError):
            canonical(object())
        cyclic = {"self": None}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            canonical(cyclic)
        with self.assertRaises(ValueError):
            canonical({"value": float("nan")})

    def test_bytes_tag_cannot_be_forged_by_a_mapping_key(self):
        forged = {"__series_common_bytes__": "00"}
        self.assertNotEqual(canonical(b"\x00"), canonical(forged))
        self.assertNotEqual(event_digest(b"\x00"), event_digest(forged))
        self.assertNotEqual(
            event_digest({"raw": b"\x00"}),
            event_digest({"raw": forged}),
        )
        # Ordinary keys are untouched; only the reserved prefix is escaped.
        self.assertEqual(canonical({"raw": "x"}), '{"raw":"x"}')
        self.assertEqual(
            canonical({"__series_common_other": 1}),
            '{"___series_common_other":1}',
        )

    def test_bounds_check_enforces_all_shared_limits(self):
        bounds_check(MAX_EVENTS, MAX_SERIES, MAX_TEXT, MAX_INDEX_BYTES)
        for kwargs in ({"events": MAX_EVENTS + 1}, {"series": MAX_SERIES + 1},
                       {"text_bytes": MAX_TEXT + 1}, {"index_bytes": MAX_INDEX_BYTES + 1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(SeriesLimitError):
                bounds_check(**kwargs)
        with self.assertRaises(ValueError):
            bounds_check(events=-1)
        with self.assertRaises(TypeError):
            bounds_check(series=True)


if __name__ == "__main__":
    unittest.main()
