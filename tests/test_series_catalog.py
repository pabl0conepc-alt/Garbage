"""Tests for the offline series inventory / catalogue (ETAPA 003 / T002).

Fixtures are plain in-memory event mappings.  No file, database, subprocess or
network is touched, and no people/account field is used by the module under
test.  The suite works with the pre-integration fallback in ``series_catalog``
and with the real ``series_common`` contract once that module lands.
"""

from __future__ import annotations

import copy
import inspect
import json
import unittest

from garbage_intel import series_catalog as sc


def make_event(
    native_id: str,
    *,
    timestamp: object = "2026-01-01T00:00:00Z",
    system: str = "alpha",
    raw: str = "content",
    kind: str = "metric",
    **extra: object,
) -> dict:
    """A minimal, non-person event declaration."""
    return {
        "native_id": native_id,
        "timestamp": timestamp,
        "system": system,
        "kind": kind,
        "raw": raw,
        **extra,
    }


def codes(messages: list[str]) -> set[str]:
    """Reason codes of contract-shaped ``CODE: detail`` issue/note strings."""
    return {text.split(":", 1)[0] for text in messages}


class SeriesCatalogTests(unittest.TestCase):
    # -- order independence -------------------------------------------------

    def test_input_order_does_not_change_series_id_or_catalog_json(self):
        events = [
            make_event("e1", raw="first"),
            make_event("e2", timestamp="2026-01-01T00:01:00Z", raw="second"),
            make_event("e3", system="beta", raw="third"),
            make_event("e4", timestamp=None, raw="fourth"),
        ]
        forward = sc.inventory_series(events)
        backward = sc.inventory_series(list(reversed(events)))

        self.assertEqual([row["series_id"] for row in forward["series"]], [row["series_id"] for row in backward["series"]])
        self.assertEqual(forward.as_dict(), backward.as_dict())
        self.assertEqual(json.dumps(forward.as_dict(), sort_keys=True), json.dumps(backward.as_dict(), sort_keys=True))

    def test_catalog_entries_are_sorted_by_entry_id(self):
        report = sc.inventory_series([make_event("b"), make_event("a", system="beta")])
        entries = report.as_dict()["catalog"]
        ids = [row["entry_id"] for row in entries]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(ids), len(set(ids)))

    # -- undated events -----------------------------------------------------

    def test_undated_events_are_counted_but_never_fused(self):
        events = [
            make_event("dated", timestamp="2026-01-01T00:00:00Z", raw="dated-content"),
            make_event("undated", timestamp=None, raw="undated-content"),
        ]
        report = sc.inventory_series(events)

        self.assertEqual(report["totals"]["events"], 2)
        self.assertEqual(report["totals"]["dated_events"], 1)
        self.assertEqual(report["totals"]["undated_events"], 1)
        self.assertEqual(report["totals"]["series"], 1)
        self.assertEqual(len(report["undated"]), 1)

        dated = report["series"][0]
        undated = report["undated"][0]
        self.assertIsNone(undated["series_id"])
        self.assertFalse(undated["dated"])
        self.assertNotEqual(dated["entry_id"], undated["entry_id"])
        self.assertNotIn("undated-content", [row for row in dated["content_hashes"]])
        self.assertIn("UNDATED_NOT_FUSED", codes(report["notes"]))

    def test_invalid_timestamp_is_reported_as_undated(self):
        report = sc.inventory_series([make_event("bad", timestamp="not-a-date")])
        self.assertIn("TIMESTAMP_INVALID", codes(report["issues"]))
        self.assertEqual(report["totals"]["undated_events"], 1)
        self.assertEqual(report["totals"]["series"], 0)
        self.assertEqual(len(report["undated"]), 1)

    def test_equivalent_timestamps_normalise_to_one_instant(self):
        events = [
            make_event("utc", timestamp="2026-01-01T00:00:00Z"),
            make_event("offset", timestamp="2025-12-31T19:00:00-05:00"),
        ]
        entry = sc.inventory_series(events)["series"][0]
        self.assertEqual(len(entry["timestamps"]), 1)
        self.assertTrue(entry["timestamps"][0].endswith(("+00:00", "Z")))

    # -- provenance separation ---------------------------------------------

    def test_provenance_systems_are_kept_in_separate_entries(self):
        events = [
            make_event("one", system="alpha", raw="identical"),
            make_event("two", system="beta", raw="identical"),
        ]
        report = sc.inventory_series(events)
        self.assertEqual(report["totals"]["series"], 2)
        systems = {row["provenance"].get("system") for row in report["series"]}
        self.assertEqual(systems, {"alpha", "beta"})
        self.assertIn("PROVENANCE_NOT_FUSED", codes(report["notes"]))
        # The identical raw content is still reported as a duplicate.
        self.assertIn("DUPLICATE_RAW_CONTENT", codes(report["issues"]))

    def test_provenance_is_not_inferred_from_content(self):
        event = {"native_id": "x", "timestamp": "2026-01-01T00:00:00Z", "raw": "alpha-beta"}
        report = sc.inventory_series([event])
        self.assertEqual(report["series"][0]["provenance"], {})
        self.assertEqual(report["totals"]["provenance_systems"], 1)

    # -- duplicate reporting ------------------------------------------------

    def test_duplicate_native_ids_are_reported(self):
        events = [
            make_event("dup", raw="first-content"),
            make_event("dup", timestamp="2026-01-01T00:01:00Z", raw="second-content"),
        ]
        report = sc.inventory_series(events)
        found = codes(report["issues"])
        self.assertIn("DUPLICATE_NATIVE_ID", found)
        self.assertIn("NATIVE_ID_CONFLICT", found)
        group = report["duplicates"]["by_native_id"][0]
        self.assertEqual(group["native_id"], "dup")
        self.assertEqual(group["count"], 2)
        self.assertEqual(len(group["content_hashes"]), 2)
        self.assertEqual(report["totals"]["events"], 2)

    def test_duplicate_raw_contents_are_reported(self):
        events = [
            make_event("one", raw="shared-content"),
            make_event("two", raw="shared-content"),
        ]
        report = sc.inventory_series(events)
        self.assertIn("DUPLICATE_RAW_CONTENT", codes(report["issues"]))
        group = report["duplicates"]["by_raw_content"][0]
        self.assertEqual(group["count"], 2)
        self.assertEqual(sorted(group["native_ids"]), ["one", "two"])
        self.assertEqual(report["totals"]["events"], 2)
        self.assertEqual(report["series"][0]["event_count"], 1)

    # -- result surface and safety ------------------------------------------

    def test_result_surface_has_totals_issues_notes_valid(self):
        report = sc.inventory_series([make_event("only")])
        for key in ("valid", "issues", "notes", "totals", "series", "catalog", "duplicates"):
            self.assertIn(key, report)
        self.assertIsInstance(report["valid"], bool)
        self.assertTrue(report["valid"])
        self.assertEqual(report.valid, report["valid"])
        self.assertIsInstance(report.as_dict(), dict)
        self.assertTrue(all(isinstance(text, str) for text in report["issues"]))
        self.assertTrue(all(isinstance(text, str) for text in report["notes"]))
        converted = report.to_result()
        self.assertIsNotNone(converted)
        value = getattr(converted, "valid", None)
        if value is None and isinstance(converted, dict):
            value = converted.get("valid")
        self.assertIs(value, True)

    def test_no_people_fields_are_read_or_emitted(self):
        events = [
            make_event(
                "p1",
                raw="opaque",
                username="alice",
                user_id=98765,
                email="alice@example.test",
                full_name="Alice Example",
            )
        ]
        report = sc.inventory_series(events)
        dump = json.dumps(report.as_dict(), ensure_ascii=False)
        for needle in ("alice", "98765", "example.test", "Alice Example", "username", "user_id", "email", "full_name"):
            self.assertNotIn(needle, dump)
        source = inspect.getsource(sc)
        for forbidden in ("username", "user_id", "full_name", "email"):
            self.assertNotIn(forbidden, source)

    def test_input_is_not_mutated(self):
        events = [make_event("a"), make_event("b", system="beta")]
        snapshot = copy.deepcopy(events)
        sc.inventory_series(events)
        self.assertEqual(events, snapshot)

    def test_empty_input_is_valid(self):
        report = sc.inventory_series([])
        self.assertTrue(report["valid"])
        self.assertEqual(report["totals"]["events"], 0)
        self.assertEqual(report["catalog"], [])

    # -- coercion, bounds and argument types --------------------------------

    def test_list_mapping_json_text_and_bytes_are_equivalent(self):
        events = [make_event("a"), make_event("b", timestamp="2026-01-01T00:01:00Z")]
        text = json.dumps(events)
        variants = (events, {"events": events}, text, text.encode("utf-8"))
        reports = [sc.inventory_series(variant) for variant in variants]
        for report in reports[1:]:
            self.assertEqual(report.as_dict(), reports[0].as_dict())

    def test_invalid_argument_type_raises(self):
        with self.assertRaises((TypeError, sc.ValidationError)):
            sc.inventory_series(12345)

    def test_series_limit_is_enforced(self):
        events = [
            make_event(f"id-{index}", kind=f"kind-{index}", raw=f"raw-{index}")
            for index in range(sc.MAX_SERIES + 1)
        ]
        with self.assertRaises(sc.SeriesLimitError):
            sc.inventory_series(events)

    def test_event_limit_is_reported_not_raised(self):
        events = [make_event(f"id-{index}", raw=f"raw-{index}") for index in range(sc.MAX_EVENTS + 5)]
        for variant in (events, json.dumps(events)):
            report = sc.inventory_series(variant)
            self.assertTrue(report["totals"]["truncated"])
            self.assertEqual(report["totals"]["events"], sc.MAX_EVENTS)
            self.assertIn("INPUT_TRUNCATED", codes(report["notes"]))


if __name__ == "__main__":
    unittest.main()
