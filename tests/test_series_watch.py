"""Tests for the offline series watch (``acompanhar``).

The suite is fully local: every state file lives in a
``tempfile.TemporaryDirectory`` and every clock value is supplied explicitly by
the caller. No module here may import the network stack, a scheduler or a
database driver.
"""

from __future__ import annotations

import copy
import json
import re
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from garbage_intel import series_watch as sw
from garbage_intel.series_watch import SeriesLimitError, ValidationError, WatchResult

# macOS: the temp dir is /var/..., a symlink to /private/var/...; the
# modules return resolved paths, so create temp dirs under the resolved base.
tempfile.tempdir = os.path.realpath(tempfile.gettempdir())

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _at(hours: int, minutes: int = 0) -> str:
    return (BASE + timedelta(hours=hours, minutes=minutes)).isoformat().replace("+00:00", "Z")


NOW = _at(0)


def _events(*kinds: str, value: int = 0) -> list[dict]:
    """Analyst-supplied events; ``kind`` is the series signature."""
    return [
        {
            "event_id": f"{kind}-{index}",
            "ts": NOW,
            "kind": kind,
            "value": value + index,
        }
        for index, kind in enumerate(kinds)
    ]


def _state(td: str) -> Path:
    return Path(td) / "watch.json"


class BaselineTests(unittest.TestCase):
    def test_first_run_is_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            result = sw.watch_series(_events("alpha", "beta"), state_path=_state(td), now=NOW)
            self.assertIsInstance(result, WatchResult)
            self.assertEqual(result["status"], "baseline")
            self.assertEqual(result["history"][0]["status"], "baseline")
            self.assertEqual(result["history"][0]["run"], 0)
            self.assertEqual(len(result["series_ids"]), 2)
            self.assertEqual(result["series_ids"], sorted(result["series_ids"]))
            self.assertEqual(result["added"], [])
            self.assertEqual(result["removed"], [])
            self.assertTrue(_state(td).is_file())

    def test_identical_second_run_is_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha", "beta"), state_path=path, now=NOW)
            second = sw.watch_series(_events("alpha", "beta"), state_path=path, now=_at(1))
            self.assertEqual(second["status"], "unchanged")
            self.assertEqual(second["added"], [])
            self.assertEqual(second["removed"], [])
            self.assertEqual(len(second["history"]), 2)

    def test_changed_run_reports_added_and_removed_series_ids(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            first = sw.watch_series(_events("alpha", "beta"), state_path=path, now=NOW)
            before = set(first["series_ids"])
            changed = sw.watch_series(_events("alpha", "gamma"), state_path=path, now=_at(1))
            after = set(changed["series_ids"])
            self.assertEqual(changed["status"], "changed")
            self.assertEqual(set(changed["added"]), after - before)
            self.assertEqual(set(changed["removed"]), before - after)
            self.assertEqual(len(changed["added"]), 1)
            self.assertEqual(len(changed["removed"]), 1)
            self.assertTrue(all(len(sid) == 64 for sid in changed["added"] + changed["removed"]))
            self.assertEqual(changed["reason_codes"][0], "SERIES_CHANGED")

    def test_content_change_with_same_series_ids_is_changed(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            first_events = _events("alpha")
            sw.watch_series(first_events, state_path=path, now=NOW)
            # A field the catalog does not read changes the canonical head but
            # not the series identity.
            altered = copy.deepcopy(first_events)
            altered[0]["note"] = "reviewed"
            changed = sw.watch_series(altered, state_path=path, now=_at(1))
            self.assertEqual(changed["status"], "changed")
            self.assertEqual(changed["added"], [])
            self.assertEqual(changed["removed"], [])

    def test_history_is_capped_at_fifty(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            for hour in range(60):
                result = sw.watch_series(
                    _events("alpha", value=hour), state_path=path, now=_at(hour)
                )
            self.assertEqual(sw.MAX_HISTORY, 50)
            self.assertEqual(len(result["history"]), 50)
            self.assertEqual(result["history"][0]["run"], 10)
            self.assertEqual(result["history"][-1]["run"], 59)
            stored = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(stored["history"]), 50)

    def test_diff_is_capped_at_five_hundred(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events(*(f"k{i}" for i in range(600))), state_path=path, now=NOW)
            changed = sw.watch_series([], state_path=path, now=_at(1), max_diff=10_000)
            self.assertEqual(sw.MAX_DIFF_ITEMS, 500)
            self.assertEqual(len(changed["added"]), 0)
            self.assertEqual(len(changed["removed"]), 500)
            self.assertTrue(changed["truncated"])
            self.assertIn("OUTPUT_BOUNDED", changed["reason_codes"])

    def test_caller_bounds_may_be_tighter(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha", "beta"), state_path=path, now=NOW)
            changed = sw.watch_series(
                _events("gamma"), state_path=path, now=_at(1), max_diff=1, max_history=2
            )
            self.assertEqual(len(changed["added"]), 1)
            self.assertEqual(len(changed["removed"]), 0)
            self.assertTrue(changed["truncated"])
            self.assertEqual(len(changed["history"]), 2)

    def test_result_exposes_mapping_and_attribute_access(self):
        with tempfile.TemporaryDirectory() as td:
            result = sw.watch_series(_events("alpha"), state_path=_state(td), now=NOW)
            self.assertEqual(result.status, result["status"])
            self.assertEqual(result.added, result["added"])
            payload = result.as_dict()
            self.assertIsInstance(payload, dict)
            for key in ("valid", "issues", "notes", "totals", "status", "history", "next_due_at"):
                self.assertIn(key, payload)
            json.dumps(payload, sort_keys=True)

    def test_input_is_not_mutated(self):
        with tempfile.TemporaryDirectory() as td:
            events = _events("alpha", "beta")
            before = copy.deepcopy(events)
            sw.watch_series(events, state_path=_state(td), now=NOW)
            self.assertEqual(events, before)

    def test_no_people_fields_are_stored(self):
        with tempfile.TemporaryDirectory() as td:
            events = _events("alpha")
            events[0].update({"author": "Alice Example", "username": "alice", "email": "a@example.test"})
            sw.watch_series(events, state_path=_state(td), now=NOW)
            blob = _state(td).read_text(encoding="utf-8")
            for value in ("Alice", "alice", "a@example.test"):
                self.assertNotIn(value, blob)

    def test_explicit_now_makes_output_deterministic(self):
        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
            events = _events("alpha", "beta")
            first = sw.watch_series(
                events, state_path=_state(td_a), now=NOW, name="case-01"
            )
            second = sw.watch_series(
                copy.deepcopy(events), state_path=_state(td_b), now=NOW, name="case-01"
            )
            left = first.as_dict()
            right = second.as_dict()
            left.pop("state_path")
            right.pop("state_path")
            left.pop("watch_id")
            right.pop("watch_id")
            self.assertEqual(
                json.dumps(left, sort_keys=True), json.dumps(right, sort_keys=True)
            )


class StatePathTests(unittest.TestCase):
    def test_state_path_is_mandatory(self):
        with self.assertRaises(TypeError):
            sw.watch_series(_events("alpha"), now=NOW)

    def test_empty_state_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValidationError):
                sw.watch_series(_events("alpha"), state_path="  ", now=NOW)

    def test_write_is_atomic_and_leaves_no_temporary_files(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            for hour in range(3):
                sw.watch_series(_events("alpha", value=hour), state_path=path, now=_at(hour))
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), ["watch.json"])
            stored = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(stored["format"], sw.STATE_FORMAT)
            self.assertEqual(stored["format_version"], sw.FORMAT_VERSION)
            self.assertEqual(sw._digest(stored["history"]), stored["state_seal"])

    def test_parent_directory_must_exist(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValidationError):
                sw.watch_series(
                    _events("alpha"), state_path=Path(td) / "missing" / "watch.json", now=NOW
                )

    def test_escape_from_operator_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValidationError):
                sw.watch_series(_events("alpha"), state_path="../outside.json", now=NOW, base_dir=td)
            with self.assertRaises(ValidationError):
                sw.watch_series(
                    _events("alpha"),
                    state_path=Path(td).parent / "outside.json",
                    now=NOW,
                    base_dir=td,
                )

    def test_relative_path_inside_operator_directory_is_allowed(self):
        with tempfile.TemporaryDirectory() as td:
            result = sw.watch_series(
                _events("alpha"), state_path="watch.json", now=NOW, base_dir=td
            )
            self.assertEqual(result["state_path"], str(_state(td)))

    def test_malformed_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValidationError):
                sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            self.assertEqual(path.read_text(encoding="utf-8"), "{not json")

    def test_oversized_state_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            with mock.patch.object(sw, "MAX_INDEX_BYTES", 16):
                with self.assertRaises(SeriesLimitError):
                    sw.watch_series(_events("alpha"), state_path=path, now=_at(1))

    def test_tampered_state_seal_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            stored = json.loads(path.read_text(encoding="utf-8"))
            stored["history"][0]["status"] = "baseline"
            stored["history"][0]["head"] = "tampered"
            path.write_text(json.dumps(stored, sort_keys=True), encoding="utf-8")
            with self.assertRaises(ValidationError):
                sw.read_watch_state(path)
            with self.assertRaises(ValidationError):
                sw.watch_series(_events("alpha"), state_path=path, now=_at(1))

    def test_missing_or_malformed_state_seal_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            for mutation in ("missing", "blank", "null", "non_string"):
                with self.subTest(mutation=mutation):
                    stored = json.loads(path.read_text(encoding="utf-8"))
                    stored["history"][0]["head"] = "tampered"
                    if mutation == "missing":
                        stored.pop("state_seal")
                    elif mutation == "blank":
                        stored["state_seal"] = ""
                    elif mutation == "null":
                        stored["state_seal"] = None
                    else:
                        stored["state_seal"] = 12345
                    path.write_text(json.dumps(stored, sort_keys=True), encoding="utf-8")
                    with self.assertRaises(ValidationError):
                        sw.read_watch_state(path)
                    with self.assertRaises(ValidationError):
                        sw.watch_series(_events("alpha"), state_path=path, now=_at(1))

    def test_non_integer_run_count_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            stored = json.loads(path.read_text(encoding="utf-8"))
            stored["run_count"] = "not-a-number"
            sw.write_watch_state(stored, path)
            with self.assertRaises(ValidationError):
                sw.read_watch_state(path)
            with self.assertRaises(ValidationError):
                sw.watch_series(_events("alpha"), state_path=path, now=_at(1))

    def test_bad_bounds_raise(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValidationError):
                sw.watch_series(_events("alpha"), state_path=_state(td), now=NOW, max_diff=0)
            with self.assertRaises(TypeError):
                sw.watch_series(_events("alpha"), state_path=_state(td), now=NOW, max_history="10")

    def test_interval_below_cadence_floor_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValidationError):
                sw.watch_series(
                    _events("alpha"), state_path=_state(td), now=NOW, interval_minutes=1
                )


class CadenceTests(unittest.TestCase):
    def test_next_slot_at_jumps_to_next_future_slot(self):
        self.assertEqual(
            sw.next_slot_at("2026-01-01T00:00:00Z", 60, "2026-01-01T05:30:00Z"),
            "2026-01-01T06:00:00Z",
        )
        self.assertEqual(
            sw.next_slot_at("2026-01-01T00:00:00Z", 60, "2026-01-01T01:00:00Z"),
            "2026-01-01T02:00:00Z",
        )
        self.assertEqual(
            sw.next_slot_at("not-a-date", 15, NOW), "2026-01-01T00:15:00Z"
        )

    def test_one_catch_up_after_missed_slots(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            result = sw.due_series_watches(path, now=_at(10, 30))
            self.assertEqual(result["status"], "due")
            self.assertEqual(result["due_count"], 1)
            entry = result["due"][0]
            self.assertEqual(entry["status"], "catch-up")
            self.assertEqual(entry["missed_slots"], 9)
            self.assertEqual(entry["previous_due_at"], _at(1))
            self.assertEqual(entry["next_due_at"], _at(11))
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["next_due_at"], entry["next_due_at"])

    def test_repeated_due_check_never_bursts(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            moment = "2026-01-01T10:30:00Z"
            first = sw.due_series_watches(path, now=moment)
            self.assertEqual(first["due_count"], 1)
            for _ in range(5):
                result = sw.due_series_watches(path, now=moment)
                self.assertEqual(result["due_count"], 0)
                self.assertEqual(result["status"], "none")

    def test_due_advances_once_then_checks_future_slots(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            first = sw.due_series_watches(path, now=_at(5))
            second = sw.due_series_watches(path, now=_at(5))
            later = sw.due_series_watches(path, now=_at(7))
            self.assertEqual(first["due_count"], 1)
            self.assertEqual(second["due_count"], 0)
            self.assertEqual(later["due_count"], 1)

    def test_multiple_explicit_paths_produce_one_entry_each(self):
        with tempfile.TemporaryDirectory() as td:
            first_path = Path(td) / "one.json"
            second_path = Path(td) / "two.json"
            sw.watch_series(_events("alpha"), state_path=first_path, now=NOW)
            sw.watch_series(_events("beta"), state_path=second_path, now=NOW)
            result = sw.due_series_watches([first_path, second_path], now=_at(5))
            self.assertEqual(result["due_count"], 2)
            self.assertEqual(len({item["watch_id"] for item in result["due"]}), 2)
            again = sw.due_series_watches([first_path, second_path], now=_at(5))
            self.assertEqual(again["due_count"], 0)

    def test_due_skips_untrusted_state(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            path.write_text("broken", encoding="utf-8")
            result = sw.due_series_watches(path, now=NOW)
            self.assertEqual(result["due_count"], 0)
            self.assertEqual(result["skipped"][0]["reason"], "untrusted")
            self.assertFalse(result["valid"])
            self.assertEqual(path.read_text(encoding="utf-8"), "broken")

    def test_due_skips_missing_state_without_creating_it(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            result = sw.due_series_watches(path, now=NOW)
            self.assertEqual(result["due_count"], 0)
            self.assertEqual(result["skipped"][0]["reason"], "not_found")
            self.assertFalse(path.exists())

    def test_due_repairs_missing_anchor_without_emitting_a_due(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            stored = json.loads(path.read_text(encoding="utf-8"))
            stored.pop("next_due_at")
            sw.write_watch_state(stored, path)
            result = sw.due_series_watches(path, now=_at(3))
            self.assertEqual(result["due_count"], 0)
            repaired = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(repaired["next_due_at"], "2026-01-01T04:00:00Z")

    def test_due_limit_zero_returns_no_entries(self):
        with tempfile.TemporaryDirectory() as td:
            path = _state(td)
            sw.watch_series(_events("alpha"), state_path=path, now=NOW)
            result = sw.due_series_watches(path, now=_at(5), limit=0)
            self.assertEqual(result["due_count"], 0)
            self.assertEqual(
                json.loads(path.read_text(encoding="utf-8"))["next_due_at"], _at(1)
            )

    def test_invalid_now_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValidationError):
                sw.watch_series(_events("alpha"), state_path=_state(td), now="yesterday")


class OfflineGuardTests(unittest.TestCase):
    def test_no_network_thread_database_or_webhook_imports(self):
        source = (Path(__file__).resolve().parents[1] / "garbage_intel" / "series_watch.py").read_text(
            encoding="utf-8"
        )
        for pattern in (
            r"^\s*import\s+(?:net|socket|threading|requests|urllib|sqlite3|db)\b",
            r"^\s*from\s+\.\s*import\s+(?:net|db|api)\b",
            r"\bthreading\.Thread\b",
            r"\bsocket\.socket\b",
            r"\bwebhook\s*\(",
        ):
            self.assertNotRegex(source, pattern, pattern)

    def test_notes_disclose_offline_manual_semantics(self):
        with tempfile.TemporaryDirectory() as td:
            result = sw.watch_series(_events("alpha"), state_path=_state(td), now=NOW)
            self.assertTrue(any("no scheduler" in note.lower() for note in result["notes"]))
        self.assertIn("no burst", sw.due_series_watches.__doc__.lower())


if __name__ == "__main__":
    unittest.main()
