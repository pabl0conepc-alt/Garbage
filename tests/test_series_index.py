"""Tests for the persistent sidecar series index (ETAPA 003, P03)."""

from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import series_index as si
from garbage_intel.series_common import MAX_INDEX_BYTES, Result, ValidationError

# macOS: the temp dir is /var/..., a symlink to /private/var/...; the
# modules return resolved paths, so create temp dirs under the resolved base.
tempfile.tempdir = os.path.realpath(tempfile.gettempdir())


def sample_events() -> list[dict[str, object]]:
    return [
        {
            "event_id": 1,
            "timestamp": "2026-01-01T00:00:00Z",
            "provenance": "alpha",
            "message": "first",
        },
        {
            "event_id": 2,
            "timestamp": "2026-01-02T00:00:00Z",
            "provenance": "beta",
            "message": "first",
        },
        {
            "event_id": 3,
            "timestamp": "2026-01-03T00:00:00Z",
            "provenance": "alpha",
            "message": "second",
        },
        {
            "event_id": 4,
            "timestamp": "2026-01-04T00:00:00Z",
            "provenance": "gamma",
            "message": "third",
        },
    ]


def canonical(document: object) -> str:
    return json.dumps(document, sort_keys=True, ensure_ascii=False)


class BuildSeriesIndexTests(unittest.TestCase):
    def test_round_trips_byte_identically(self) -> None:
        result = si.build_series_index(sample_events())
        first = canonical(result.value)
        rebuilt = si.build_series_index(sample_events())
        self.assertEqual(first, canonical(rebuilt.value))
        self.assertEqual(first, canonical(json.loads(json.dumps(result.value))))

    def test_input_order_does_not_change_the_document(self) -> None:
        events = sample_events()
        forward = si.build_series_index(events).value
        backward = si.build_series_index(list(reversed(events))).value
        self.assertEqual(canonical(forward), canonical(backward))
        ids = [entry["series_id"] for entry in forward["series"]]
        self.assertEqual(ids, sorted(ids))

    def test_input_is_not_mutated(self) -> None:
        events = sample_events()
        snapshot = copy.deepcopy(events)
        si.build_series_index(events)
        self.assertEqual(events, snapshot)

    def test_json_text_and_bytes_are_equivalent(self) -> None:
        events = sample_events()
        expected = canonical(si.build_series_index(events).value)
        text = json.dumps(events)
        self.assertEqual(canonical(si.build_series_index(text).value), expected)
        self.assertEqual(canonical(si.build_series_index(text.encode("utf-8")).value), expected)

    def test_provenance_is_kept_separate_and_sorted(self) -> None:
        document = si.build_series_index(sample_events()).value
        combined = next(
            entry for entry in document["series"] if entry["event_count"] == 2
        )
        self.assertEqual(combined["provenance"], ["alpha", "beta"])
        self.assertEqual(document["totals"]["series"], 3)

    def test_signature_ignores_provenance_and_native_ids(self) -> None:
        events = [
            {"id": 1, "provenance": "a", "message": "same"},
            {"id": 999, "provenance": "b", "message": "same"},
        ]
        document = si.build_series_index(events).value
        self.assertEqual(document["totals"]["series"], 1)
        self.assertEqual(document["series"][0]["event_count"], 2)

    def test_skipped_and_truncated_are_counted(self) -> None:
        events: list[object] = [42, None, "not-an-event"] + [
            {"id": index, "message": "bulk", "timestamp": "2026-01-01T00:00:00Z"}
            for index in range(si.MAX_EVENTS + 1)
        ]
        result = si.build_series_index(events)
        self.assertEqual(result.totals["skipped"], 3)
        self.assertTrue(result.totals["truncated"])
        self.assertLessEqual(result.totals["events"], si.MAX_EVENTS)

    def test_bad_source_type_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            si.build_series_index(42)

    def test_contract_primitives_are_used(self) -> None:
        self.assertEqual(si.MAX_INDEX_BYTES, MAX_INDEX_BYTES)
        self.assertIs(si.ValidationError, ValidationError)
        self.assertTrue(issubclass(si.IndexResult, Result))
        self.assertTrue(issubclass(si.SeriesLimitError, ValidationError))

    def test_no_database_or_sql_in_module(self) -> None:
        source = Path(si.__file__).read_text(encoding="utf-8")
        lowered = source.lower()
        for marker in ("sqlite", "select ", "insert ", "create table"):
            self.assertNotIn(marker, lowered)
        self.assertNotIn("from .db", source)
        self.assertNotIn("import db", source)

    def test_set_payload_values_are_canonical_and_sorted(self) -> None:
        # Set iteration is hash-randomised: without sorting, the signature changes
        # between processes and the "byte-identical rebuild" contract is broken.
        self.assertEqual(
            si._json_safe({"tags": {"gamma", "alpha", "beta"}}),
            {"tags": ["alpha", "beta", "gamma"]},
        )
        first = si.build_series_index([{"message": "x", "tags": {"a", "b", "c"}}]).value
        second = si.build_series_index([{"message": "x", "tags": {"c", "b", "a"}}]).value
        self.assertEqual(canonical(first), canonical(second))

    def test_series_id_is_content_identity_not_attribution(self) -> None:
        first = si.build_series_index(
            [{"message": "x", "event_id": 1, "provenance": "alpha"}]
        ).value["series"][0]
        second = si.build_series_index(
            [{"message": "x", "event_id": 999, "provenance": "beta"}]
        ).value["series"][0]
        self.assertEqual(first["signature"], second["signature"])
        self.assertEqual(first["series_id"], second["series_id"])

    def test_malformed_values_never_abort_the_batch(self) -> None:
        class Broken:
            def __str__(self):
                raise RuntimeError("boom")

        self.assertEqual(si._json_safe(Broken()), "<unserialisable:Broken>")
        self.assertEqual(
            si._json_safe({Broken(): "v"})["<unserialisable:Broken>"], "v"
        )
        result = si.build_series_index([{"message": Broken()}])
        self.assertEqual(result.totals["series"], 1)

    def test_people_bearing_provenance_mapping_is_filtered(self) -> None:
        # R2-01 (BLOCKING): a nested provenance mapping was stringified whole,
        # leaking people fields through the index document (and HTTP 200 via
        # POST /api/series/index). Function-level regression only: the API-level
        # regression is covered by reviewer R2.
        declared = {
            "username": "R2_LEAK_USERNAME",
            "email": "R2_LEAK_EMAIL",
            "author": "R2_LEAK_AUTHOR",
            "user\u200bname": "R2_LEAK_ZW_USER",
            "e\u200dmail": "R2_LEAK_ZW_EMAIL",
            " author ": "R2_LEAK_PAD_AUTHOR",
            "EmailAddress": "R2_LEAK_ALIAS_EMAILADDR",
            "owner_id": "R2_LEAK_OWNERID",
            "system": "alpha",
            "source": "beta",
        }
        document = si.build_series_index(
            [{"message": "x", "provenance": declared}]
        ).value
        dump = json.dumps(document, ensure_ascii=False)
        for needle in (
            "R2_LEAK_USERNAME", "R2_LEAK_EMAIL", "R2_LEAK_AUTHOR",
            "R2_LEAK_ZW_USER", "R2_LEAK_ZW_EMAIL", "R2_LEAK_PAD_AUTHOR",
            "R2_LEAK_ALIAS_EMAILADDR", "R2_LEAK_OWNERID",
            "username", "author", "owner_id", "EmailAddress",
        ):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, dump)
        self.assertEqual(
            document["series"][0]["provenance"], ['{"source":"beta","system":"alpha"}']
        )

    def test_nested_and_list_provenance_values_are_filtered(self) -> None:
        declared = {
            "system": "alpha",
            "source": [
                {"channel": "allowed", "username": "LEAK_LIST_USER"},
                {"provider": "allowed", "email": "LEAK_DEEP_EMAIL"},
            ],
            "origin": {"parser": "kept", "owner_id": "LEAK_OWNER"},
        }
        self.assertEqual(
            si._filtered_provenance(declared),
            {
                "system": "alpha",
                "source": [{"channel": "allowed"}, {"provider": "allowed"}],
                "origin": {"parser": "kept"},
            },
        )
        document = si.build_series_index(
            [{"message": "y", "provenance": declared}]
        ).value
        dump = json.dumps(document, ensure_ascii=False)
        for needle in ("LEAK_LIST_USER", "LEAK_DEEP_EMAIL", "LEAK_OWNER"):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, dump)

    def test_people_fields_do_not_change_provenance_identity(self) -> None:
        base = {"system": "alpha", "source": "beta"}
        polluted = dict(base, username="R2_LEAK_ID_USER", email="R2_LEAK_ID_EMAIL")
        plain = si.build_series_index([{"message": "z", "provenance": base}]).value
        spiked = si.build_series_index(
            [{"message": "z", "provenance": polluted}]
        ).value
        self.assertEqual(canonical(plain), canonical(spiked))


class QuerySeriesIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.index = si.build_series_index(sample_events()).value

    def test_sorted_by_series_id_and_limited(self) -> None:
        result = si.query_series_index(self.index, limit=2)
        ids = [entry["series_id"] for entry in result.value]
        self.assertEqual(len(ids), 2)
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(result.totals["returned"], 2)
        self.assertEqual(len(result), 2)

    def test_signature_filter(self) -> None:
        signature = self.index["series"][0]["signature"]
        result = si.query_series_index(self.index, signature=signature)
        self.assertEqual([entry["signature"] for entry in result.value], [signature])

    def test_provenance_filter(self) -> None:
        alpha = [
            entry["series_id"]
            for entry in self.index["series"]
            if "alpha" in entry["provenance"]
        ]
        result = si.query_series_index(self.index, provenance="alpha")
        self.assertEqual([entry["series_id"] for entry in result.value], sorted(alpha))
        multi = si.query_series_index(self.index, provenance=["beta", "gamma"])
        self.assertEqual(multi.totals["matched"], 2)

    def test_time_filters(self) -> None:
        since = "2026-01-02T00:00:00Z"
        until = "2026-01-03T00:00:00Z"
        result = si.query_series_index(self.index, since=since, until=until)
        expected = sorted(
            entry["series_id"]
            for entry in self.index["series"]
            if entry["last_seen"] >= "2026-01-02T00:00:00.000000Z"
            and entry["first_seen"] <= "2026-01-03T00:00:00.000000Z"
        )
        self.assertEqual([entry["series_id"] for entry in result.value], expected)

    def test_invalid_query_arguments(self) -> None:
        with self.assertRaises(ValidationError):
            si.query_series_index(self.index, limit=0)
        with self.assertRaises(ValidationError):
            si.query_series_index(self.index, provenance=42)
        with self.assertRaises(ValidationError):
            si.query_series_index(self.index, signature=42)
        with self.assertRaises(ValidationError):
            si.query_series_index(self.index, since="not-a-timestamp")
        with self.assertRaises(ValidationError):
            si.query_series_index({"schema": "wrong"})

    def test_time_filter_normalises_noncanonical_index_timestamps(self) -> None:
        document = copy.deepcopy(self.index)
        entry = document["series"][0]
        entry["first_seen"] = "2026-02-01T00:00:00+00:00"
        entry["last_seen"] = "2026-02-01T00:00:00+00:00"
        result = si.query_series_index(
            document,
            since="2026-02-01T00:00:00Z",
            until="2026-02-01T00:00:00Z",
        )
        self.assertEqual([item["series_id"] for item in result.value], [entry["series_id"]])


class PersistenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.index = si.build_series_index(sample_events())

    def tearDown(self) -> None:
        outside = self.root.parent / f"outside-{self.root.name}.json"
        try:
            outside.unlink()
        except OSError:
            pass
        self.directory.cleanup()

    def test_write_read_round_trip(self) -> None:
        written = si.write_index(self.index, "series.json", self.root)
        self.assertEqual(Path(written.value), self.root / "series.json")
        loaded = si.read_index("series.json", self.root)
        self.assertEqual(canonical(loaded.value), canonical(self.index.value))
        self.assertEqual(written.totals["bytes"], (self.root / "series.json").stat().st_size)
        leftovers = list(self.root.glob(".series-index-*.tmp"))
        self.assertEqual(leftovers, [])

    def test_nested_path_inside_directory_is_allowed(self) -> None:
        si.write_index(self.index, "nested/series.json", self.root)
        loaded = si.read_index("nested/series.json", self.root)
        self.assertEqual(canonical(loaded.value), canonical(self.index.value))

    def test_write_uses_atomic_replace(self) -> None:
        target = self.root / "series.json"
        target.write_text("old", encoding="utf-8")
        with patch("garbage_intel.series_index.os.replace", wraps=os.replace) as spy:
            si.write_index(self.index, "series.json", self.root)
        spy.assert_called_once()
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), self.index.value)

    def test_write_refuses_paths_outside_directory(self) -> None:
        outside = self.root.parent / f"outside-{self.root.name}.json"
        with self.assertRaises(ValidationError):
            si.write_index(self.index, outside, self.root)
        with self.assertRaises(ValidationError):
            si.write_index(self.index, "../escaped.json", self.root)
        self.assertFalse(outside.exists())

    def test_read_refuses_paths_outside_directory(self) -> None:
        with self.assertRaises(ValidationError):
            si.read_index("../series.json", self.root)

    def test_write_refuses_symlink_escape(self) -> None:
        outside = self.root.parent / f"outside-{self.root.name}.json"
        outside.write_text("{}", encoding="utf-8")
        link = self.root / "linked.json"
        link.symlink_to(outside)
        with self.assertRaises(ValidationError):
            si.write_index(self.index, link, self.root)
        with self.assertRaises(ValidationError):
            si.read_index(link, self.root)

    def test_read_rejects_oversized_file(self) -> None:
        target = self.root / "huge.json"
        with target.open("wb") as handle:
            handle.truncate(MAX_INDEX_BYTES + 1)
        with self.assertRaises(ValidationError):
            si.read_index("huge.json", self.root)

    def test_read_rejects_malformed_documents(self) -> None:
        for name, payload in (
            ("broken.json", "{not json"),
            ("wrong.json", json.dumps({"schema": "other", "series": [], "totals": {}})),
            ("missing.json", json.dumps({"schema": si.INDEX_SCHEMA})),
            ("duplicate.json", json.dumps(self._duplicate_ids())),
        ):
            with self.subTest(name=name):
                (self.root / name).write_text(payload, encoding="utf-8")
                with self.assertRaises(ValidationError):
                    si.read_index(name, self.root)

    def test_read_rejects_missing_file(self) -> None:
        with self.assertRaises(ValidationError):
            si.read_index("absent.json", self.root)

    def test_internal_symlink_is_rejected_by_read(self) -> None:
        si.write_index(self.index, "real.json", self.root)
        (self.root / "link.json").symlink_to(self.root / "real.json")
        with self.assertRaises(ValidationError):
            si.read_index("link.json", self.root)

    def test_path_with_null_byte_raises_validation_error(self) -> None:
        with self.assertRaises(ValidationError):
            si.write_index(self.index, "bad\0name.json", self.root)

    def test_read_rejects_invalid_or_reversed_timestamps(self) -> None:
        base = si.build_series_index([{"message": "x"}]).value
        for value in ("garbage", "", "2026-99-99T00:00:00Z"):
            document = copy.deepcopy(base)
            document["series"][0]["first_seen"] = value
            document["series"][0]["last_seen"] = "2026-01-02T00:00:00.000000Z"
            (self.root / "bad.json").write_text(json.dumps(document), encoding="utf-8")
            with self.subTest(value=value), self.assertRaises(ValidationError):
                si.read_index("bad.json", self.root)
        document = copy.deepcopy(base)
        document["series"][0]["first_seen"] = "2026-01-03T00:00:00.000000Z"
        document["series"][0]["last_seen"] = "2026-01-02T00:00:00.000000Z"
        (self.root / "reversed.json").write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaises(ValidationError):
            si.read_index("reversed.json", self.root)

    def test_read_accepts_equal_instants_in_different_iso_forms(self) -> None:
        document = si.build_series_index([{"message": "x"}]).value
        document["series"][0]["first_seen"] = "2026-01-02T00:00:00.000000Z"
        document["series"][0]["last_seen"] = "2026-01-02T00:00:00+00:00"
        (self.root / "forms.json").write_text(json.dumps(document), encoding="utf-8")
        self.assertTrue(si.read_index("forms.json", self.root).valid)

    @staticmethod
    def _duplicate_ids() -> dict[str, object]:
        document = copy.deepcopy(si.build_series_index([{"message": "x"}]).value)
        document["series"].append(copy.deepcopy(document["series"][0]))
        return document


if __name__ == "__main__":
    unittest.main()
