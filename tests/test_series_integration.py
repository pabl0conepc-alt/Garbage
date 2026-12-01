"""Cross-module integration and negative matrix for the offline series domain (T013).

The nine open capabilities are composed here in one end-to-end flow over
synthetic, in-memory events: inventory, index round-trip, validation, seal and
verify, classify, explain, export, report and watch (baseline/change and
catch-up cadence).  The same records are supplied as a list, a wrapper, JSON
text and UTF-8 bytes where a module accepts those shapes, so the composition is
exercised through the documented boundaries rather than through private state.

The negative matrix fails closed for: a tampered seal, a malformed or oversized
sidecar index, unknown fields at the source/report/export/annotation boundaries
(and at the HTTP boundary once those routes are integrated), oversized event
input, a disabled analytics module, an attempted provenance/identity fusion and
any use of a socket.  No network, subprocess or execution of input is involved.
The only file writes happen inside ``tempfile.TemporaryDirectory`` instances.

The HTTP-boundary negative is active now that P11 (``/api/series/*``) is
integrated: :meth:`NegativeTests.test_api_unknown_fields_and_disabled_module_fail_closed`
checks the registered route table (not source text) and fails hard if any of
the nine read-only handlers is missing. The equivalent unknown-field gates at
the module boundaries stay active in
:meth:`NegativeTests.test_unknown_fields_fail_closed`.
"""

from __future__ import annotations

import copy
import json
import re
import socket
import os
import tempfile
import unittest
import urllib.request
from pathlib import Path

from garbage_intel import (
    series_catalog,
    series_classifier,
    series_common,
    series_explain,
    series_export,
    series_index,
    series_integrity,
    series_report,
    series_validation,
    series_watch,
)
from garbage_intel.errors import ModuleDisabledError
from garbage_intel.series_common import SeriesLimitError, ValidationError

# macOS: the temp dir is /var/..., a symlink to /private/var/...; the
# modules return resolved paths, so create temp dirs under the resolved base.
tempfile.tempdir = os.path.realpath(tempfile.gettempdir())


_MODULES = (
    series_common,
    series_catalog,
    series_index,
    series_validation,
    series_integrity,
    series_classifier,
    series_explain,
    series_export,
    series_report,
    series_watch,
)


# ---------------------------------------------------------------------------
# synthetic fixtures (no files, no network, no execution of input)
# ---------------------------------------------------------------------------


def _event(index: int, *, hour: int | None = None, source: str = "sensor-a",
           raw: str | None = None) -> dict[str, object]:
    """Return one allowlisted telemetry event with a declared UTC timestamp."""

    slot = index // 2 if hour is None else hour
    return {
        "event_id": f"event-{index:03d}",
        "timestamp": f"2026-01-01T{slot % 24:02d}:00:00Z",
        "source": source,
        "kind": "observation",
        "raw": f"sample={index}" if raw is None else raw,
        "provenance": {"system": source},
    }


def _events(count: int = 8) -> list[dict[str, object]]:
    """Return a flat series spread over ``count // 2`` hourly buckets."""

    return [_event(index) for index in range(count)]


class _NetworkGuard:
    """Fail immediately on any socket use, restoring the originals on exit."""

    def __enter__(self) -> "_NetworkGuard":
        self._originals = {
            "socket": socket.socket,
            "create_connection": socket.create_connection,
            "getaddrinfo": socket.getaddrinfo,
            "urlopen": urllib.request.urlopen,
        }

        def blocked(*args, **kwargs):
            raise AssertionError("network use is forbidden in series integration tests")

        socket.socket = blocked  # type: ignore[assignment]
        socket.create_connection = blocked  # type: ignore[assignment]
        socket.getaddrinfo = blocked  # type: ignore[assignment]
        urllib.request.urlopen = blocked  # type: ignore[assignment]
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        socket.socket = self._originals["socket"]  # type: ignore[assignment]
        socket.create_connection = self._originals["create_connection"]  # type: ignore[assignment]
        socket.getaddrinfo = self._originals["getaddrinfo"]  # type: ignore[assignment]
        urllib.request.urlopen = self._originals["urlopen"]  # type: ignore[assignment]
        return False


_SERIES_API_HANDLERS = (
    "inventory", "validate", "classify", "explain", "export",
    "report", "integrity", "index", "watch",
)


def _registered_series_api_handlers() -> set[str]:
    """Handler names actually registered under ``/api/series/*`` in ``api.ROUTES``.

    Reading the live route table (instead of grepping ``api.py`` source text)
    avoids a source-layout-dependent skip and keeps the HTTP negative from
    silently disappearing when routes are moved or reformatted.
    """

    from garbage_intel import api

    return {
        name
        for method, pattern, name, limit in api.ROUTES
        if pattern.pattern.startswith("^/api/series/")
    }


# ---------------------------------------------------------------------------
# end-to-end composition
# ---------------------------------------------------------------------------


class EndToEndTests(unittest.TestCase):
    def _flow(self) -> None:
        events = _events()
        original = copy.deepcopy(events)

        # 1. shared primitives: one canonical form for every documented input.
        coerced = series_common.coerce_events(events)
        self.assertEqual(coerced, series_common.coerce_events({"events": events}))
        self.assertEqual(coerced, series_common.coerce_events(json.dumps(events)))
        self.assertEqual(coerced, series_common.coerce_events(json.dumps(events).encode("utf-8")))
        canonical = series_common.canonical_events(events)
        self.assertEqual(canonical, series_common.canonical_events(list(reversed(events))))
        self.assertEqual(
            series_common.series_id(events),
            series_common.series_id(list(reversed(events))),
        )
        self.assertEqual(events, original)  # coercion never mutates caller input

        # 2. inventory: stable, deduplicated, provenance kept separate.
        inventory = series_catalog.inventory_series(events)
        self.assertTrue(inventory.valid, inventory["issues"])
        self.assertEqual(inventory["totals"]["events"], len(events))
        self.assertEqual(inventory["totals"]["undated_events"], 0)
        self.assertEqual(len(inventory["series"]), 1)
        self.assertEqual(
            inventory.as_dict(),
            series_catalog.inventory_series(list(reversed(events))).as_dict(),
        )
        self.assertEqual(inventory.as_dict(), json.loads(json.dumps(inventory)))

        # 3. index: deterministic round-trip through an explicit sidecar path.
        with tempfile.TemporaryDirectory() as tmp:
            built = series_index.build_series_index(events)
            self.assertTrue(built.valid, built.issues)
            document = built.value
            rebuilt = series_index.build_series_index(list(reversed(events)))
            self.assertEqual(
                json.dumps(document, sort_keys=True),
                json.dumps(rebuilt.value, sort_keys=True),
            )
            written = series_index.write_index(built, "series-index.json", tmp)
            self.assertEqual(Path(written.value).name, "series-index.json")
            self.assertTrue(Path(written.value).is_relative_to(tmp))
            read_back = series_index.read_index(written.value, tmp)
            self.assertEqual(
                json.dumps(read_back.value, sort_keys=True),
                json.dumps(document, sort_keys=True),
            )
            # There are eight distinct index series here, so limit=3 must actually
            # truncate rather than merely stay under the cap.
            queried = series_index.query_series_index(built, limit=3)
            self.assertEqual(len(document["series"]), 8)
            self.assertEqual(len(queried.value), 3)
            self.assertEqual(queried.totals["matched"], 8)
            self.assertEqual(queried.totals["returned"], 3)
            ids = [row["series_id"] for row in queried.value]
            self.assertEqual(ids, sorted(ids))
            systems = sorted({name for row in document["series"] for name in row["provenance"]})
            self.assertTrue(systems)
            self.assertTrue(series_index.query_series_index(built, provenance=systems[0]).value)
            self.assertTrue(document["series"])

        # 4. validation: an allowlisted synthetic series is schema-clean.
        schema = series_validation.series_schema_report(events)
        self.assertTrue(schema["valid"], schema["issues"])
        self.assertEqual(schema["reason_counts"], {})
        self.assertEqual(schema["records"]["valid"], len(events))
        self.assertEqual(series_validation.series_schema_report(events), schema)

        # 5. seal + verify: a hash chain over canonical records, no signature.
        seal = series_integrity.seal_series(events)
        self.assertTrue(seal.valid, seal.issues)
        self.assertEqual(seal.count, len(events))
        self.assertTrue(seal.head.startswith("sha256:"))
        self.assertEqual(
            seal.head,
            series_integrity.series_digest(
                [{key: event[key] for key in reversed(list(event))} for event in events]
            ),
        )
        verified = series_integrity.verify_series_seal(events, seal)
        self.assertTrue(verified.valid, verified.issues)
        self.assertIsNone(verified.first_mismatch_index)
        notes = " ".join(verified.notes)
        self.assertIn("not a digital signature", notes)
        self.assertIn("not a trusted timestamp", notes)

        # 6. classify: deterministic rule lead with reason codes and evidence.
        classified = series_classifier.classify_series(events)
        self.assertIn(classified["classification"], series_classifier.CLASSES)
        self.assertTrue(classified["reason_codes"])
        self.assertEqual(classified["evidence"]["events"], len(events))
        self.assertEqual(classified["evidence"]["dated"], len(events))
        self.assertEqual(
            classified.as_dict(),
            series_classifier.classify_series(events).as_dict(),
        )
        self.assertEqual(
            classified["classification"],
            series_classifier.classify_series(list(reversed(events)))["classification"],
        )

        # 7. explain: sourced statements, reasons and evidence references.
        explanation = series_explain.explain_series(events)
        self.assertTrue(explanation.valid, explanation.issues)
        payload = explanation.as_dict()
        for field in ("notes", "reasons", "evidence_refs", "totals", "statements"):
            self.assertIn(field, payload)
        self.assertTrue(payload["statements"])
        for statement in payload["statements"]:
            self.assertTrue(statement["source"])
            self.assertTrue(statement["provenance"])
            self.assertIsInstance(statement["evidence_refs"], list)
        self.assertEqual(
            payload,
            series_explain.explain_series(events).as_dict(),
        )
        self.assertEqual(events, original)  # annotation/explanation path is detached

        # 8. export: deterministic JSON/CSV/Markdown, all returned to the caller.
        exported_json = series_export.export_series(events, format="json")
        self.assertIsInstance(exported_json, str)
        document_out = json.loads(exported_json)
        self.assertEqual(document_out["series_id"], series_common.series_id(events))
        self.assertIn("sensor-a", json.dumps(document_out["provenance"]))
        self.assertEqual(exported_json, series_export.export_series(events, format="json"))
        csv_text = series_export.export_series(events, format="csv")
        self.assertTrue(csv_text.startswith("series_id,"))
        markdown_text = series_export.export_series(events, format="markdown")
        self.assertTrue(markdown_text.startswith("| series_id"))

        # 9. report: all six sections plus a generated method statement.
        report = series_report.series_report_sections(events)
        self.assertEqual(report["order"], list(series_report.SECTIONS))
        self.assertEqual(set(report["sections"]), set(series_report.SECTIONS))
        self.assertIn("No network access", report["method_statement"])
        self.assertEqual(report, series_report.series_report_sections(events))
        for fmt, prefix in (("json", "{"), ("csv", "section,key,value"),
                            ("markdown", "# Series report")):
            with self.subTest(format=fmt):
                rendered = series_report.render_series_report(events, format=fmt)
                self.assertIsInstance(rendered, str)
                self.assertTrue(rendered.lstrip().startswith(prefix))

        # 10. watch: baseline, unchanged, changed and a single catch-up.
        with tempfile.TemporaryDirectory() as tmp:
            state_path = str(Path(tmp) / "series-watch.json")
            baseline = series_watch.watch_series(
                events, state_path=state_path, now="2026-01-01T00:00:00Z"
            )
            self.assertEqual(baseline["status"], "baseline")
            self.assertEqual(baseline["reason_codes"], ["BASELINE_RECORDED"])
            unchanged = series_watch.watch_series(
                events, state_path=state_path, now="2026-01-01T01:00:00Z"
            )
            self.assertEqual(unchanged["status"], "unchanged")
            self.assertEqual(unchanged["reason_codes"], ["NO_CHANGE_OBSERVED"])
            changed = series_watch.watch_series(
                _events(12), state_path=state_path, now="2026-01-01T02:00:00Z"
            )
            self.assertEqual(changed["status"], "changed")
            self.assertTrue(changed["added"] or changed["removed"])
            self.assertEqual(changed["reason_codes"], ["SERIES_CHANGED"])
            due = series_watch.due_series_watches(
                state_path, now="2026-01-01T06:00:00Z", interval_minutes=60
            )
            self.assertEqual(due["due_count"], 1)
            self.assertEqual(due["due"][0]["status"], "catch-up")
            again = series_watch.due_series_watches(
                state_path, now="2026-01-01T06:00:00Z", interval_minutes=60
            )
            self.assertEqual(again["due_count"], 0)  # never a burst

    def test_end_to_end_flow(self) -> None:
        self._flow()

    def test_every_file_write_is_inside_a_temporary_directory(self) -> None:
        events = _events()
        with tempfile.TemporaryDirectory() as container:
            # A sibling directory makes an escaping write observable; a bare
            # rglob over the workspace itself is tautologically contained and
            # would pass even if a write landed in the process CWD.
            root = Path(container)
            tmp = root / "workspace"
            tmp.mkdir()
            outside = root / "outside"
            outside.mkdir()

            index_path = tmp / "nested" / "index.json"
            written = series_index.write_index(
                series_index.build_series_index(events), str(index_path), str(tmp)
            )
            watch_path = tmp / "watch.json"
            series_watch.watch_series(
                events,
                state_path=str(watch_path),
                base_dir=str(tmp),
                now="2026-01-01T00:00:00Z",
            )

            self.assertEqual(Path(written.value), index_path)
            self.assertTrue(index_path.is_file())
            self.assertTrue(watch_path.is_file())
            self.assertEqual(
                sorted(path.relative_to(tmp).as_posix() for path in tmp.rglob("*.json")),
                ["nested/index.json", "watch.json"],
            )
            self.assertEqual(list(outside.rglob("*")), [])
            self.assertEqual([path for path in root.iterdir() if path.is_file()], [])


# ---------------------------------------------------------------------------
# negative matrix
# ---------------------------------------------------------------------------


class NegativeTests(unittest.TestCase):
    def test_tampered_seal_fails_closed(self) -> None:
        events = _events()
        seal = series_integrity.seal_series(events)

        edited = copy.deepcopy(events)
        edited[0]["raw"] = "tampered payload"
        verified = series_integrity.verify_series_seal(edited, seal)
        self.assertFalse(verified.valid)
        self.assertEqual(verified.first_mismatch_index, 0)
        self.assertTrue(any("CHAIN_MISMATCH" in issue for issue in verified.issues))
        self.assertIsNotNone(verified.as_dict()["first_mismatch_index"])

        reordered = list(reversed(events))
        reordered_result = series_integrity.verify_series_seal(reordered, seal)
        self.assertFalse(reordered_result.valid)
        self.assertEqual(reordered_result.first_mismatch_index, 0)

        deleted = copy.deepcopy(events[:-1])
        deleted_result = series_integrity.verify_series_seal(deleted, seal)
        self.assertFalse(deleted_result.valid)
        self.assertEqual(deleted_result.first_mismatch_index, len(events) - 1)

        declared_bad = series_integrity.verify_series_seal(
            events, seal, declared_digest="sha256:" + "0" * 64
        )
        self.assertFalse(declared_bad.valid)
        self.assertTrue(any("HEAD_MISMATCH" in issue for issue in declared_bad.issues))
        # The records themselves are intact: only the declared head is wrong.
        self.assertIsNone(declared_bad.first_mismatch_index)

    def test_malformed_and_oversized_index_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValidationError):
                series_index.read_index(str(bad), tmp)

            wrong_schema = Path(tmp) / "wrong.json"
            wrong_schema.write_text('{"schema":"other","series":[],"totals":{}}', encoding="utf-8")
            with self.assertRaises(ValidationError):
                series_index.read_index(str(wrong_schema), tmp)

            huge = Path(tmp) / "huge.json"
            with huge.open("wb") as handle:
                handle.truncate(series_common.MAX_INDEX_BYTES + 1)
            with self.assertRaises(SeriesLimitError) as caught:
                series_index.read_index(str(huge), tmp)
            self.assertEqual(caught.exception.kind, "index_bytes")
            self.assertEqual(caught.exception.value, series_common.MAX_INDEX_BYTES + 1)
            self.assertEqual(caught.exception.limit, series_common.MAX_INDEX_BYTES)

            index = series_index.build_series_index(_events())
            with self.assertRaises(ValidationError):
                series_index.write_index(index, str(Path(tmp).parent / "outside.json"), tmp)

        with self.assertRaises(ValidationError):
            series_index.query_series_index(series_index.build_series_index(_events()), limit=0)

    def test_oversized_events_fail_closed(self) -> None:
        oversized = [_event(index) for index in range(series_common.MAX_EVENTS + 1)]
        reported = series_common.validate_events(oversized)
        self.assertTrue(reported.totals["truncated"])
        self.assertEqual(reported.totals["events"], series_common.MAX_EVENTS)
        self.assertEqual(reported.totals["truncated_events"], 1)
        self.assertEqual(len(series_common.coerce_events(oversized)), series_common.MAX_EVENTS)
        inventory = series_catalog.inventory_series(oversized)
        self.assertTrue(inventory["totals"]["truncated"])
        self.assertEqual(inventory["totals"]["events"], series_common.MAX_EVENTS)
        with self.assertRaises(SeriesLimitError) as caught:
            series_common.bounds_check(events=series_common.MAX_EVENTS + 1)
        self.assertEqual(caught.exception.kind, "events")
        self.assertEqual(caught.exception.value, series_common.MAX_EVENTS + 1)
        with self.assertRaises(SeriesLimitError) as series_caught:
            series_common.check_limits(series=series_common.MAX_SERIES + 1)
        self.assertEqual(series_caught.exception.kind, "series")
        self.assertEqual(series_caught.exception.value, series_common.MAX_SERIES + 1)
        with self.assertRaisesRegex(TypeError, "source must be a list"):
            series_common.coerce_events(123)

    def test_unknown_fields_fail_closed(self) -> None:
        bad_event = _event(0)
        bad_event["future_api_field"] = "value"
        schema = series_validation.series_schema_report([bad_event])
        self.assertFalse(schema["valid"])
        self.assertIn("unknown_field", schema["reason_counts"])

        with self.assertRaisesRegex(ValidationError, "unknown_section"):
            series_report.series_report_sections(_events(), sections="inventory,unknown_section")
        with self.assertRaisesRegex(ValidationError, "xml"):
            series_report.render_series_report(_events(), format="xml")
        with self.assertRaisesRegex(ValidationError, "xml"):
            series_export.export_series(_events(), format="xml")
        with self.assertRaisesRegex(ValidationError, "not-a-known-category"):
            series_explain.explain_series(
                _events(),
                annotations={"category": "not-a-known-category", "reason": "x",
                             "evidence_ref": "ref-1"},
            )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValidationError, "must stay inside"):
                series_watch.watch_series(
                    _events(),
                    state_path=str(Path(tmp).parent / "outside.json"),
                    base_dir=tmp,
                )

    def test_api_unknown_fields_and_disabled_module_fail_closed(self) -> None:
        """Re-check the gates at the HTTP boundary, now that P11 is integrated."""

        from garbage_intel import api
        from garbage_intel.errors import ValidationError as AppValidationError

        # Assert route registration against the live table: no silent skip and
        # no coupling to how ``api.py`` happens to be laid out on disk.
        self.assertEqual(
            _registered_series_api_handlers(),
            {f"api_series_{name}" for name in _SERIES_API_HANDLERS},
        )

        with self.assertRaisesRegex(AppValidationError, "future_api_field"):
            api._reject_unknown_fields(
                {"events": [], "future_api_field": "value"}, {"events"}
            )

        class Probe:
            def __init__(self, disabled: bool = False):
                self.disabled = disabled
                self.modules: list[str] = []

            def _module(self, module_id: str) -> None:
                self.modules.append(module_id)
                if self.disabled:
                    raise ModuleDisabledError(module_id)

            def _json(self, status, payload) -> None:  # pragma: no cover
                raise AssertionError("a rejected payload must not be served")

        for name in _SERIES_API_HANDLERS:
            with self.subTest(route=name):
                handler = getattr(api.RequestHandler, f"api_series_{name}")
                disabled_probe = Probe(disabled=True)
                with self.assertRaises(ModuleDisabledError):
                    handler(disabled_probe, None, {}, {"events": _events()})
                self.assertEqual(disabled_probe.modules, ["analytics"])
                unknown_probe = Probe()
                with self.assertRaisesRegex(AppValidationError, "future_api_field"):
                    handler(unknown_probe, None, {}, {"future_api_field": "value"})
                self.assertEqual(unknown_probe.modules, ["analytics"])

        # Nested fields are gated too, not just the top-level payload.
        nested_probe = Probe()
        with self.assertRaisesRegex(AppValidationError, "future_schema_field"):
            api.RequestHandler.api_series_validate(
                nested_probe, None, {},
                {"events": _events(), "schema": {"future_schema_field": []}},
            )
        self.assertEqual(nested_probe.modules, ["analytics"])

    def test_disabled_module_fails_closed(self) -> None:
        from garbage_intel import db
        from garbage_intel import workspace

        with tempfile.TemporaryDirectory() as tmp:
            database = str(Path(tmp) / "series.sqlite3")
            db.initialize(database)
            workspace.set_module_state(database, "analytics", "disabled")
            with db._connection(database) as connection:
                self.assertFalse(db.module_enabled(connection, "analytics"))
                with self.assertRaises(ModuleDisabledError):
                    db.require_module(connection, "analytics")

    def test_provenance_fusion_is_not_performed(self) -> None:
        left = _event(0, source="sensor-left", raw="shared identity marker")
        right = _event(1, source="sensor-right", raw="shared identity marker")
        for event in (left, right):
            event["author"] = "Alice Example"
            event["username"] = "alice"
            event["email"] = "alice@example.test"
        supplied = [left, right]
        original = copy.deepcopy(supplied)

        inventory = series_catalog.inventory_series(supplied)
        self.assertGreaterEqual(inventory["totals"]["provenance_systems"], 2)
        inventory_text = json.dumps(inventory.as_dict(), ensure_ascii=False)
        for leak in ("Alice Example", "alice", "alice@example.test"):
            self.assertNotIn(leak, inventory_text)

        explanation = series_explain.explain_series(supplied).as_dict()
        explanation_text = json.dumps(explanation, ensure_ascii=False)
        for leak in ("Alice Example", "alice", "alice@example.test"):
            self.assertNotIn(leak, explanation_text)
        for phrase in ("caused by", "triggered by", "proves that"):
            self.assertNotIn(phrase, explanation_text.lower())

        exported = series_export.export_series(supplied, format="json")
        self.assertNotIn("Alice Example", exported)
        self.assertNotIn("alice@example.test", exported)
        self.assertNotIn("author", exported)
        self.assertNotIn("username", exported)

        report = series_report.render_series_report(supplied, format="json")
        self.assertNotIn("Alice Example", report)
        self.assertNotIn("alice", report)
        self.assertNotIn("alice@example.test", report)
        self.assertEqual(supplied, original)  # fusion attempt never mutates input

    def test_socket_guard_fails_on_any_network_use(self) -> None:
        pattern = re.compile(
            r"^\s*(?:import|from)\s+(?:socket|subprocess|urllib|requests|http\.client)\b",
            re.MULTILINE,
        )
        for module in _MODULES:
            text = Path(module.__file__).read_text(encoding="utf-8")
            with self.subTest(module=module.__name__):
                self.assertIsNone(pattern.search(text))
                for forbidden in ("eval(", "exec(", "os.system(", "Popen("):
                    self.assertNotIn(forbidden, text)

        with _NetworkGuard():
            # Canary: prove the guard is actually armed during the flow, so a
            # broken patch cannot turn this into a silent false positive.
            with self.assertRaises(AssertionError):
                socket.socket()
            with self.assertRaises(AssertionError):
                urllib.request.urlopen("http://example.test")

            EndToEndTests("test_end_to_end_flow").test_end_to_end_flow()
            EndToEndTests(
                "test_every_file_write_is_inside_a_temporary_directory"
            ).test_every_file_write_is_inside_a_temporary_directory()


if __name__ == "__main__":
    unittest.main()
