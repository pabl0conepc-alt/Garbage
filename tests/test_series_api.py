"""Tests for the additive read-only series HTTP surface (ETAPA 003/T011).

Every request is loopback-only and every payload is in-memory analyst data: no
real repository, scheduler, network call or case mutation is involved. The
nine routes are checked for a strict field allow-list, the analytics module
guard, the ordinary body cap and the standard error-code envelope.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from garbage_intel import api, db
from garbage_intel.series_common import SeriesLimitError
from garbage_intel.store import initialize
from garbage_intel.workspace import set_module_state

SERIES_ROUTES = (
    "/api/series/inventory",
    "/api/series/validate",
    "/api/series/classify",
    "/api/series/explain",
    "/api/series/export",
    "/api/series/report",
    "/api/series/integrity",
    "/api/series/index",
    "/api/series/watch",
)


def events(ids: tuple[int, ...] = (1, 2)) -> list[dict]:
    """Small, valid, synthetic series with no people or attribution fields."""
    return [
        {
            "timestamp": f"2026-01-01T0{hour}:00:00Z",
            "event_id": f"evt-{number}",
            "provenance": "local",
            "value": number,
        }
        for hour, number in enumerate(ids, start=1)
    ]


class SeriesApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.database = Path(cls.temp.name) / "intel.sqlite3"
        initialize(cls.database)
        cls.server = api.create_server(cls.database, port=0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_port

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        cls.temp.cleanup()

    def request(self, method: str, path: str, payload: object = None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port)
        headers = {
            "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/json",
        }
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        status = response.status
        connection.close()
        try:
            parsed = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            parsed = raw
        return status, parsed

    def post(self, path: str, payload: object):
        return self.request("POST", path, payload)

    def payloads(self) -> dict[str, dict]:
        source = events()
        return {
            "/api/series/inventory": {"source": source},
            "/api/series/validate": {"source": source},
            "/api/series/classify": {"source": source, "bucket_seconds": 3600},
            "/api/series/explain": {"source": source},
            "/api/series/export": {"source": source, "format": "json"},
            "/api/series/report": {"source": source, "sections": ["inventory"]},
            "/api/series/integrity": {"source": source},
            "/api/series/index": {"source": source},
            "/api/series/watch": {"source": source},
        }

    # -- registry, gating and read-only contract ----------------------------

    def test_routes_are_registered_once_post_only_and_capped(self):
        signatures = [(method, pattern.pattern) for method, pattern, _, _ in api.ROUTES]
        self.assertEqual(len(signatures), len(set(signatures)))
        for path in SERIES_ROUTES:
            with self.subTest(path=path):
                matches = [
                    route
                    for route in api.ROUTES
                    if route[1].pattern == f"^{path}$"
                ]
                self.assertEqual(len(matches), 1, path)
                method, pattern, handler, limit = matches[0]
                self.assertEqual(method, "POST", path)
                self.assertEqual(limit, api.MAX_BODY_BYTES, path)
                self.assertTrue(hasattr(api.RequestHandler, handler), handler)
                for other_method in ("GET", "PUT", "PATCH", "DELETE"):
                    self.assertTrue(
                        all(
                            route[0] != other_method
                            or route[1].pattern != pattern.pattern
                            for route in api.ROUTES
                        ),
                        path,
                    )

    def test_static_asset_and_schema_version_are_unchanged(self):
        self.assertIn("views-series.js", api._STATIC_FILES)
        self.assertEqual(
            api._STATIC_FILES["views-series.js"], "text/javascript; charset=utf-8"
        )
        # 21 since the OSINT Investigation migration; this surface added none.
        self.assertEqual(db.SCHEMA_VERSION, 21)
        self.assertEqual(len(db.MIGRATIONS), 21)
        status, body = self.request("GET", "/views-series.js")
        self.assertEqual(status, 200)
        self.assertIn(b"window.GARBAGE", body)

    def test_all_routes_accept_documented_fields(self):
        for path, payload in self.payloads().items():
            with self.subTest(path=path):
                status, result = self.post(path, payload)
                self.assertEqual(status, 200, result)
                self.assertIsInstance(result, dict)

    def test_all_routes_reject_unknown_fields(self):
        for path, payload in self.payloads().items():
            with self.subTest(path=path):
                bad = dict(payload)
                bad["unexpected"] = 1
                status, result = self.post(path, bad)
                self.assertEqual(status, 400, result)
                self.assertEqual(result["code"], "VALIDATION_ERROR")
                self.assertIn("unsupported", result["error"])

    def test_events_field_and_source_alias_are_exclusive(self):
        source = events()
        for payload in (
            {"source": source, "events": source},
            {},
            {"source": 42},
            {"events": {"not_events": source}},
        ):
            with self.subTest(payload=sorted(payload)):
                status, result = self.post("/api/series/inventory", payload)
                self.assertEqual(status, 400, result)
                self.assertEqual(result["code"], "VALIDATION_ERROR")
        status, result = self.post("/api/series/inventory", {"events": source})
        self.assertEqual(status, 200, result)
        self.assertTrue(result["valid"])

    def test_disabled_module_uses_the_existing_error_path(self):
        set_module_state(self.database, "analytics", "disabled")
        try:
            for path in SERIES_ROUTES:
                with self.subTest(path=path):
                    status, result = self.post(path, {"source": events()})
                    self.assertEqual(status, 409, result)
                    self.assertEqual(result["code"], "MODULE_DISABLED")
                    self.assertIn("analytics", result["error"])
        finally:
            set_module_state(self.database, "analytics", "enabled")

    def test_routes_do_not_mutate_workspace_state(self):
        before = api.list_activities(self.database)["total"]
        for path, payload in self.payloads().items():
            status, result = self.post(path, payload)
            self.assertEqual(status, 200, result)
        self.assertEqual(api.list_activities(self.database)["total"], before)
        self.assertEqual(db.SCHEMA_VERSION, 21)

    def test_watch_route_does_not_write_a_state_file(self):
        before = sorted(p.name for p in Path(self.temp.name).iterdir())
        for payload in self.payloads().values():
            self.post("/api/series/watch", payload)
        self.assertEqual(sorted(p.name for p in Path(self.temp.name).iterdir()), before)

    def _declared_oversize(self, path: str):
        # Declare the size instead of sending 1 MiB: the server refuses on
        # Content-Length alone and may close the socket before reading, so a
        # real oversized body raised BrokenPipeError/ConnectionResetError at
        # random on CI.
        connection = http.client.HTTPConnection("127.0.0.1", self.port)
        connection.putrequest("POST", path)
        connection.putheader("Origin", f"http://127.0.0.1:{self.port}")
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", str(api.MAX_BODY_BYTES + 16))
        connection.endheaders()
        response = connection.getresponse()
        status, raw = response.status, response.read()
        connection.close()
        return status, json.loads(raw)

    def test_body_cap_is_the_existing_one(self):
        status, result = self._declared_oversize("/api/series/inventory")
        self.assertEqual(status, 413)
        self.assertEqual(result["code"], "PAYLOAD_TOO_LARGE")

    def test_series_limit_error_is_normalised_to_payload_too_large(self):
        with mock.patch.object(
            api, "inventory_series", side_effect=SeriesLimitError("events", 20001, 20000)
        ):
            status, result = self.post("/api/series/inventory", {"source": events()})
        self.assertEqual(status, 413, result)
        self.assertEqual(result["code"], "PAYLOAD_TOO_LARGE")
        self.assertIn("events limit exceeded", result["error"])

    def test_series_validation_error_is_normalised_to_validation_error(self):
        with mock.patch.object(
            api,
            "classify_series",
            side_effect=api.SeriesValidationError("bucket_seconds must be positive"),
        ):
            status, result = self.post("/api/series/classify", {"source": events()})
        self.assertEqual(status, 400, result)
        self.assertEqual(result["code"], "VALIDATION_ERROR")
        self.assertIn("bucket_seconds", result["error"])

    # -- individual verbs ----------------------------------------------------

    def test_inventory_is_stable_across_input_order(self):
        first = events((1, 2))
        reversed_source = list(reversed(first))
        _, left = self.post("/api/series/inventory", {"source": first})
        _, right = self.post("/api/series/inventory", {"source": reversed_source})
        self.assertEqual(
            [item["series_id"] for item in left["series"]],
            [item["series_id"] for item in right["series"]],
        )
        self.assertEqual(left["totals"], right["totals"])

    def test_validate_reports_reason_codes_and_allow_lists_schema(self):
        source = events()
        source[0]["not_documented"] = "x"
        status, result = self.post("/api/series/validate", {"source": source})
        self.assertEqual(status, 200, result)
        self.assertFalse(result["valid"])
        self.assertTrue(any("unknown_field" in issue for issue in result["issues"]))
        status, result = self.post(
            "/api/series/validate",
            {"source": events(), "schema": {"unexpected": ["timestamp"]}},
        )
        self.assertEqual(status, 400, result)
        self.assertIn("series schema fields", result["error"])

    def test_classify_accepts_documented_bounds_only(self):
        status, result = self.post(
            "/api/series/classify",
            {
                "source": events((1, 2, 3, 4, 5)),
                "bucket_seconds": 60,
                "window": 2,
                "threshold": 1.5,
                "min_samples": 4,
            },
        )
        self.assertEqual(status, 200, result)
        self.assertIn("classification", json.dumps(result))
        for bad in ({"bucket_seconds": 0}, {"window": "3"}, {"strict": True}):
            with self.subTest(bad=bad):
                payload = dict({"source": events()}, **bad)
                status, result = self.post("/api/series/classify", payload)
                self.assertEqual(status, 400, result)
                self.assertEqual(result["code"], "VALIDATION_ERROR")

    def test_explain_returns_sourced_statements(self):
        status, result = self.post(
            "/api/series/explain",
            {
                "source": events(),
                "provenance": "local-session",
                "max_statements": 5,
            },
        )
        self.assertEqual(status, 200, result)
        self.assertIn("notes", result)
        self.assertIn("statements", result)
        self.assertTrue(result["notes"])
        status, result = self.post(
            "/api/series/explain",
            {"source": events(), "annotations": [{"category": "not-a-category"}]},
        )
        self.assertEqual(status, 400, result)

    def test_export_formats_and_formula_safety(self):
        for fmt in ("json", "csv", "markdown"):
            with self.subTest(fmt=fmt):
                status, result = self.post(
                    "/api/series/export", {"source": events(), "format": fmt}
                )
                self.assertEqual(status, 200, result)
                self.assertEqual(result["format"], fmt)
                self.assertIsInstance(result["content"], str)
        status, result = self.post(
            "/api/series/export", {"source": events(), "format": "pdf"}
        )
        self.assertEqual(status, 400, result)
        source = events()
        source[0]["message"] = "=SUM(A1:A2)"
        _, result = self.post(
            "/api/series/export", {"source": source, "format": "csv"}
        )
        self.assertNotIn(",=SUM", result["content"])

    def test_report_selects_sections_and_rejects_unknown_sections(self):
        status, result = self.post(
            "/api/series/report",
            {"source": events(), "sections": ["inventory", "integrity"]},
        )
        self.assertEqual(status, 200, result)
        self.assertEqual(result["report"]["order"], ["inventory", "integrity"])
        self.assertIn("method_statement", result["report"])
        status, result = self.post(
            "/api/series/report", {"source": events(), "sections": ["unknown"]}
        )
        self.assertEqual(status, 400, result)

    def test_integrity_seal_verify_and_tamper(self):
        source = events()
        _, seal = self.post("/api/series/integrity", {"source": source})
        self.assertTrue(seal["valid"])
        digest = seal.get("head") or seal.get("digest")
        self.assertTrue(digest)
        status, result = self.post(
            "/api/series/integrity",
            {"source": source, "seal": seal, "mode": "verify"},
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["valid"])
        tampered = events()
        tampered[0]["value"] = 999
        status, result = self.post(
            "/api/series/integrity",
            {"source": tampered, "seal": seal, "mode": "verify"},
        )
        self.assertEqual(status, 200, result)
        self.assertFalse(result["valid"])
        status, result = self.post(
            "/api/series/integrity", {"source": source, "mode": "digest"}
        )
        self.assertEqual(status, 200, result)
        self.assertIn("digest", result)

    def test_integrity_verify_rejects_malformed_seal_with_validation_error(self):
        # The core reader raises TypeError for anything that is neither a
        # digest string nor a mapping; the HTTP boundary must answer instead of
        # dropping the connection without a response.
        for bad_seal in ([1, 2, 3], 42, None, True, 3.5):
            with self.subTest(seal=bad_seal):
                status, result = self.post(
                    "/api/series/integrity",
                    {"source": events(), "seal": bad_seal, "mode": "verify"},
                )
                self.assertEqual(status, 400, result)
                self.assertEqual(result["code"], "VALIDATION_ERROR")
                self.assertIn("seal", result["error"])

    def test_integrity_verify_accepts_declared_digest_without_seal(self):
        source = events()
        _, seal = self.post("/api/series/integrity", {"source": source})
        digest = seal.get("head") or seal.get("digest")
        self.assertTrue(digest)
        # A declared digest alone is a documented verify mode: it must produce
        # a normal report, not crash on a missing seal object.
        status, result = self.post(
            "/api/series/integrity",
            {"source": source, "mode": "verify", "declared_digest": digest},
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["valid"])
        status, result = self.post(
            "/api/series/integrity",
            {
                "source": source,
                "mode": "verify",
                "declared_digest": "sha256:" + "0" * 64,
            },
        )
        self.assertEqual(status, 200, result)
        self.assertFalse(result["valid"])
        self.assertTrue(
            any("HEAD_MISMATCH" in json.dumps(issue) for issue in result["issues"])
        )
        # A bare digest string is still a valid seal declaration.
        status, result = self.post(
            "/api/series/integrity",
            {"source": source, "mode": "verify", "seal": digest},
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["valid"])

    def test_index_builds_and_queries_in_memory(self):
        status, result = self.post("/api/series/index", {"source": events()})
        self.assertEqual(status, 200, result)
        self.assertIn("index", result)
        self.assertNotIn("query", result)
        status, result = self.post(
            "/api/series/index",
            {"source": events(), "query": {"provenance": "local", "limit": 5}},
        )
        self.assertEqual(status, 200, result)
        self.assertIn("query", result)
        status, result = self.post(
            "/api/series/index", {"source": events(), "query": {"path": "/tmp/x"}}
        )
        self.assertEqual(status, 400, result)
        self.assertIn("series index query fields", result["error"])

    def test_watch_baseline_unchanged_and_changed(self):
        source = events()
        _, baseline = self.post("/api/series/watch", {"source": source})
        self.assertEqual(baseline["status"], "baseline")
        state = {"series": baseline["current"], "head": baseline["head"]}
        _, unchanged = self.post(
            "/api/series/watch", {"source": source, "state": state}
        )
        self.assertEqual(unchanged["status"], "unchanged")
        _, changed = self.post(
            "/api/series/watch", {"source": events((1, 2, 3)), "state": state}
        )
        self.assertEqual(changed["status"], "changed")
        self.assertTrue(changed["added"] or changed["removed"])
        _, from_baseline = self.post(
            "/api/series/watch",
            {"source": events((1, 2, 3)), "baseline": source},
        )
        self.assertEqual(from_baseline["status"], "changed")
        self.assertTrue(from_baseline["added"])
        status, result = self.post(
            "/api/series/watch", {"source": source, "state": {"state_path": "/tmp/x"}}
        )
        self.assertEqual(status, 400, result)
        self.assertNotIn("/tmp/x", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
