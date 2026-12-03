"""Tests for the additive read-only CTI bundle HTTP surface (ETAPA 004/T007).

Every request is loopback-only and every bundle is in-memory data: no source
path is opened, no subprocess/network is used and no workspace or schema state
is written. The six offline core modules are authored in parallel with this
wiring, so each test installs small in-memory stand-ins for them and asserts
the HTTP boundary contract (fields, codes, gating, read-only behaviour).
"""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import api, db
from garbage_intel.store import initialize
from garbage_intel.workspace import set_module_state

CTI_ROUTES = (
    "/api/cti-bundle/inventory",
    "/api/cti-bundle/validate",
    "/api/cti-bundle/compare",
    "/api/cti-bundle/integrity",
    "/api/cti-bundle/explain",
    "/api/cti-bundle/export",
    "/api/cti-bundle/report",
    "/api/cti-bundle/index",
    "/api/cti-bundle/track",
)


class ValidationError(Exception):
    """Stand-in for the core CTI validation error (name/code are the contract)."""

    code = "VALIDATION_ERROR"

    def __init__(self, message, *, field=None, detail=None):
        super().__init__(message)
        self.field = field
        self.detail = detail


class CtiLimitError(Exception):
    """Stand-in for the core CTI size error."""

    code = "CTI_LIMIT_EXCEEDED"

    def __init__(self, message, *, kind="objects", field=None):
        super().__init__(message)
        self.kind = kind
        self.field = field


def sample_bundle() -> dict:
    """A minimal analyst-supplied STIX-shaped bundle."""
    return {
        "type": "bundle",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--11111111-1111-4111-8111-111111111111",
                "pattern": "[ipv4-addr:value = '198.51.100.7']",
            }
        ],
    }


def stub_modules(calls: list) -> dict[str, types.ModuleType]:
    """Build the six lazy core modules used by the route handlers."""

    def record(name, result):
        def verb(value, *args, **kwargs):
            calls.append((name, value, args, kwargs))
            return result(value, *args, **kwargs)

        return verb

    model = types.ModuleType("garbage_intel.cti_bundle_model")
    model.ValidationError = ValidationError
    model.CtiLimitError = CtiLimitError
    model.coerce_bundle = record("coerce_bundle", lambda value, *a, **k: value)

    inventory = types.ModuleType("garbage_intel.cti_bundle_inventory")
    inventory.inventory_cti = record(
        "inventory_cti",
        lambda value, **k: {
            "format": "cti-inventory",
            "valid": True,
            "totals": {"objects": len(value.get("objects", []))},
        },
    )
    inventory.index_cti = record(
        "index_cti", lambda value, **k: {"format": "cti-index", "by_id": {}}
    )

    compare = types.ModuleType("garbage_intel.cti_bundle_compare")
    compare.compare_cti_bundles = record(
        "compare_cti_bundles",
        lambda before, after, **k: {
            "format": "cti-compare",
            "summary": {"verdict": "unchanged"},
        },
    )

    integrity = types.ModuleType("garbage_intel.cti_bundle_integrity")
    integrity.validate_cti = record(
        "validate_cti",
        lambda value, **k: {"format": "cti-validation", "valid": True, "issues": []},
    )
    integrity.verify_cti_integrity = record(
        "verify_cti_integrity",
        lambda value, declared_digests=None, **k: {
            "format": "cti-integrity",
            "valid": True,
            "first_mismatch": None,
        },
    )

    reporting = types.ModuleType("garbage_intel.cti_bundle_reporting")
    reporting.explain_cti = record(
        "explain_cti",
        lambda value, **k: {
            "format": "cti-explanation", "statements": [], "reason_codes": []
        },
    )
    reporting.export_cti = record(
        "export_cti",
        lambda value, format="json", **k: {
            "format": format, "content": "exported-cti"
        },
    )
    reporting.cti_report_sections = record(
        "cti_report_sections",
        lambda value, sections=None, **k: {
            "format": "cti-report", "sections": {"summary": {}}
        },
    )
    reporting.track_cti = record(
        "track_cti",
        lambda snapshots, **k: {
            "format": "cti-tracking", "checks": max(0, len(snapshots) - 1)
        },
    )

    return {
        "garbage_intel.cti_bundle_model": model,
        "garbage_intel.cti_bundle_inventory": inventory,
        "garbage_intel.cti_bundle_compare": compare,
        "garbage_intel.cti_bundle_integrity": integrity,
        "garbage_intel.cti_bundle_reporting": reporting,
    }


class CtiBundleApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.calls: list = []
        self.modules = stub_modules(self.calls)
        self.patcher = patch.dict(sys.modules, self.modules)
        self.patcher.start()
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "intel.sqlite3"
        initialize(self.database)
        self.server = api.create_server(self.database, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_port

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()
        self.patcher.stop()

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

    def payloads(self):
        bundle = sample_bundle()
        return {
            "/api/cti-bundle/inventory": {"bundle": bundle},
            "/api/cti-bundle/validate": {"bundle": bundle},
            "/api/cti-bundle/compare": {"before": bundle, "after": bundle},
            "/api/cti-bundle/integrity": {"bundle": bundle},
            "/api/cti-bundle/explain": {"bundle": bundle},
            "/api/cti-bundle/export": {"bundle": bundle},
            "/api/cti-bundle/report": {"bundle": bundle},
            "/api/cti-bundle/index": {"bundle": bundle},
            "/api/cti-bundle/track": {"snapshots": [bundle, bundle]},
        }

    # -- registry, gating and read-only contract ----------------------------

    def test_routes_are_additive_post_only_and_registered_once(self):
        signatures = [(method, pattern.pattern) for method, pattern, _, _ in api.ROUTES]
        self.assertEqual(len(signatures), len(set(signatures)))
        for path in CTI_ROUTES:
            with self.subTest(path=path):
                matches = [
                    route for route in api.ROUTES
                    if route[1].pattern == f"^{path}$"
                ]
                self.assertEqual(len(matches), 1)
                method, pattern, handler, limit = matches[0]
                self.assertEqual(method, "POST")
                self.assertEqual(limit, api.MAX_BODY_BYTES)
                self.assertTrue(hasattr(api.RequestHandler, handler))
                for other in ("GET", "PUT", "PATCH", "DELETE"):
                    self.assertFalse(
                        any(r[0] == other and r[1].pattern == pattern.pattern
                            for r in api.ROUTES)
                    )
        # The CTI surface is exactly these 9 routes; the global total grows
        # with other domains, so it is not pinned here.
        cti = [route for route in api.ROUTES if route[1].pattern.startswith("^/api/cti-bundle/")]
        self.assertEqual(len(cti), 9)

    def test_static_asset_and_schema_version_are_registered(self):
        self.assertIn("views-cti-bundle.js", api._STATIC_FILES)
        self.assertEqual(
            api._STATIC_FILES["views-cti-bundle.js"],
            "text/javascript; charset=utf-8",
        )
        # 21 since the OSINT Investigation migration; this surface added none.
        self.assertEqual(db.SCHEMA_VERSION, 21)
        self.assertEqual(len(db.MIGRATIONS), 21)

    def test_all_routes_reject_unknown_fields(self):
        for path, payload in self.payloads().items():
            with self.subTest(path=path):
                bad = dict(payload)
                bad["unexpected"] = 1
                status, result = self.post(path, bad)
                self.assertEqual(status, 400, result)
                self.assertEqual(result["code"], "VALIDATION_ERROR")
                self.assertIn("unsupported", result["error"])

    def test_bundle_aliases_are_exactly_one_and_paths_are_not_accepted(self):
        bundle = sample_bundle()
        for path in ("/api/cti-bundle/inventory", "/api/cti-bundle/validate"):
            with self.subTest(path=path):
                status, result = self.post(
                    path, {"bundle": bundle, "source": bundle}
                )
                self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))
                status, result = self.post(path, {"bundle": "/etc/passwd"})
                self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))
                status, result = self.post(path, {"source": json.dumps(bundle)})
                self.assertEqual(status, 200, result)

    def test_people_fields_are_rejected_at_the_boundary(self):
        bundle = sample_bundle()
        for field in ("username", "people", "author"):
            with self.subTest(field=field):
                poisoned = dict(bundle)
                poisoned[field] = "provenance-fusion"
                status, result = self.post(
                    "/api/cti-bundle/inventory", {"bundle": poisoned}
                )
                self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))
                self.assertIn("unsupported bundle fields", result["error"])
                self.assertNotIn("provenance-fusion", json.dumps(result))

    def test_disabled_module_uses_the_existing_error_path(self):
        set_module_state(self.database, "cti-exchange", "disabled")
        try:
            for path in CTI_ROUTES:
                with self.subTest(path=path):
                    status, result = self.post(path, self.payloads()[path])
                    self.assertEqual(status, 409, result)
                    self.assertEqual(result["code"], "MODULE_DISABLED")
                    self.assertIn("cti-exchange", result["error"])
        finally:
            set_module_state(self.database, "cti-exchange", "enabled")

    def test_routes_do_not_mutate_workspace_state(self):
        before = api.list_activities(self.database)["total"]
        for path, payload in self.payloads().items():
            with self.subTest(path=path):
                status, result = self.post(path, payload)
                self.assertEqual(status, 200, result)
        self.assertEqual(api.list_activities(self.database)["total"], before)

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
        status, result = self._declared_oversize("/api/cti-bundle/inventory")
        self.assertEqual(status, 413)
        self.assertEqual(result["code"], "PAYLOAD_TOO_LARGE")

    def test_oversized_bundle_uses_standard_413_on_every_route(self):
        oversized = {
            "type": "bundle",
            "objects": [{"type": "indicator"} for _ in range(20_001)],
        }
        small = sample_bundle()
        payloads = {
            "/api/cti-bundle/inventory": {"bundle": oversized},
            "/api/cti-bundle/validate": {"bundle": oversized},
            "/api/cti-bundle/compare": {"before": oversized, "after": small},
            "/api/cti-bundle/integrity": {"bundle": oversized},
            "/api/cti-bundle/explain": {"bundle": oversized},
            "/api/cti-bundle/export": {"bundle": oversized},
            "/api/cti-bundle/report": {"bundle": oversized},
            "/api/cti-bundle/index": {"bundle": oversized},
            "/api/cti-bundle/track": {"snapshots": [small, oversized]},
        }
        for path, payload in payloads.items():
            with self.subTest(path=path):
                status, result = self.post(path, payload)
                self.assertEqual((status, result["code"]), (413, "PAYLOAD_TOO_LARGE"))
                self.assertIn("objects limit exceeded", result["error"])

    # -- core error normalisation and individual verbs ----------------------

    def test_core_limit_and_validation_errors_use_standard_codes(self):
        module = self.modules["garbage_intel.cti_bundle_inventory"]
        bundle = sample_bundle()
        original = module.inventory_cti
        try:
            module.inventory_cti = lambda value, **k: (_ for _ in ()).throw(
                CtiLimitError("bundle too large")
            )
            status, result = self.post(
                "/api/cti-bundle/inventory", {"bundle": bundle}
            )
            self.assertEqual((status, result["code"]), (413, "PAYLOAD_TOO_LARGE"))
            module.inventory_cti = lambda value, **k: (_ for _ in ()).throw(
                ValidationError("bad bundle", field="objects")
            )
            status, result = self.post(
                "/api/cti-bundle/inventory", {"bundle": bundle}
            )
            self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))
        finally:
            module.inventory_cti = original

    def test_each_route_invokes_its_core_verb(self):
        expected = {
            "/api/cti-bundle/inventory": "inventory_cti",
            "/api/cti-bundle/validate": "validate_cti",
            "/api/cti-bundle/compare": "compare_cti_bundles",
            "/api/cti-bundle/integrity": "verify_cti_integrity",
            "/api/cti-bundle/explain": "explain_cti",
            "/api/cti-bundle/export": "export_cti",
            "/api/cti-bundle/report": "cti_report_sections",
            "/api/cti-bundle/index": "index_cti",
            "/api/cti-bundle/track": "track_cti",
        }
        for path, verb in expected.items():
            with self.subTest(path=path):
                self.calls.clear()
                status, result = self.post(path, self.payloads()[path])
                self.assertEqual(status, 200, result)
                names = [call[0] for call in self.calls]
                self.assertIn(verb, names)

    def test_compare_and_index_validate_nested_control_fields(self):
        bundle = sample_bundle()
        status, result = self.post(
            "/api/cti-bundle/compare",
            {"before": bundle, "after": bundle, "mode": "unknown"},
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))
        status, result = self.post(
            "/api/cti-bundle/index",
            {"bundle": bundle, "query": {"path": "/etc/passwd"}},
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))
        status, result = self.post(
            "/api/cti-bundle/index",
            {"bundle": bundle, "query": {"type": "indicator", "limit": 5}},
        )
        self.assertEqual(status, 200, result)
        self.assertIn("index", result)
        self.assertIn("query", result)

    def test_export_integrity_and_report_contracts(self):
        bundle = sample_bundle()
        status, result = self.post(
            "/api/cti-bundle/export", {"bundle": bundle, "format": "csv"}
        )
        self.assertEqual(status, 200, result)
        self.assertEqual(result["format"], "csv")
        self.assertEqual(result["content"], "exported-cti")

        status, result = self.post(
            "/api/cti-bundle/export", {"bundle": bundle, "format": "xml"}
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

        status, result = self.post(
            "/api/cti-bundle/integrity",
            {
                "bundle": bundle,
                "declared_digests": {"indicator--1": "a" * 64},
                "algorithm": "sha256",
            },
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["valid"])
        status, result = self.post(
            "/api/cti-bundle/integrity", {"bundle": bundle, "algorithm": "md5"}
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

        status, result = self.post(
            "/api/cti-bundle/report",
            {"bundle": bundle, "sections": ["summary", "methodology"]},
        )
        self.assertEqual(status, 200, result)
        self.assertIn("format", result)
        status, result = self.post(
            "/api/cti-bundle/report", {"bundle": bundle, "sections": ["unknown"]}
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

    # -- regressions: boundary validation cannot be bypassed by shape --------

    def test_people_fields_are_rejected_at_every_nesting_level(self):
        """Nested objects, aliases and list-shaped bundles cannot smuggle people fields."""
        bundle = sample_bundle()
        nested = {
            "type": "bundle",
            "objects": [{"type": "indicator", "author": "provenance-fusion"}],
        }
        deep = {"type": "bundle", "objects": [{"meta": {"user_name": "x"}}]}
        aliased = {"type": "bundle", "objects": [{"e-mail": "x@y.z"}]}
        shaped = [{"type": "indicator", "creator": "x"}]
        payloads = {
            "/api/cti-bundle/inventory": {"bundle": nested},
            "/api/cti-bundle/validate": {"bundle": deep},
            "/api/cti-bundle/compare": {"before": aliased, "after": bundle},
            "/api/cti-bundle/integrity": {"bundle": shaped},
            "/api/cti-bundle/explain": {"bundle": nested},
            "/api/cti-bundle/export": {"bundle": deep},
            "/api/cti-bundle/report": {"bundle": aliased},
            "/api/cti-bundle/index": {"bundle": shaped},
            "/api/cti-bundle/track": {"snapshots": [bundle, nested]},
        }
        for path, payload in payloads.items():
            with self.subTest(path=path):
                status, result = self.post(path, payload)
                self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))
                self.assertIn("unsupported", result["error"])
                self.assertNotIn("provenance-fusion", json.dumps(result))

    def test_list_shaped_bundles_respect_object_count_limit(self):
        """The object cap applies to a bare list as well as to {"objects": ...}."""
        oversized = [{"type": "indicator"} for _ in range(20_001)]
        small = sample_bundle()
        payloads = {
            "/api/cti-bundle/inventory": {"objects": oversized},
            "/api/cti-bundle/validate": {"source": oversized},
            "/api/cti-bundle/compare": {"before": oversized, "after": small},
            "/api/cti-bundle/integrity": {"bundle": oversized},
            "/api/cti-bundle/explain": {"bundle": oversized},
            "/api/cti-bundle/export": {"bundle": oversized},
            "/api/cti-bundle/report": {"bundle": oversized},
            "/api/cti-bundle/index": {"bundle": oversized},
            "/api/cti-bundle/track": {"snapshots": [small, oversized]},
        }
        for path, payload in payloads.items():
            with self.subTest(path=path):
                status, result = self.post(path, payload)
                self.assertEqual((status, result["code"]), (413, "PAYLOAD_TOO_LARGE"))
                self.assertIn("objects limit exceeded", result["error"])

    def test_deeply_nested_json_bundle_uses_standard_error(self):
        """A deep JSON string fails with 400 instead of dropping the connection."""
        deep_text = "[" * 2000 + "]" * 2000
        small = sample_bundle()
        payloads = {
            "/api/cti-bundle/inventory": {"bundle": deep_text},
            "/api/cti-bundle/validate": {"bundle": deep_text},
            "/api/cti-bundle/compare": {"before": deep_text, "after": small},
            "/api/cti-bundle/integrity": {"bundle": deep_text},
            "/api/cti-bundle/explain": {"bundle": deep_text},
            "/api/cti-bundle/export": {"bundle": deep_text},
            "/api/cti-bundle/report": {"bundle": deep_text},
            "/api/cti-bundle/index": {"bundle": deep_text},
            "/api/cti-bundle/track": {"snapshots": [small, deep_text]},
        }
        for path, payload in payloads.items():
            with self.subTest(path=path):
                status, result = self.post(path, payload)
                self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

    def test_ui_view_has_no_html_injection_sink_or_people_fields(self):
        source = (
            Path(__file__).resolve().parent.parent
            / "web"
            / "views-cti-bundle.js"
        ).read_text(encoding="utf-8")
        for sink in (
            "eval(", "new Function", "innerHTML", "outerHTML",
            "insertAdjacentHTML", "document.write",
        ):
            self.assertNotIn(sink, source)
        for field in (
            "username", "author", "creator", "email_address", "full_name",
        ):
            self.assertNotIn(field, source)


if __name__ == "__main__":
    unittest.main()
