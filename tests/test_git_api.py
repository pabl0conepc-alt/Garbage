"""Tests for the additive read-only Git HTTP surface (ETAPA 002/T008).

Every request is loopback-only and every payload is in-memory data: no real
repository, subprocess, network or workspace write is involved. Byte payloads
cross the JSON boundary as strict base64, mirroring what the UI sends.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import tempfile
import threading
import unittest
import zlib
from pathlib import Path

from garbage_intel import api, db
from garbage_intel.store import initialize
from garbage_intel.workspace import set_module_state

GIT_ROUTES = (
    "/api/git/inventory",
    "/api/git/validate",
    "/api/git/compare",
    "/api/git/integrity",
    "/api/git/explain",
    "/api/git/export",
    "/api/git/report",
    "/api/git/index",
    "/api/git/track",
)


def framed(kind: str, payload: bytes) -> tuple[bytes, str]:
    """Return the raw framing and its Git object id (sha1 of the framing)."""
    raw = f"{kind} {len(payload)}\0".encode("ascii") + payload
    return raw, hashlib.sha1(raw).hexdigest()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def compact_source(*, compressed: bool = True) -> dict:
    """A small, valid three-object snapshot with one loose and one packed ref."""
    blob, blob_oid = framed("blob", b"hello world")
    tree, tree_oid = framed("tree", b"\x00tree-entries")
    commit, commit_oid = framed("commit", b"tree " + tree_oid.encode() + b"\n")
    if compressed:
        objects = {
            blob_oid: zlib.compress(blob),
            tree_oid: zlib.compress(tree),
            commit_oid: zlib.compress(commit),
        }
    else:
        objects = {blob_oid: blob, tree_oid: tree, commit_oid: commit}
    return {
        "objects": {oid: b64(raw) for oid, raw in objects.items()},
        "refs": {
            "HEAD": "ref: refs/heads/main",
            "refs/heads/main": commit_oid,
        },
        "packed_refs": f"{blob_oid} refs/tags/v1\n",
    }


class GitApiTests(unittest.TestCase):
    def setUp(self) -> None:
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

    # -- registry, gating and read-only contract ----------------------------

    def test_routes_are_additive_post_only_and_capped(self):
        signatures = [(method, pattern.pattern) for method, pattern, _, _ in api.ROUTES]
        self.assertEqual(len(signatures), len(set(signatures)))
        for path in GIT_ROUTES:
            matches = [
                route for route in api.ROUTES if route[1].pattern == f"^/{path.lstrip('/')}$"
            ]
            self.assertEqual(len(matches), 1, path)
            method, pattern, handler, limit = matches[0]
            self.assertEqual(method, "POST", path)
            self.assertEqual(limit, api.MAX_BODY_BYTES, path)
            self.assertTrue(hasattr(api.RequestHandler, handler), handler)
            for other_method in ("GET", "PUT", "PATCH", "DELETE"):
                self.assertTrue(
                    all(
                        route[0] != other_method or route[1].pattern != pattern.pattern
                        for route in api.ROUTES
                    ),
                    path,
                )
        self.assertIn("views-git.js", api._STATIC_FILES)
        self.assertEqual(
            api._STATIC_FILES["views-git.js"], "text/javascript; charset=utf-8"
        )
        # The Git surface must not require a schema change or a migration.
        # 21 since the OSINT Investigation migration; this surface added none.
        self.assertEqual(db.SCHEMA_VERSION, 21)
        self.assertEqual(len(db.MIGRATIONS), 21)

    def test_all_routes_reject_unknown_fields(self):
        source = compact_source()
        payloads = {
            "/api/git/inventory": {"source": source},
            "/api/git/validate": {"source": source},
            "/api/git/compare": {"before": source, "after": source},
            "/api/git/integrity": {"source": source},
            "/api/git/explain": {"source": source},
            "/api/git/export": {"source": source},
            "/api/git/report": {"source": source},
            "/api/git/index": {"source": source},
            "/api/git/track": {"snapshots": [source, source]},
        }
        for path, payload in payloads.items():
            with self.subTest(path=path):
                bad = dict(payload)
                bad["unexpected"] = 1
                status, result = self.post(path, bad)
                self.assertEqual(status, 400, result)
                self.assertEqual(result["code"], "VALIDATION_ERROR")
                self.assertIn("unsupported", result["error"])

    def test_nested_source_fields_are_allow_listed(self):
        source = compact_source()
        for field in ("root", "author", "committer", "username"):
            bad = dict(source)
            bad[field] = "provenance-fusion"
            with self.subTest(field=field):
                status, result = self.post("/api/git/inventory", {"source": bad})
                self.assertEqual(status, 400, result)
                self.assertIn("unsupported source fields", result["error"])
                self.assertNotIn("provenance-fusion", json.dumps(result))

    def test_disabled_module_uses_the_existing_error_path(self):
        set_module_state(self.database, "file-intelligence", "disabled")
        for path in GIT_ROUTES:
            with self.subTest(path=path):
                status, result = self.post(path, {"source": compact_source()})
                self.assertEqual(status, 409, result)
                self.assertEqual(result["code"], "MODULE_DISABLED")
                self.assertIn("file-intelligence", result["error"])
        set_module_state(self.database, "file-intelligence", "enabled")

    def test_routes_do_not_mutate_workspace_state(self):
        before = api.list_activities(self.database)["total"]
        for path in GIT_ROUTES:
            payload = (
                {"snapshots": [compact_source(), compact_source()]}
                if path.endswith("/track")
                else {"before": compact_source(), "after": compact_source()}
                if path.endswith("/compare")
                else {"source": compact_source()}
            )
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
        status, result = self._declared_oversize("/api/git/inventory")
        self.assertEqual(status, 413)
        self.assertEqual(result["code"], "PAYLOAD_TOO_LARGE")

    def test_oversized_source_uses_standard_413_on_every_route(self):
        # 20,001 one-byte objects stay well below the 1 MiB body cap but
        # exceed the shared Git object ceiling (20,000). Every verb must fail
        # closed with the same code as an ordinary oversized body.
        source = {"objects": {str(i): "YQ==" for i in range(20001)}, "refs": {}}
        small = compact_source()
        payloads = {
            "/api/git/inventory": {"source": source},
            "/api/git/validate": {"source": source},
            "/api/git/compare": {"before": source, "after": small},
            "/api/git/integrity": {"source": source},
            "/api/git/explain": {"source": source},
            "/api/git/export": {"source": source},
            "/api/git/report": {"source": source},
            "/api/git/index": {"source": source},
            "/api/git/track": {"snapshots": [small, source]},
        }
        for path, payload in payloads.items():
            with self.subTest(path=path):
                status, result = self.post(path, payload)
                self.assertEqual((status, result["code"]), (413, "PAYLOAD_TOO_LARGE"))
                self.assertIn("objects limit exceeded", result["error"])

    # -- individual verbs ----------------------------------------------------

    def test_inventory_route_and_optional_classification(self):
        source = compact_source()
        status, result = self.post("/api/git/inventory", {"source": source})
        self.assertEqual(status, 200, result)
        self.assertTrue(result["valid"])
        self.assertEqual(result["totals"]["objects"], 3)
        self.assertNotIn("classification", result)

        status, result = self.post(
            "/api/git/inventory", {"source": source, "classify": True}
        )
        self.assertEqual(status, 200, result)
        self.assertEqual(result["classification"]["totals"]["classified"], 6)

    def test_validate_and_integrity_routes(self):
        source = compact_source(compressed=False)
        status, result = self.post("/api/git/validate", {"source": source})
        self.assertEqual(status, 200, result)
        self.assertTrue(result["valid"])
        self.assertEqual(result["totals"]["objects_valid"], 3)

        status, result = self.post("/api/git/integrity", {"source": source})
        self.assertEqual(status, 200, result)
        self.assertTrue(result["valid"])
        self.assertEqual(result["totals"]["objects_verified"], 3)
        self.assertIsNone(result["first_mismatch"])

        oid = next(iter(source["objects"]))
        status, result = self.post(
            "/api/git/integrity",
            {
                "source": source,
                "declared_hashes": {oid: "0" * 40},
                "algorithm": "sha1",
            },
        )
        self.assertEqual(status, 200, result)
        self.assertFalse(result["valid"])
        self.assertEqual(result["totals"]["declared_mismatched"], 1)
        self.assertEqual(result["first_mismatch"]["key"], oid)

    def test_compare_route_supports_diff_changes_and_correlate(self):
        source = compact_source()
        for mode in ("diff", "changes", "correlate"):
            with self.subTest(mode=mode):
                payload = {"before": source, "mode": mode}
                if mode != "correlate":
                    payload["after"] = source
                status, result = self.post("/api/git/compare", payload)
                self.assertEqual(status, 200, result)
                if mode != "correlate":
                    self.assertTrue(result["valid"])
                if mode == "diff":
                    self.assertEqual(result["summary"]["verdict"], "unchanged")
                elif mode == "changes":
                    self.assertEqual(result["verdicts"]["overall"], "unchanged")
                else:
                    self.assertIn("links", result)

        status, result = self.post(
            "/api/git/compare", {"before": source, "after": source, "mode": "correlate"}
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

    def test_explain_and_report_routes_emit_bounded_provenance(self):
        source = compact_source()
        status, result = self.post(
            "/api/git/explain", {"source": source, "max_statements": 4}
        )
        self.assertEqual(status, 200, result)
        self.assertLessEqual(result["statement_count"], 4)
        self.assertTrue(result["statements"])
        for statement in result["statements"]:
            self.assertIn("reason_codes", statement)
            self.assertIn("provenance", statement)

        status, result = self.post(
            "/api/git/report",
            {"source": source, "sections": ["summary", "methodology"], "max_items": 3},
        )
        self.assertEqual(status, 200, result)
        self.assertEqual(set(result["sections"]), {"summary", "methodology"})
        self.assertIn("No network access", result["method_statement"])

        status, result = self.post(
            "/api/git/report", {"source": source, "sections": ["unknown"]}
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

    def test_core_validation_errors_use_the_standard_code(self):
        source = compact_source()
        cases = (
            ("/api/git/report", {"source": source, "sections": ["unknown"]}),
            ("/api/git/export", {"source": source, "format": "xml"}),
            ("/api/git/integrity", {"source": source, "algorithm": "md5"}),
            ("/api/git/explain", {"source": source, "max_statements": 0}),
        )
        for path, payload in cases:
            with self.subTest(path=path):
                status, result = self.post(path, payload)
                self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

    def test_export_route_escapes_and_omits_people_fields(self):
        records = [
            {"oid": "abc", "author": "alice@example.test", "note": "=1+1"},
            {"oid": "def", "committer": "bob@example.test", "note": "plain"},
        ]
        status, result = self.post(
            "/api/git/export", {"records": records, "format": "csv"}
        )
        self.assertEqual(status, 200, result)
        self.assertEqual(result["format"], "csv")
        self.assertIn("PEOPLE_FIELDS_OMITTED", result["reason_codes"])
        for secret in ("alice@example.test", "bob@example.test"):
            self.assertNotIn(secret, result["content"])
        self.assertIn("oid", result["columns"])
        self.assertIn("'=1+1", result["content"])  # CSV formula injection guard

        status, result = self.post(
            "/api/git/export", {"source": compact_source(), "records": records}
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

    def test_index_route_queries_the_supplied_index(self):
        source = compact_source()
        status, result = self.post("/api/git/index", {"source": source})
        self.assertEqual(status, 200, result)
        self.assertIn("by_key", result["index"])

        oid = next(iter(source["refs"].values()))
        if oid.startswith("ref:"):
            oid = next(iter(source["objects"]))
        status, result = self.post(
            "/api/git/index", {"source": source, "query": {"oid": oid}}
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["query"])

        status, result = self.post(
            "/api/git/index", {"source": source, "query": {"path": "/etc/passwd"}}
        )
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

    def test_track_route_compares_only_supplied_snapshots(self):
        first = compact_source()
        second = compact_source()
        second["refs"] = dict(first["refs"])
        second["refs"]["refs/heads/other"] = next(iter(first["objects"]))
        status, result = self.post(
            "/api/git/track",
            {"snapshots": [first, second], "max_changes": 5, "notes": ["offline"]},
        )
        self.assertEqual(status, 200, result)
        self.assertEqual(result["format"], "git-tracking")
        self.assertEqual(result["check_count"], 1)
        self.assertTrue(result["changes"])
        self.assertIn("offline", result["notes"])

        status, result = self.post("/api/git/track", {"snapshots": [first]})
        self.assertEqual(status, 200, result)
        self.assertEqual(result["check_count"], 0)


if __name__ == "__main__":
    unittest.main()
