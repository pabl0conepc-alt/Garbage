"""Regression coverage for the HTTP API hardening (wave 2).

All requests are loopback-only; no connector, scheduler or network path is
exercised here.
"""

from __future__ import annotations

import http.client
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from garbage_intel import api
from garbage_intel.net import NetworkError
from garbage_intel.store import initialize

WEB_ASSETS = Path(api.__file__).resolve().parent.parent / "web"
SOME_ID = "11111111-2222-3333-4444-555555555555"


class ApiRoutesImprovementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "intel.sqlite3"
        initialize(self.database)
        self.server = api.create_server(self.database, port=0)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.port = self.server.server_port

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, method, path, payload=None, *, headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port)
        request_headers = {"Origin": f"http://127.0.0.1:{self.port}"}
        request_headers.update(headers or {})
        if body is None and payload is not None:
            body = json.dumps(payload).encode("utf-8")
        if body is not None:
            request_headers.setdefault("Content-Type", "application/json")
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        raw = response.read()
        status, response_headers = response.status, dict(response.getheaders())
        connection.close()
        try:
            parsed: object = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            parsed = raw
        return status, parsed, response_headers

    def test_route_catalogue_stays_at_190_routes(self):
        routes = api.ROUTES
        self.assertEqual(len(routes), 190)
        signatures = [(method, pattern.pattern) for method, pattern, _, _ in routes]
        self.assertEqual(len(signatures), len(set(signatures)))
        for method, pattern, handler_name, limit in routes:
            self.assertIn(method, {"GET", "POST", "PATCH", "PUT", "DELETE"})
            self.assertTrue(hasattr(api.RequestHandler, handler_name), handler_name)
            self.assertIsInstance(limit, int)
            self.assertGreater(limit, 0)
            # No route in this wave may expose a people directory.
            self.assertIsNone(
                re.search(r"pessoa|people|person", pattern.pattern)
            )

    def test_static_file_registry_is_complete_and_served(self):
        on_disk = {path.name for path in WEB_ASSETS.iterdir() if path.is_file()}
        self.assertEqual(on_disk, set(api._STATIC_FILES))
        self.assertEqual(
            api._STATIC_FILES["hexview.css"], "text/css; charset=utf-8"
        )
        expected_prefix = {
            ".js": "text/javascript",
            ".css": "text/css",
            ".json": "application/json",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".html": "text/html",
        }
        for name, content_type in api._STATIC_FILES.items():
            self.assertTrue(
                content_type.startswith(expected_prefix[Path(name).suffix]),
                name,
            )
        status, body, headers = self.request("GET", "/hexview.css")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/css"))
        self.assertEqual(body, (WEB_ASSETS / "hexview.css").read_bytes())

    def test_invalid_query_parameters_use_one_validation_error(self):
        cases = (
            ("/api/entities?limit=abc", "limit must be an integer"),
            (
                "/api/entities?limit=0",
                f"limit must be between 1 and {api.MAX_LIST_LIMIT}",
            ),
            (
                "/api/entities?limit=999999",
                f"limit must be between 1 and {api.MAX_LIST_LIMIT}",
            ),
            (
                "/api/entities?offset=-1",
                f"offset must be between 0 and {api.MAX_LIST_OFFSET}",
            ),
            ("/api/activities?limit=abc", "limit must be an integer"),
            ("/api/search?limit=nope", "limit must be an integer"),
        )
        for path, message in cases:
            with self.subTest(path=path):
                status, result, _ = self.request("GET", path)
                self.assertEqual(status, 400)
                self.assertEqual(result["code"], "VALIDATION_ERROR")
                self.assertIn(message, result["error"])

        status, result, _ = self.request(
            "GET", "/api/entities?search=" + ("x" * (api.MAX_QUERY_TEXT_CHARS + 1))
        )
        self.assertEqual(status, 400)
        self.assertIn("at most", result["error"])

    def test_pagination_added_to_previously_unpaged_listings(self):
        created = []
        for index in range(3):
            status, investigation, _ = self.request(
                "POST",
                "/api/investigations",
                {"name": f"Paged {index}"},
            )
            self.assertEqual(status, 201)
            created.append(investigation["name"])
        status, all_cases, _ = self.request("GET", "/api/investigations")
        self.assertEqual(status, 200)
        self.assertEqual(len(all_cases), 3)

        status, page, _ = self.request("GET", "/api/investigations?limit=2")
        self.assertEqual(status, 200)
        self.assertEqual([item["name"] for item in page], created[:2])
        status, page, _ = self.request(
            "GET", "/api/investigations?limit=2&offset=1"
        )
        self.assertEqual(status, 200)
        self.assertEqual([item["name"] for item in page], created[1:])

        status, modules, _ = self.request("GET", "/api/modules?limit=2")
        self.assertEqual(status, 200)
        self.assertEqual(len(modules["items"]), 2)
        self.assertIn("states", modules)  # metadata preserved by _page_items
        status, result, _ = self.request("GET", "/api/modules?limit=0")
        self.assertEqual(status, 400)
        self.assertEqual(result["code"], "VALIDATION_ERROR")

        # The shipped UI asks for 1000 indicators; keep that call working.
        status, indicators, _ = self.request("GET", "/api/indicators?limit=1000")
        self.assertEqual(status, 200)
        self.assertEqual(indicators["limit"], 1000)

    def test_error_envelope_is_uniform(self):
        cases = (
            ("GET", "/api/route-that-does-not-exist", None, 404, "NOT_FOUND"),
            (
                "GET",
                f"/api/investigations/{SOME_ID}",
                None,
                404,
                "NOT_FOUND",
            ),
            (
                "POST",
                "/api/investigations",
                (b"{}", {"Content-Type": "text/plain"}),
                415,
                "UNSUPPORTED_MEDIA_TYPE",
            ),
            (
                "POST",
                "/api/investigations",
                b'{"name": NaN}',
                400,
                "VALIDATION_ERROR",
            ),
            (
                "POST",
                "/api/investigations",
                b"[]",
                400,
                "VALIDATION_ERROR",
            ),
            (
                "POST",
                "/api/investigations",
                b"x" * (api.MAX_BODY_BYTES + 1),
                413,
                "PAYLOAD_TOO_LARGE",
            ),
        )
        for method, path, payload, status_expected, code in cases:
            with self.subTest(path=path, payload=str(payload)[:40]):
                if isinstance(payload, tuple):
                    raw, headers = payload
                    status, result, _ = self.request(
                        method, path, body=raw, headers=headers
                    )
                else:
                    status, result, _ = self.request(method, path, body=payload)
                self.assertEqual(status, status_expected)
                self.assertEqual(set(result), {"error", "code"})
                self.assertEqual(result["code"], code)
                self.assertTrue(result["error"])

    def test_unknown_fields_have_consistent_messages(self):
        cases = (
            (
                "/api/investigations",
                {"name": "x", "surprise": 1},
                "unsupported investigation fields: surprise",
            ),
            (
                "/api/entities",
                {"entity_type": "domain", "name": "x", "surprise": 1},
                "unsupported entity fields: surprise",
            ),
            (
                "/api/intelligence/text",
                {"text": "x", "surprise": 1},
                "unsupported triage fields: surprise",
            ),
        )
        for path, payload, message in cases:
            with self.subTest(path=path):
                status, result, _ = self.request("POST", path, payload)
                self.assertEqual(status, 400)
                self.assertEqual(result["code"], "VALIDATION_ERROR")
                self.assertEqual(result["error"], message)

    def test_loopback_origin_host_and_security_headers_are_preserved(self):
        status, result, headers = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(result["status"], "ok")
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", headers)

        status, result, _ = self.request(
            "GET",
            "/api/health",
            headers={"Host": f"attacker.example:{self.port}"},
        )
        self.assertEqual((status, result["code"]), (403, "FORBIDDEN"))
        self.assertIn("loopback", result["error"])

        status, result, _ = self.request(
            "GET",
            "/api/health",
            headers={"Origin": "http://attacker.example"},
        )
        self.assertEqual((status, result["code"]), (403, "FORBIDDEN"))

    def test_upstream_errors_are_masked_and_use_upstream_code(self):
        error = NetworkError("request failed with api_key=SECRET12345 echoed")
        with patch.object(api.taxii, "discover", side_effect=error):
            status, result, _ = self.request(
                "GET", f"/api/taxii/servers/{SOME_ID}/discover"
            )
        self.assertEqual(status, 502)
        self.assertEqual(result["code"], "UPSTREAM_ERROR")
        self.assertNotIn("SECRET12345", result["error"])
        self.assertIn("***", result["error"])


if __name__ == "__main__":
    unittest.main()
