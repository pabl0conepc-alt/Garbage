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

    def test_route_catalogue_stays_at_406_routes(self):
        routes = api.ROUTES
        # 190 rotas anteriores + 107 rotas canônicas W3 (W4_WIRE_07 §3)
        # + 9 rotas Git (ETAPA 002) + 9 rotas de séries (ETAPA 003) + 9 rotas CTI (ETAPA 004) + 12 rotas Nmap (ETAPA 005)
        # + 12 rotas endpoint osquery/Fleet (etapa 006) + 12 rotas de auditoria de banco (etapa 007)
        # + 12 rotas de firmware (etapa 008)
        # + 1 rota de leitura do registro de saídas de rede (/api/system/egress).
        # + 13 rotas OSINT Investigation e 12 rotas do cadastro autorizado = 398.
        # + 8 rotas do catálogo de funções (/api/catalog/*) = 406.
        self.assertEqual(len(routes), 406)
        signatures = [(method, pattern.pattern) for method, pattern, _, _ in routes]
        self.assertEqual(len(signatures), len(set(signatures)))
        w3 = [route for route in routes if route[1].pattern.startswith("^/api/w3/")]
        self.assertEqual(len(w3), 107)
        self.assertEqual(len({route[2] for route in w3}), 107)
        self.assertEqual(
            sum(1 for route in w3 if route[0] == "GET"), 26
        )
        self.assertEqual(
            sum(1 for route in w3 if route[0] == "POST"), 81
        )
        for method, pattern, handler_name, limit in routes:
            self.assertIn(method, {"GET", "POST", "PATCH", "PUT", "DELETE"})
            self.assertTrue(hasattr(api.RequestHandler, handler_name), handler_name)
            self.assertIsInstance(limit, int)
            self.assertGreater(limit, 0)
            # No route may expose a people directory. The only exception is
            # the authorized registry under /api/registry/, which holds what
            # people supplied, never searches anything, and answers only with
            # a session token (tests/test_person_registry.py checks the 401s).
            if pattern.pattern.startswith("^/api/registry/"):
                continue
            self.assertIsNone(
                re.search(r"pessoa|people|person", pattern.pattern)
            )

    def test_egress_report_is_read_only_and_settings_guarded(self):
        from garbage_intel import offline_guard

        offline_guard.get_guard().reset()
        self.addCleanup(offline_guard.get_guard().reset)
        offline_guard.egress_log("net.fetch", "https://user:pw@api.example/path?q=1", "HTTP GET")
        with patch.object(api.RequestHandler, "_module") as guard:
            status, report, _ = self.request("GET", "/api/system/egress")
        guard.assert_called_once_with("settings")
        self.assertEqual(status, 200)
        self.assertFalse(report["offline_mode"])
        self.assertEqual([entry["host"] for entry in report["entries"]], ["api.example"])
        self.assertEqual(report["by_label"], {"net.fetch": 1})
        # Read only: there is no route that writes to the egress log.
        status, _, _ = self.request("POST", "/api/system/egress", {})
        self.assertEqual(status, 404)

    def test_w3_routes_require_the_settings_guard(self):
        with patch.object(api.RequestHandler, "_module") as guard:
            status, _, _ = self.request("GET", "/api/w3/unix/catalog")
            self.assertEqual(status, 200)
        guard.assert_called_once_with("settings")

    def test_w3_routes_use_one_envelope_and_static_whitelist(self):
        status, catalog, _ = self.request("GET", "/api/w3/acquisition/catalog")
        self.assertEqual(status, 200)
        self.assertEqual(catalog["area"], "acquisition")
        self.assertEqual(catalog["area_code"], "01")
        self.assertIn("ops", catalog["result"])
        self.assertGreater(len(catalog["result"]["ops"]), 0)
        status, result, _ = self.request("GET", "/api/w3/acquisition/catalog?section=invalid")
        self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

        status, result, _ = self.request(
            "POST",
            "/api/w3/acquisition/preflight",
            {"op": "01:preflight:preflight_image", "args": {"actual_bytes": 10, "declared_bytes": 12}},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["op"], "01:preflight:preflight_image")
        self.assertEqual(result["result"]["difference_bytes"], 2)
        for field in ("area", "area_code", "op", "result", "notes", "truncated", "limits"):
            self.assertIn(field, result)
        for forbidden in (
            {"op": "not:whitelisted", "args": {}},
            {"op": "01:preflight:preflight_image", "args": {"path": "/etc/passwd"}},
            {"op": "01:preflight:preflight_image", "args": {"authorized": True}},
            {"op": "01:preflight:preflight_image", "args": {"sql": "SELECT 1"}},
        ):
            with self.subTest(body=forbidden):
                status, result, _ = self.request("POST", "/api/w3/acquisition/preflight", forbidden)
                self.assertEqual((status, result["code"]), (400, "VALIDATION_ERROR"))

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
                # Declared, not sent: the server refuses on Content-Length
                # alone, and sending 1 MiB to a socket it already closed
                # raised BrokenPipeError at random.
                (b"", {"Content-Type": "application/json", "Content-Length": str(api.MAX_BODY_BYTES + 1)}),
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
