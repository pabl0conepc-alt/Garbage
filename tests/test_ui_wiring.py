"""Fiação final da interface: assets, rotas e navegação das novas views.

Todas as chamadas são para a API local em loopback; nenhuma view, conector ou
serviço externo é exercitado aqui.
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
from garbage_intel.store import initialize

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"


class UiWiringTests(unittest.TestCase):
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
        self.thread.join(timeout=5)
        self.temp.cleanup()

    def request(self, method, path, payload=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port)
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Origin": f"http://127.0.0.1:{self.port}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        return response.status, json.loads(raw)

    def test_assets_styles_and_scripts_are_wired_in_order(self):
        on_disk = {path.name for path in WEB.iterdir() if path.is_file()}
        self.assertEqual(on_disk, set(api._STATIC_FILES))
        for name in (
            "a11y.css", "hexview.js", "hexview.css", "views-utilities.js",
            "forms.js", "i18n.js", "keyboard.js", "responsive.css",
            "print.css", "tools.js", "views-ops.js", "a11y.js",
        ):
            self.assertIn(name, api._STATIC_FILES)

        page = (WEB / "index.html").read_text(encoding="utf-8")
        styles = re.findall(r'<link rel="stylesheet" href="/([^"]+)"', page)
        self.assertEqual(
            [name for name in styles if name in {"style.css", "a11y.css", "responsive.css", "print.css"}],
            ["style.css", "a11y.css", "responsive.css", "print.css"],
        )
        scripts = re.findall(r'<script src="/([^"]+)" defer>', page)
        self.assertEqual(len(scripts), len(set(scripts)))
        for name in (
            "views-ops.js", "views-utilities.js", "tools.js", "hexview.js",
            "a11y.js", "keyboard.js", "forms.js", "i18n.js",
        ):
            self.assertIn(name, scripts)
        self.assertLess(scripts.index("app.js"), scripts.index("views-utilities.js"))
        self.assertLess(scripts.index("views-ops.js"), scripts.index("views-utilities.js"))

    def test_view_registry_has_every_new_route(self):
        app = (WEB / "app.js").read_text(encoding="utf-8")
        for view in ("hexview", "a11y", "toolsTimestamp", "toolsSubnet", "toolsJson", "ops", "keyboard"):
            self.assertRegex(app, rf'\{{\s*view: "{view}"\s*,')
        extras = re.search(r"G\.EXTRA_VIEWS = \[(.*?)\n\];", app, re.S)
        self.assertIsNotNone(extras)
        for view in ("schemaAudit", "deletionAudit", "parserCache"):
            self.assertRegex(extras.group(1), rf'view: "{view}"')
        self.assertIn("G.ALL_VIEWS = [...G.NAV.flatMap((group) => group.items), ...G.EXTRA_VIEWS];", app)
        for filename, view in (
            ("hexview.js", "hexview"), ("a11y.js", "a11y"), ("tools.js", "toolsTimestamp"),
            ("views-ops.js", "ops"), ("keyboard.js", "keyboard"),
            ("views-utilities.js", "schemaAudit"), ("views-utilities.js", "deletionAudit"),
            ("views-utilities.js", "parserCache"),
        ):
            self.assertRegex(
                (WEB / filename).read_text(encoding="utf-8"),
                rf"G\.views\.{view}\s*=",
            )

    def test_schema_diagnostics_are_readable_without_database_path(self):
        paths = (
            "/api/utilities/schema-audit",
            "/api/utilities/schema-audit/migrations",
            "/api/utilities/schema-audit/wal",
        )
        for path in paths:
            with self.subTest(path=path):
                status, data = self.request("GET", path)
                self.assertEqual(status, 200)
                self.assertIsInstance(data, dict)
                self.assertNotIn("database", data)
                self.assertNotIn(str(self.database), json.dumps(data, ensure_ascii=False))
        _, schema = self.request("GET", paths[0])
        self.assertIsInstance(schema["consistent"], bool)
        self.assertIsInstance(schema["expected_tables"], list)
        _, migrations = self.request("GET", paths[1])
        self.assertIsInstance(migrations["consistent"], bool)
        self.assertIsInstance(migrations["migration_count"], int)
        _, wal = self.request("GET", paths[2])
        self.assertIn("journal_mode", wal)
        self.assertIn("checkpoint", wal)

    def test_deletion_audit_report_and_verification(self):
        status, case = self.request(
            "POST", "/api/investigations", {"name": "Auditoria local"}
        )
        self.assertEqual(status, 201)

        status, invalid = self.request(
            "POST",
            "/api/utilities/deletion-audit",
            {"investigation_id": case["id"], "actor": "Maria Silva"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(invalid["code"], "VALIDATION_ERROR")
        self.assertNotIn("Maria Silva", json.dumps(invalid, ensure_ascii=False))

        status, report = self.request(
            "POST",
            "/api/utilities/deletion-audit",
            {"investigation_id": case["id"], "actor": "interface"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(report["actor"], "interface")
        self.assertEqual(report["investigation_id"], case["id"])
        self.assertIn("summary", report)
        self.assertIn("artifacts", report)
        self.assertIn("digest", report)
        self.assertIn("evidence_preserved", report)

        status, verified = self.request(
            "POST", "/api/utilities/deletion-audit/verify", {"report": report}
        )
        self.assertEqual(status, 200)
        self.assertEqual(verified["valid"], True)
        self.assertEqual(verified["reasons"], [])

        forged = dict(report, digest="0" * 64)
        status, failed = self.request(
            "POST", "/api/utilities/deletion-audit/verify", {"report": forged}
        )
        self.assertEqual(status, 200)
        self.assertEqual(failed["valid"], False)
        self.assertTrue(failed["reasons"])

        status, error = self.request(
            "POST", "/api/utilities/deletion-audit/verify", {"surprise": 1}
        )
        self.assertEqual(status, 400)
        self.assertEqual(error["code"], "VALIDATION_ERROR")

    def test_parser_cache_route_lifecycle_and_validation(self):
        cache = self.server.RequestHandlerClass.parser_cache
        key = cache.put(b"TOPSECRET-INPUT", {"ok": True}, parser_version="v1")

        status, data = self.request("GET", "/api/utilities/parser-cache")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(data["entries"], 1)
        self.assertIn("keys", data)
        entry = next(item for item in data["keys"] if item["identifier"] == key.identifier)
        self.assertEqual(entry["input_sha256"], key.input_sha256)
        self.assertEqual(entry["parser_version"], "v1")
        self.assertIn("created_at", entry)
        self.assertIn("last_access", entry)
        self.assertNotIn("TOPSECRET-INPUT", json.dumps(data, ensure_ascii=False))

        status, removed = self.request(
            "DELETE", f"/api/utilities/parser-cache?identifier={key.identifier}"
        )
        self.assertEqual((status, removed), (200, {"removed": 1}))
        status, empty = self.request("GET", "/api/utilities/parser-cache")
        self.assertEqual(empty["entries"], 0)

        status, error = self.request(
            "DELETE", "/api/utilities/parser-cache?identifier=../segredo"
        )
        self.assertEqual(status, 400)
        self.assertEqual(error["code"], "VALIDATION_ERROR")

        cache.put(b"another", {"ok": True}, parser_version="v1")
        status, cleared = self.request("DELETE", "/api/utilities/parser-cache")
        self.assertEqual((status, cleared["removed"] >= 1), (200, True))

    def test_utility_routes_are_gated_by_settings_module(self):
        disabled = api.ModuleDisabledError("settings is disabled")
        with patch.object(api.RequestHandler, "_module", side_effect=disabled):
            status, error = self.request("GET", "/api/utilities/schema-audit")
            self.assertEqual((status, error["code"]), (409, "MODULE_DISABLED"))
            status, denied = self.request("GET", "/api/utilities/parser-cache")
            self.assertEqual((status, denied["code"]), (409, "MODULE_DISABLED"))
        status, health = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")


if __name__ == "__main__":
    unittest.main()
