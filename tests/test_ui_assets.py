"""The web shell and its view entrypoints must stay in sync with the API."""

import http.client
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from garbage_intel.api import _STATIC_FILES, create_server
from garbage_intel.store import initialize

WEB_DIR = Path(__file__).resolve().parent.parent / "web"


class WebAssetTests(unittest.TestCase):
    def test_index_scripts_are_served(self):
        page = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        scripts = re.findall(r'<script\s+src="/([^"]+)"', page)
        self.assertTrue(scripts)
        self.assertEqual(
            [name for name in scripts if name not in _STATIC_FILES],
            [],
            "script tags must be registered in api._STATIC_FILES",
        )
        for name in scripts:
            self.assertTrue((WEB_DIR / name).is_file(), f"missing asset: {name}")

    def test_ops_view_has_a_hash_route_and_nav_entry(self):
        view = (WEB_DIR / "views-ops.js").read_text(encoding="utf-8")
        app = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        self.assertIn("G.views.ops", view)
        self.assertIn('{ view: "ops"', app)
        # A bare substring could sit in a comment or in dead code. Require a
        # complete navigation entry and an assignment to a defined renderer:
        # route() dispatches through G.views[<hash>].
        entry = re.search(
            r'\{\s*view:\s*"ops"\s*,\s*label:\s*"[^"]+"\s*,\s*'
            r'tab:\s*"[^"]+"\s*,\s*icon:\s*"[^"]+"\s*\}',
            app,
        )
        self.assertIsNotNone(entry, "ops must be a complete navigation entry")
        self.assertRegex(view, r"async function renderOps\s*\(")
        self.assertRegex(view, r"G\.views\.ops\s*=\s*renderOps\s*;")
        self.assertIn("/views-ops.js", (WEB_DIR / "index.html").read_text(encoding="utf-8"))

    def test_local_assets_and_csp(self):
        page = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        referenced = set(
            re.findall(r'<(?:script|link|img)[^>]+(?:src|href)="/([^"]+)"', page)
        )
        self.assertEqual(
            sorted(name for name in referenced if name not in _STATIC_FILES),
            [],
            "local assets must be registered in api._STATIC_FILES",
        )
        api_source = (
            Path(__file__).resolve().parent.parent / "garbage_intel" / "api.py"
        ).read_text(encoding="utf-8")
        self.assertIn("script-src 'self'", api_source)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", api_source)

    def test_ops_and_tools_have_no_html_injection_sink(self):
        for name in ("views-ops.js", "tools.js"):
            source = (WEB_DIR / name).read_text(encoding="utf-8")
            for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
                self.assertNotIn(sink, source, f"{name} must build DOM with text nodes")

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the UI smoke test")
    def test_ui_a_smoke(self):
        script = Path(__file__).resolve().parent / "ui_a_smoke.js"
        result = subprocess.run(
            ["node", str(script)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("All UI-A regressions passed", result.stdout)


class UiBugRegressionTests(unittest.TestCase):
    """Regressões encontradas na auditoria de UI-B (assets e comportamento)."""

    def test_assets_referenced_from_javascript_are_served(self):
        pattern = re.compile(r"[\"']/?([A-Za-z0-9_.-]+\.(?:css|js|json|png|svg))[\"']")
        for script in WEB_DIR.glob("*.js"):
            for name in set(pattern.findall(script.read_text(encoding="utf-8"))):
                if (WEB_DIR / name).is_file():
                    self.assertIn(name, _STATIC_FILES, f"{script.name} references an unserved asset: {name}")
        self.assertIn("hexview.css", _STATIC_FILES)

    def test_high_contrast_preference_is_restored_on_load(self):
        source = (WEB_DIR / "a11y.js").read_text(encoding="utf-8")
        self.assertRegex(source, r"(?m)^\s*restoreHighContrast\(\);\s*$")

    def test_high_contrast_preserves_selection_and_hex_markers(self):
        css = (WEB_DIR / "a11y.css").read_text(encoding="utf-8")
        # style.css usa :root:not([data-theme="contrast"]) (0,2,0) para os
        # tokens claros; o bloco de alto contraste precisa do mesmo peso.
        self.assertIn(":root.a11y-high-contrast,", css)
        self.assertIn(":root[data-a11y-contrast=\"true\"] {", css)
        self.assertIn("--selection: #000000;", css)  # ::selection text is #fff
        self.assertIn(".hv-byte.is-match", css)  # box-shadow is removed globally
        self.assertIn(".hv-byte.is-cursor", css)

    def test_hexview_dom_regressions(self):
        harness = Path(__file__).resolve().parent / "ui_b_js_checks.js"
        result = subprocess.run(
            ["node", str(harness)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ui_b_js_checks: OK", result.stdout)


class HexViewAssetTests(unittest.TestCase):
    def test_every_web_asset_is_registered(self):
        # hexview.js injects its own <link> at runtime, so scanning index.html
        # alone misses stylesheets that are never served by the API.
        unregistered = sorted(
            path.name
            for path in WEB_DIR.iterdir()
            if path.is_file() and path.name not in _STATIC_FILES
        )
        self.assertEqual(unregistered, [], "web assets must be registered in api._STATIC_FILES")

    def test_dynamically_injected_hexview_css_is_served(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "assets.sqlite3"
            initialize(database)
            server = create_server(database, port=0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
                connection.request(
                    "GET",
                    "/hexview.css",
                    headers={"Origin": f"http://127.0.0.1:{server.server_port}"},
                )
                response = connection.getresponse()
                body = response.read()
                connection.close()
                self.assertEqual(response.status, 200)
                self.assertTrue(response.getheader("Content-Type", "").startswith("text/css"))
                self.assertIn(b".hv-panel", body)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
