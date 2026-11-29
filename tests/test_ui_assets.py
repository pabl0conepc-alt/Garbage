"""The web shell and its view entrypoints must stay in sync with the API."""

import http.client
import re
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
