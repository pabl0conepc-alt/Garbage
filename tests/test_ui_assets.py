"""The web shell and its view entrypoints must stay in sync with the API."""

import re
import unittest
from pathlib import Path

from garbage_intel.api import _STATIC_FILES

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
