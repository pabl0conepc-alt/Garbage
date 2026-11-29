"""The web shell and its view entrypoints must stay in sync with the API."""

import re
import subprocess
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
        self.assertIn("G.views.ops", view)
        self.assertIn('{ view: "ops"', app)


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
