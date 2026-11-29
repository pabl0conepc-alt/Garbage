"""Regression runner for the JavaScript fixes from the independent reviews."""

import shutil
import subprocess
import unittest
from pathlib import Path

WEB_DIR = Path(__file__).resolve().parent.parent / "web"


class JsPendingFixTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the JS checks")
    def test_csv_formula_classify_runs_and_select_races(self):
        script = Path(__file__).resolve().parent / "pending_fixes_js_checks.js"
        result = subprocess.run(
            ["node", str(script)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("pending_fixes_js_checks: OK", result.stdout)

    def test_hexview_scroll_uses_one_consistent_offset_model(self):
        source = (WEB_DIR / "hexview.js").read_text(encoding="utf-8")
        self.assertNotIn("HEADER_HEIGHT", source)
        self.assertIn("Math.floor(viewport.scrollTop / ROW_HEIGHT)", source)
        self.assertIn("top + ROW_HEIGHT > viewport.scrollTop + viewport.clientHeight", source)


if __name__ == "__main__":
    unittest.main()
