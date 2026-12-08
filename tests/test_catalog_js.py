"""Teste de fumaça de web/views-catalog.js via Node.js.

Segue o padrão de tests/test_pending_fixes.py: roda um script node
(tests/catalog_js_checks.js) sem navegador nem rede. O script carrega a
view, verifica o registro de G.views.catalog, renderiza com G.api mockado
e confirma a chamada a /api/catalog/stats. A checagem de sintaxe
(node --check) roda separada para distinguir erro de sintaxe de erro de
execução.
"""

import shutil
import subprocess
import unittest
from pathlib import Path

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
TESTS_DIR = Path(__file__).resolve().parent


class CatalogJsTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the JS checks")
    def test_views_catalog_syntax(self):
        view = WEB_DIR / "views-catalog.js"
        self.assertTrue(view.is_file(), "web/views-catalog.js não existe")
        result = subprocess.run(
            ["node", "--check", str(view)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the JS checks")
    def test_views_catalog_smoke_registers_and_calls_stats(self):
        script = TESTS_DIR / "catalog_js_checks.js"
        result = subprocess.run(
            ["node", str(script)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("catalog_js_checks: OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
