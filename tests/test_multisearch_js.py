"""Teste de fumaça de web/views-multisearch.js via Node.js.

Segue o padrão de tests/test_catalog_js.py: roda um script node
(tests/multisearch_js_checks.js) sem navegador nem rede. O script carrega a
view, verifica o registro de G.views.multisearch, confere no fonte o título
do painel "Menções ao número na web" e o fetch POST para
/api/intel/phone-mentions, e renderiza a view com G.api mockado para
confirmar que o painel só dispara para telefone, após o run principal, e
que mostra menções, "Sem ocorrência" e os status de cada fonte. A checagem
de sintaxe (node --check) roda separada para distinguir erro de sintaxe de
erro de execução.
"""

import shutil
import subprocess
import unittest
from pathlib import Path

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
TESTS_DIR = Path(__file__).resolve().parent


class MultisearchJsTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the JS checks")
    def test_views_multisearch_syntax(self):
        view = WEB_DIR / "views-multisearch.js"
        self.assertTrue(view.is_file(), "web/views-multisearch.js não existe")
        result = subprocess.run(
            ["node", "--check", str(view)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the JS checks")
    def test_views_multisearch_phone_mentions_panel(self):
        script = TESTS_DIR / "multisearch_js_checks.js"
        result = subprocess.run(
            ["node", str(script)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("multisearch_js_checks: OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
