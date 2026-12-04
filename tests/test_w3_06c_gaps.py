"""Regressões da auditoria W10 do bloco G-0285..G-0300 (W3-06C).

Cobre as cinco dimensões verificadas por ID (implementação, documentação,
teste, fronteira offline e não-objetivo), além das lacunas corrigidas:

* G-0288 -- `index_version` de pacotes em exportação JSON ausente do resumo;
* G-0292/G-0299 -- caminhos de diretório pessoal devolvidos sem máscara;
* G-0294/G-0300 -- janela temporal ignorada em colunas de tempo numéricas;
* G-0300 -- Electron detectado pelo nome do arquivo, sem marcador.

Todos os artefatos são sintéticos e criados em diretórios temporários.
"""

import ast
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from datetime import datetime, timezone

from garbage_intel import (
    browser_artifacts,
    browser_local_artifacts,
    browser_profile_artifacts,
    local_app_artifacts as laa,
)
from garbage_intel.errors import ValidationError

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "garbage_intel" / "local_app_artifacts.py").read_text(encoding="utf-8")
W3_DOC = (ROOT / "docs" / "W3_06C.md").read_text(encoding="utf-8")
AUDIT_DOC = ROOT / "docs" / "W10_GAP_06C.md"

IDS = [f"G-{number:04d}" for number in range(285, 301)]
IMPLEMENTATIONS = {
    "G-0285": "parse_sync_log",
    "G-0286": "parse_sync_log",
    "G-0287": "parse_git_log",
    "G-0288": "parse_package_cache",
    "G-0289": "parse_proxy_export",
    "G-0290": "parse_email_failure_log",
    "G-0291": "clock_skew_report",
    "G-0292": "relevant_apps_report",
    "G-0293": "NavigationMaskPolicy",
    "G-0294": "ImportWindow",
    "G-0295": "read_sqlite_rows",
    "G-0296": "sqlite_schema_info",
    "G-0297": "write_fixture_profile",
    "G-0298": "sqlite_integrity",
    "G-0299": "aggregate_report",
    "G-0300": "BrowserAdapter",
}
FIXTURE_TIME = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)


class DocumentationCoverageTests(unittest.TestCase):
    def test_all_ids_are_documented_in_w3_doc(self):
        for identifier in IDS:
            with self.subTest(identifier=identifier):
                self.assertIn(identifier, W3_DOC)

    def test_audit_document_has_a_row_with_non_goal_for_every_id(self):
        self.assertTrue(AUDIT_DOC.is_file())
        rows = {}
        for line in AUDIT_DOC.read_text(encoding="utf-8").splitlines():
            if not line.startswith("| G-"):
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            self.assertGreaterEqual(len(cells), 7, line)
            rows[cells[0]] = cells
        self.assertEqual(set(rows), set(IDS))
        for identifier, cells in rows.items():
            with self.subTest(identifier=identifier):
                self.assertTrue(cells[5], f"missing non-goal for {identifier}")
                self.assertTrue(cells[6], f"missing verdict for {identifier}")


class ImplementationCoverageTests(unittest.TestCase):
    def test_every_id_maps_to_a_public_callable(self):
        self.assertEqual(set(IMPLEMENTATIONS), set(IDS))
        for identifier, name in IMPLEMENTATIONS.items():
            with self.subTest(identifier=identifier):
                self.assertIn(name, laa.__all__)
                self.assertTrue(callable(getattr(laa, name)))

    def test_no_duplicate_implementation_in_adjacent_modules(self):
        names = set(IMPLEMENTATIONS.values())
        for module in (
            browser_artifacts,
            browser_local_artifacts,
            browser_profile_artifacts,
        ):
            with self.subTest(module=module.__name__):
                self.assertFalse(names.intersection(getattr(module, "__all__", ())))
                for name in names:
                    self.assertFalse(hasattr(module, name))


class OfflineBoundaryTests(unittest.TestCase):
    def test_imports_are_standard_library_only(self):
        allowed = {
            "__future__",
            "errors",
            "fnmatch",
            "json",
            "os",
            "re",
            "sqlite3",
            "collections",
            "contextlib",
            "dataclasses",
            "datetime",
            "pathlib",
            "typing",
            "urllib.parse",
        }
        tree = ast.parse(SOURCE)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertTrue(imported)
        self.assertLessEqual(imported, allowed)

    def test_no_network_or_process_calls(self):
        forbidden = {
            "urlopen",
            "socket",
            "system",
            "popen",
            "Popen",
            "run",
            "check_output",
            "requests",
        }
        for node in ast.walk(ast.parse(SOURCE)):
            if isinstance(node, ast.Call):
                function = node.func
                name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
                self.assertNotIn(name, forbidden, f"forbidden call at line {node.lineno}")
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, forbidden, f"forbidden name at line {node.lineno}")


class GapRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = pathlib.Path(self.temp_dir.name)
        self.paths = laa.write_fixture_profile(self.directory)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_g0288_index_version_from_json_packages(self):
        payload = {"packages": [{"name": "fixture", "version": "1", "index_version": "7"}]}
        target = self.directory / "export.json"
        target.write_text(json.dumps(payload), encoding="utf-8")
        report = laa.parse_package_cache(target)
        self.assertEqual(report["summary"]["index_versions"], ["7"])

    def test_g0292_inventory_masks_personal_directories(self):
        fake_home = self.directory / "home" / "analyst"
        fake_home.mkdir(parents=True)
        (fake_home / "Sync.log").write_text("fictitious", encoding="utf-8")
        report = laa.relevant_apps_report(fake_home)
        payload = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("analyst", payload)
        # The mask keeps the platform separator (``\home\~`` on Windows).
        masked_home = f"{os.sep}home{os.sep}~"
        self.assertIn(masked_home, report["root"])
        self.assertIn(masked_home, report["apps"][0]["path"])
        self.assertNotIn("analyst", report["read"]["query"])

    def test_g0299_aggregate_masks_path_metadata(self):
        report = {
            "read": {"path": "/home/analyst/History"},
            "schema_version": {"path": r"C:\Users\analyst\History"},
            "root": "/Users/analyst/profile",
            "records": [{"url": "https://example.invalid/token"}],
        }
        compact = laa.aggregate_report(report)
        payload = json.dumps(compact, ensure_ascii=False)
        self.assertNotIn("analyst", payload)
        self.assertEqual(compact["read"]["path"], "/home/~/History")
        self.assertEqual(compact["schema_version"]["path"], r"C:\Users\~\History")
        self.assertNotIn("records", compact)

    def test_g0294_window_filters_numeric_epoch_columns(self):
        future = laa.read_browser_history(
            self.paths["history"], window=laa.ImportWindow(start="2027-01-01T00:00:00Z")
        )
        past = laa.read_browser_history(
            self.paths["history"], window=laa.ImportWindow(end="2025-01-01T00:00:00Z")
        )
        inside = laa.read_browser_history(
            self.paths["history"], window=laa.ImportWindow(start="2026-01-01T00:00:00Z")
        )
        self.assertEqual(future["records"], [])
        self.assertEqual(past["records"], [])
        self.assertEqual(len(inside["records"]), 1)
        direct = laa.read_sqlite_rows(
            self.paths["history"],
            "SELECT visit_time AS timestamp FROM visits",
            time_column="timestamp",
            epoch="chromium_us",
            window=laa.ImportWindow(start="2027-01-01T00:00:00Z"),
        )
        self.assertEqual(direct["rows"], [])
        with self.assertRaises(ValidationError):
            laa.read_sqlite_rows(
                self.paths["history"],
                "SELECT visit_time AS timestamp FROM visits",
                time_column="timestamp",
                epoch="not_an_epoch",
            )

    def test_g0300_electron_requires_marker_not_file_name(self):
        renamed = self.directory / "electron-History.sqlite"
        shutil.copy(self.paths["history"], renamed)
        self.assertEqual(laa.detect_family(renamed), "chromium")
        self.assertEqual(laa.sqlite_schema_info(renamed)["family"], "chromium")
        self.assertEqual(laa.detect_family(self.paths["history"]), "chromium")
        electron = laa.write_fixture_profile(self.directory / "electron", family="electron")
        self.assertEqual(laa.detect_family(electron["history"]), "electron")

    def test_non_goals_remain_enforced(self):
        report = laa.parse_sync_log(self.paths["sync_log"])
        self.assertEqual(report["source"], "sync")
        self.assertNotIn("SECRET123", json.dumps(report, ensure_ascii=False))
        git = laa.parse_git_log(self.paths["git_log"])
        self.assertNotIn("Analista Ficticio", json.dumps(git, ensure_ascii=False))
        browser = laa.read_browser_history(
            self.paths["history"], policy=laa.NavigationMaskPolicy()
        )
        self.assertNotIn("SECRET123", json.dumps(browser, ensure_ascii=False))
        self.assertIn("example.invalid", json.dumps(browser, ensure_ascii=False))
        with self.assertRaises(ValidationError):
            laa.read_sqlite_rows(self.paths["history"], "DELETE FROM visits")


if __name__ == "__main__":
    unittest.main()
