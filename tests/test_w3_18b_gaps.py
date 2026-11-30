"""Regressões da auditoria W10 do bloco G-0876..G-0900 (W3-18B).

Stdlib-only, offline. Nenhum arquivo real é lido além do próprio checkout e
nenhum diretório é criado fora de ``tempfile.TemporaryDirectory``.
"""

from __future__ import annotations

import ast
import copy
import pathlib
import unittest

from garbage_intel import detection_lifecycle as dl

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_IDS = [f"G-{number:04d}" for number in range(876, 901)]
_PUBLIC = (
    "compare_suppressions",
    "build_content_package",
    "release_notes",
    "verify_package",
    "import_yara_rules",
    "validate_yara_rules",
    "sigma_coverage_report",
    "map_controls",
    "parser_catalog",
    "detect_field_renames",
    "normalize_fields",
    "map_sensor_fields",
    "import_ids_alerts",
    "compare_sensor_alerts",
    "capture_context",
    "ruleset_drift",
    "update_checklist",
    "record_rationale",
    "fork_rule",
    "attribution_report",
    "normalize_rule_ast",
    "compare_rule_asts",
    "find_duplicate_rules",
    "synthetic_log_examples",
    "sigma_compatibility",
    "export_package",
)
_FORBIDDEN_IMPORTS = {
    "socket",
    "urllib",
    "requests",
    "subprocess",
    "http",
    "ftplib",
    "paramiko",
    "shutil",
}


def _rule(**changes):
    rule = {
        "id": "11111111-2222-3333-4444-555555555555",
        "title": "Execução suspeita",
        "spec_version": "2.0",
        "license": "DRL-1.1",
        "author": "Equipe sintética",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {
            "selection": {"Image|endswith": "\\cmd.exe"},
            "condition": "selection",
        },
    }
    rule.update(changes)
    return rule


class CoverageAndBoundaryTests(unittest.TestCase):
    def test_all_25_ids_are_documented_and_tested(self):
        doc = (_ROOT / "docs" / "W3_18B.md").read_text(encoding="utf-8")
        tests = (_ROOT / "tests" / "test_w3_18b.py").read_text(encoding="utf-8")
        for identifier in _IDS:
            with self.subTest(id=identifier):
                self.assertIn(identifier, doc)
                self.assertIn("g_" + identifier.lower().replace("g-", ""), tests)
        for name in _PUBLIC:
            self.assertTrue(callable(getattr(dl, name)), name)

    def test_offline_import_boundary(self):
        path = _ROOT / "garbage_intel" / "detection_lifecycle.py"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & _FORBIDDEN_IMPORTS, sorted(imported & _FORBIDDEN_IMPORTS))

    def test_non_objectives_remain_explicit(self):
        divergence = dl.compare_suppressions(
            {"a": [{"rule_id": "R1", "scope": "global", "owner": "ana"}],
             "b": [{"rule_id": "R1", "scope": "global", "owner": "bruno"}]}
        )
        self.assertEqual(divergence["copy_actions"], [])

        rules = [_rule(), _rule(id="R-2", title="Outro nome")]
        original = copy.deepcopy(rules)
        self.assertEqual(
            dl.find_duplicate_rules(rules)["summary"]["duplicate_groups"], 1
        )
        self.assertEqual(rules, original)

        package = dl.build_content_package("p", "1", "env", [_rule()])
        checklist = dl.update_checklist(package)
        self.assertFalse(checklist["ready"])
        self.assertIn("approvals_recorded", checklist["blocking"])

        self.assertEqual(dl.verify_package(package)["verified_locally"], False)
        self.assertEqual(
            [item["status"] for item in dl.verify_package(package)["files"]], []
        )
        synthetic = dl.synthetic_log_examples("suricata")["events"]
        self.assertTrue(all(event["synthetic"] for event in synthetic))
        self.assertIn("198.51.100.10", str(synthetic))
        self.assertIn("203.0.113.20", str(synthetic))


class GapRegressionTests(unittest.TestCase):
    def test_g0880_tag_keyed_evidence_and_all_reference_keys_are_preserved(self):
        source = (
            'rule A : tag_one {\n'
            '    meta:\n'
            '        reference = "REF-1"\n'
            '    strings:\n'
            '        $a = "x"\n'
            '    condition:\n'
            '        $a\n'
            '}\n'
        )
        result = dl.import_yara_rules(
            source,
            evidence={
                "REF-1": [{"source": "relatorio", "location": "linha 7"}],
                "tag_one": [{"source": "inventario", "location": "linha 9"}],
                "A": [{"source": "rufa", "location": "linha 11"}],
            },
        )
        found = {(item["reference"], item["source"]) for item in result["rules"][0]["evidence"]}
        self.assertIn(("REF-1", "relatorio"), found)
        self.assertIn(("tag_one", "inventario"), found)
        self.assertNotIn(("A", "rufa"), found)
        self.assertEqual(result["rules"][0]["unmatched_references"], [])
        via = {
            item["reference"]: item["matched_by"]
            for item in result["rules"][0]["evidence"]
        }
        self.assertEqual(via["REF-1"], "reference")
        self.assertEqual(via["tag_one"], "tag")

    def test_g0882_partial_coverage_ignores_inventory_order(self):
        rules = [_rule(logsource={"product": "windows"})]
        first = dl.sigma_coverage_report(
            rules,
            {
                "win-a": {"product": "windows", "formats": ["wineventlog"]},
                "win-b": {"product": "windows", "formats": ["json"]},
            },
        )
        second = dl.sigma_coverage_report(
            rules,
            {
                "win-b": {"product": "windows", "formats": ["json"]},
                "win-a": {"product": "windows", "formats": ["wineventlog"]},
            },
        )
        self.assertEqual(first["rules"][0]["match_type"], "partial")
        self.assertEqual(first["rules"][0]["formats"], ["wineventlog"])
        self.assertEqual(first, second)

    def test_g0887_conflicts_ignore_override_order(self):
        first = dl.map_sensor_fields(
            overrides={"zeek": {"a": "X", "b": "X", "c": "Y", "d": "Y"}}
        )
        second = dl.map_sensor_fields(
            overrides={"zeek": {"d": "Y", "c": "Y", "b": "X", "a": "X"}}
        )
        self.assertEqual(first["conflicts"], second["conflicts"])
        self.assertEqual(
            [item["internal"] for item in first["conflicts"]], ["X", "Y"]
        )

    def test_g0889_non_scalar_alert_fields_raise_lifecycle_error(self):
        alert = {"sensor": {"name": "suricata"}, "signature_id": "1"}
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.compare_sensor_alerts([alert])
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.compare_sensor_alerts(
                [{"sensor": "a", "signature_revision": ["1"], "signature_id": "1"}]
            )

    def test_g0895_malformed_manifest_is_ignored_not_crashed(self):
        for manifest in (None, "x", 1, [], True):
            with self.subTest(manifest=manifest):
                report = dl.attribution_report(
                    {"manifest": manifest, "rules": [_rule()]}
                )
                self.assertEqual(report["package"]["name"], "")
                self.assertEqual(report["missing"], [])

    def test_g0900_both_export_variants_are_exported_once(self):
        entries = list(dl.__all__)
        self.assertEqual(len(entries), len(set(entries)))
        self.assertIn("export_package", entries)
        self.assertIn("export_package__w3_18a", entries)
        self.assertEqual(entries.count("export_package__w3_18b"), 1)
        self.assertTrue(callable(dl.export_package__w3_18a))
        self.assertTrue(callable(dl.export_package__w3_18b))


if __name__ == "__main__":
    unittest.main()
