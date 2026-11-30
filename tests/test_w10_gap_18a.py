"""Regressões do fechamento de lacunas W10 do bloco G-0851..G-0875."""

from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import detection_lifecycle as dl

RULE = {
    "title": "Execução suspeita de cmd",
    "id": "11111111-2222-3333-4444-555555555555",
    "status": "test",
    "spec_version": "2.0",
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection": {
            "Image|endswith": "\\cmd.exe",
            "CommandLine|contains": " /c ",
        },
        "condition": "selection",
    },
}

CORRELATION = {
    "title": "Múltiplos logins",
    "id": "22222222-3333-4444-5555-666666666666",
    "status": "test",
    "spec_version": "2.1",
    "logsource": {"product": "windows"},
    "correlation": {
        "type": "event_count",
        "timespan": "15m",
        "group-by": ["User", "Computer"],
        "condition": {"gte": 5},
    },
}


class RegistryTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.registry = Path(self.temporary.name) / "records.json"


class Gap18ATests(RegistryTestCase):
    def test_g0861_empty_group_by_is_rejected(self) -> None:
        for empty in ("", [], ["", None]):
            rule = json.loads(json.dumps(CORRELATION))
            rule["correlation"]["group-by"] = empty
            report = dl.parse_correlation_rule(rule)
            self.assertFalse(report["valid"], report)
            self.assertIn("missing correlation.group-by", report["errors"])
            self.assertEqual(report["group_by"], [])
            with self.assertRaises(dl.DetectionLifecycleError):
                dl.correlation_windows(rule)
        self.assertTrue(dl.parse_correlation_rule(CORRELATION)["valid"])

    def test_g0863_single_custom_backend_declaration(self) -> None:
        matrix = dl.backend_field_matrix(
            [RULE], {"name": "custom", "style": "where", "fields": ["Image"]}
        )
        self.assertEqual(matrix["backends"], ["custom"])
        row = {item["field"]: item for item in matrix["rows"]}
        self.assertTrue(row["Image"]["support"]["custom"])
        self.assertFalse(row["CommandLine"]["support"]["custom"])
        self.assertEqual(matrix["summary"]["unsupported"], 1)

    def test_g0863_backend_named_fields_and_string_alias(self) -> None:
        matrix = dl.backend_field_matrix(
            [RULE], {"fields": {"fields": ["Image"]}}
        )
        self.assertEqual(matrix["backends"], ["fields"])
        other = dl.backend_field_matrix([RULE], {"splunk": "splunk"})
        self.assertEqual(other["backends"], ["splunk"])

    def test_g0867_dropped_clause_invalidates_conversion(self) -> None:
        rule = json.loads(json.dumps(RULE))
        rule["detection"] = {
            "selection": {"Image|re": ".*cmd\\.exe"},
            "condition": "selection",
        }
        conversion = dl.convert_rule(rule, "elasticsearch")
        self.assertEqual(len(conversion["dropped"]), 1)
        report = dl.validate_conversion(
            rule,
            conversion,
            [{"Image": "C:\\Windows\\cmd.exe"}, {"Image": "powershell.exe"}],
        )
        self.assertEqual(report["dropped"], 1)
        self.assertFalse(report["valid"])
        self.assertEqual(report["mismatches"], 1)
        self.assertEqual(report["results"][0]["converted_match"], False)
        self.assertTrue(report["warnings"])

    def test_g0867_lossless_conversion_remains_valid(self) -> None:
        conversion = dl.convert_rule(RULE, "sql")
        report = dl.validate_conversion(
            RULE,
            conversion,
            [
                {
                    "Image": "C:\\Windows\\cmd.exe",
                    "CommandLine": "cmd.exe /c whoami",
                },
                {"Image": "powershell.exe", "CommandLine": "whoami"},
            ],
        )
        self.assertEqual(report["dropped"], 0)
        self.assertTrue(report["valid"], report["results"])
        self.assertEqual(report["mismatches"], 0)

    def test_g0868_state_override_cannot_skip_testing(self) -> None:
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.approve_rule(
                RULE["id"], "revisão", revision="abc", state="test",
                registry=self.registry,
            )
        self.assertEqual(
            dl.rule_state(RULE["id"], registry=self.registry)["state"], "draft"
        )
        dl.change_state(RULE["id"], "test", registry=self.registry)
        approved = dl.approve_rule(
            RULE["id"], "revisão", revision="abc", registry=self.registry
        )
        self.assertEqual(approved["state_at_approval"], "test")
        self.assertEqual(
            dl.rule_state(RULE["id"], registry=self.registry)["state"], "approved"
        )
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.approve_rule(
                RULE["id"], "revisão", revision="xyz", state="draft",
                registry=self.registry,
            )

    def test_g0871_malformed_rows_are_skipped_not_fatal(self) -> None:
        alerts = [
            {
                "alert_id": "A-1",
                "rule_id": RULE["id"],
                "timestamp": "2026-01-01T10:00:00Z",
            },
            {
                "alert_id": "",
                "rule_id": RULE["id"],
                "timestamp": "2026-01-01T10:01:00Z",
            },
            {
                "alert_id": "A-2",
                "rule_id": "",
                "timestamp": "2026-01-01T10:02:00Z",
            },
            {
                "alert_id": "A-3",
                "rule_id": RULE["id"],
                "timestamp": "2026-01-01T10:03:00Z",
            },
        ]
        report = dl.import_siem_alerts(alerts, registry=self.registry)
        self.assertEqual(report["imported"], 2)
        self.assertEqual(report["total_stored"], 2)
        self.assertEqual([item["index"] for item in report["skipped"]], [1, 2])
        self.assertEqual(report["by_rule"], {RULE["id"]: 2})
        self.assertEqual(
            [item["alert_id"] for item in dl.list_alerts(registry=self.registry)],
            ["A-1", "A-3"],
        )

    def test_module_remains_stdlib_only_and_offline(self) -> None:
        tree = ast.parse(Path(dl.__file__).read_text(encoding="utf-8"))
        imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        forbidden = {
            "socket", "urllib", "http", "requests", "subprocess",
            "ftplib", "smtplib", "shutil",
        }
        self.assertEqual(imports & forbidden, set())
        self.assertIn("detection_lifecycle", dl.__name__)


if __name__ == "__main__":
    unittest.main()
