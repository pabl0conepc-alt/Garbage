"""Testes do módulo garbage_intel.detection_lifecycle (G-0854..G-0875)."""

from __future__ import annotations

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
    "tags": ["attack.execution", "attack.t1059"],
    "detection": {
        "selection": {
            "Image|endswith": "\\cmd.exe",
            "CommandLine|contains": " /c ",
        },
        "filter": {"User": "SYSTEM"},
        "condition": "selection and not filter",
    },
}

POSITIVE = [
    {
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c whoami",
        "User": "alice",
    }
]
NEGATIVE = [
    {
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c whoami",
        "User": "SYSTEM",
    },
    {
        "Image": "C:\\Windows\\System32\\powershell.exe",
        "CommandLine": "cmd.exe /c whoami",
        "User": "alice",
    },
]
DATASET = {
    "name": "cmd-known-events",
    "positive": POSITIVE,
    "negative": NEGATIVE,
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


class DetectionLifecycleTests(RegistryTestCase):
    def test_g0854_run_rule_tests_on_known_synthetic_logs(self) -> None:
        report = dl.run_rule_tests(RULE, DATASET)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["total"], 3)
        self.assertEqual(report["passed"], 3)
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["counts"]["true_positive"], 1)
        self.assertEqual(report["counts"]["true_negative"], 2)
        self.assertTrue(all(item["passed"] for item in report["results"]))

    def test_g0854_invalid_rule_is_reported_without_running(self) -> None:
        broken = dict(RULE)
        broken["detection"] = {"condition": "selection", "filter": {"User": "x"}}
        report = dl.run_rule_tests(broken, DATASET)
        self.assertFalse(report["valid"])
        self.assertTrue(report["errors"])
        self.assertEqual(report["results"], [])

    def test_g0855_register_dataset_linked_to_rule(self) -> None:
        first = dl.register_dataset(RULE["id"], DATASET, registry=self.registry)
        self.assertTrue(first["registered"])
        self.assertEqual(first["counts"], {"positive": 1, "negative": 2})
        self.assertTrue(self.registry.is_file())
        stored = json.loads(self.registry.read_text(encoding="utf-8"))
        entry = stored["datasets"][RULE["id"]][first["dataset_id"]]
        self.assertEqual(entry["name"], DATASET["name"])
        second = dl.register_dataset(RULE["id"], DATASET, registry=self.registry)
        self.assertEqual(second["dataset_id"], first["dataset_id"])
        self.assertEqual(second["previous"]["name"], DATASET["name"])

    def test_g0856_dataset_balance(self) -> None:
        balance = dl.dataset_balance(DATASET)
        self.assertEqual(balance["total"], 3)
        self.assertEqual(balance["positive_ratio"], 0.3333)
        self.assertEqual(balance["negative_ratio"], 0.6667)
        self.assertTrue(balance["balanced"])
        only_positive = dl.dataset_balance({"positive": POSITIVE})
        self.assertEqual(only_positive["warnings"], ["dataset has no negative cases"])
        self.assertIsNone(only_positive["ratio"])

    def test_g0857_expected_false_positives_documentation(self) -> None:
        entries = [
            {
                "context": "serviço de deploy",
                "reason": "usa cmd /c rotineiramente",
                "mitigation": "filtrar por conta de serviço",
            },
            {"context": "auditoria | interna", "reason": "varredura agendada"},
        ]
        report = dl.record_expected_false_positives(
            RULE["id"], entries, registry=self.registry
        )
        self.assertTrue(report["recorded"])
        self.assertEqual(report["entries"][0]["context"], "auditoria | interna")
        self.assertIn("# Falsos positivos esperados", report["document"])
        self.assertIn("auditoria \\| interna", report["document"])
        stored = json.loads(self.registry.read_text(encoding="utf-8"))
        self.assertEqual(len(stored["false_positives"][RULE["id"]]["entries"]), 2)

    def test_g0858_required_log_fields(self) -> None:
        report = dl.required_log_fields(RULE)
        self.assertEqual(
            report["fields"], ["CommandLine", "Image", "User"]
        )
        self.assertEqual(
            report["logsource"],
            {"product": "windows", "category": "process_creation"},
        )
        self.assertIn("endswith", report["modifiers"])
        self.assertEqual(report["by_selection"]["filter"], ["User"])

    def test_g0859_missing_logsource_in_inventory(self) -> None:
        inventory = {
            "logsources": [
                {"product": "windows", "category": "process_creation"},
                {"product": "linux", "category": "process_creation"},
            ]
        }
        alien = json.loads(json.dumps(RULE))
        alien["id"] = "33333333-4444-5555-6666-777777777777"
        alien["logsource"] = {"product": "mainframe", "category": "auth"}
        report = dl.check_logsource_inventory([RULE, alien], inventory)
        self.assertEqual(report["checked"], 2)
        self.assertEqual(report["inventory_size"], 2)
        self.assertEqual([item["rule_id"] for item in report["missing"]], [alien["id"]])
        self.assertEqual([item["rule_id"] for item in report["matched"]], [RULE["id"]])

    def test_g0860_attack_mapping_highlights_stale_tags(self) -> None:
        tagged = json.loads(json.dumps(RULE))
        tagged["tags"] = ["attack.t1059", "attack.t1003", "attack.t9999"]
        techniques = {
            "T1059": {"name": "Command and Scripting", "updated": "2026-01-01T00:00:00Z"},
            "T1003": {
                "name": "Credential Dumping",
                "status": "deprecated",
                "replaced_by": "T1003.001",
            },
        }
        report = dl.attack_mapping(
            tagged, techniques, now="2026-01-10T00:00:00Z", stale_after_days=30
        )
        self.assertEqual(report["counts"]["techniques"], 3)
        by_id = {item["technique_id"]: item for item in report["mappings"]}
        self.assertFalse(by_id["T1059"]["stale"])
        self.assertTrue(by_id["T1003"]["stale"])
        self.assertIn("replaced by T1003.001", by_id["T1003"]["reasons"])
        self.assertTrue(by_id["T9999"]["stale"])
        self.assertEqual(len(report["unknown"]), 1)

    def test_g0861_parse_correlation_rule(self) -> None:
        report = dl.parse_correlation_rule(CORRELATION)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["type"], "event_count")
        self.assertEqual(report["timespan_seconds"], 900)
        self.assertEqual(report["group_by"], ["User", "Computer"])
        old = json.loads(json.dumps(CORRELATION))
        old["spec_version"] = "2.0"
        self.assertFalse(dl.parse_correlation_rule(old)["valid"])

    def test_g0862_correlation_windows(self) -> None:
        windows = dl.correlation_windows(CORRELATION)
        self.assertEqual(windows["timespan_seconds"], 900)
        self.assertIn("group-by: User, Computer", windows["render"])
        self.assertIn("900s", windows["render"])
        invalid = json.loads(json.dumps(CORRELATION))
        invalid.pop("correlation")
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.correlation_windows(invalid)

    def test_g0863_backend_field_matrix(self) -> None:
        matrix = dl.backend_field_matrix(
            [RULE],
            {
                "splunk": {"fields": ["Image"]},
                "elasticsearch": {"fields": ["Image", "CommandLine", "User"]},
            },
        )
        self.assertEqual(matrix["backends"], ["elasticsearch", "splunk"])
        row = {item["field"]: item for item in matrix["rows"]}
        self.assertTrue(row["Image"]["supported_everywhere"])
        self.assertFalse(row["CommandLine"]["support"]["splunk"])
        self.assertEqual(matrix["summary"]["unsupported"], 2)

    def test_g0864_unsupported_condition_operators(self) -> None:
        report = dl.unsupported_condition_operators(
            RULE, {"name": "limited", "operators": ["AND"], "modifiers": []}
        )
        self.assertFalse(report["supported"])
        values = {item["value"] for item in report["unsupported"]}
        self.assertIn("NOT", values)
        self.assertIn("endswith", values)
        self.assertEqual(report["operators_seen"], ["AND", "NOT"])

    def test_g0865_convert_rule_to_supported_backends(self) -> None:
        sql = dl.convert_rule(RULE, "sql")
        self.assertTrue(sql["converted"])
        self.assertIn("SELECT * FROM events WHERE", sql["query"])
        self.assertIn("Image", sql["query"])
        kusto = dl.convert_rule(RULE, "kusto")
        self.assertIn("| where", kusto["query"])
        splunk = dl.convert_rule(RULE, "splunk")
        self.assertTrue(splunk["query"].startswith("index=*"))
        regex_rule = json.loads(json.dumps(RULE))
        regex_rule["detection"]["selection"] = {"Image|re": ".*cmd\\.exe"}
        elastic = dl.convert_rule(regex_rule, "elasticsearch")
        self.assertEqual(elastic["dropped"][0]["field"], "Image")

    def test_g0866_diff_conversion(self) -> None:
        conversion = dl.convert_rule(RULE, "sql")
        report = dl.diff_conversion(RULE, conversion)
        self.assertGreater(report["changes"], 0)
        self.assertIn("--- rule", report["diff_text"])
        self.assertIn("+++ query", report["diff_text"])
        self.assertGreaterEqual(report["similarity"], 0.0)

    def test_g0867_validate_conversion_with_equivalent_fixtures(self) -> None:
        conversion = dl.convert_rule(RULE, "sql")
        report = dl.validate_conversion(RULE, conversion, POSITIVE + NEGATIVE)
        self.assertTrue(report["valid"], report["results"])
        self.assertEqual(report["equivalent"], 3)
        self.assertEqual(report["mismatches"], 0)
        regex_rule = json.loads(json.dumps(RULE))
        regex_rule["detection"]["selection"] = {"Image|re": ".*cmd\\.exe"}
        lossy = dl.convert_rule(regex_rule, "elasticsearch")
        self.assertTrue(lossy["dropped"])
        self.assertTrue(dl.validate_conversion(regex_rule, lossy, POSITIVE)["warnings"])

    def test_g0868_approval_before_package_export(self) -> None:
        dl.change_state(RULE["id"], "test", registry=self.registry)
        approval = dl.approve_rule(
            RULE["id"], "revisão técnica", revision="abc1234", registry=self.registry
        )
        self.assertTrue(approval["approved"])
        other = json.loads(json.dumps(RULE))
        other["id"] = "44444444-5555-6666-7777-888888888888"
        dl.change_state(other["id"], "test", registry=self.registry)
        dl.change_state(other["id"], "approved", registry=self.registry)
        package = dl.export_package([RULE, other], registry=self.registry)
        self.assertEqual(package["counts"], {"included": 1, "excluded": 1})
        self.assertEqual(package["included"][0]["approval"]["revision"], "abc1234")
        self.assertIn("no technical approval recorded", package["excluded"][0]["reasons"])
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.approve_rule(other["id"], "revisão", revision="x", state="draft")

    def test_g0869_lifecycle_state_machine(self) -> None:
        self.assertEqual(
            dl.rule_state(RULE["id"], registry=self.registry)["state"], "draft"
        )
        self.assertEqual(
            dl.change_state(RULE["id"], "test", registry=self.registry)["state"], "test"
        )
        self.assertEqual(
            dl.change_state(RULE["id"], "approved", registry=self.registry)["state"],
            "approved",
        )
        self.assertEqual(
            dl.change_state(RULE["id"], "obsolete", registry=self.registry)["previous"],
            "approved",
        )
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.change_state(RULE["id"], "test", registry=self.registry)
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.change_state("id-inexistente", "approved", registry=self.registry)

    def test_g0870_retirement_justification_when_deployed(self) -> None:
        dl.change_state(RULE["id"], "test", registry=self.registry)
        dl.change_state(RULE["id"], "approved", registry=self.registry)
        dl.change_state(RULE["id"], "obsolete", registry=self.registry)
        dl.change_state(RULE["id"], "draft", registry=self.registry)
        dl.change_state(RULE["id"], "test", registry=self.registry)
        dl.change_state(RULE["id"], "approved", registry=self.registry, deployed=True)
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.retire_rule(RULE["id"], justification="curto", registry=self.registry)
        report = dl.retire_rule(
            RULE["id"],
            justification="substituída por regra T1059.001 validada",
            registry=self.registry,
        )
        self.assertEqual(report["state"], "retired")
        self.assertTrue(report["justification_required"])
        self.assertTrue(report["deployed_before_retirement"])
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.change_state(RULE["id"], "draft", registry=self.registry)

    def test_g0871_import_siem_alerts_and_association(self) -> None:
        alerts = [
            {
                "alert_id": "A-1",
                "rule_id": RULE["id"],
                "timestamp": "2026-01-01T10:00:00Z",
                "severity": "high",
            },
            {
                "alert_id": "A-2",
                "rule_id": RULE["id"],
                "timestamp": "2026-01-01T10:05:00Z",
            },
            {
                "alert_id": "A-1",
                "rule_id": RULE["id"],
                "timestamp": "2026-01-01T10:06:00Z",
            },
            {"alert_id": "A-3", "rule_id": RULE["id"], "timestamp": "não-data"},
        ]
        report = dl.import_siem_alerts(alerts, registry=self.registry)
        self.assertEqual(report["imported"], 2)
        self.assertEqual(report["total_stored"], 2)
        self.assertEqual(len(report["skipped"]), 2)
        self.assertEqual(report["by_rule"], {RULE["id"]: 2})
        self.assertEqual(dl.list_alerts(registry=self.registry)[0]["alert_id"], "A-1")

    def test_g0872_alert_frequency_per_interval(self) -> None:
        alerts = [
            {
                "rule_id": RULE["id"],
                "timestamp": "2026-01-01T10:00:00Z",
            },
            {
                "rule_id": RULE["id"],
                "timestamp": "2026-01-01T10:30:00Z",
            },
            {
                "rule_id": RULE["id"],
                "timestamp": "2026-01-02T09:00:00Z",
            },
        ]
        daily = dl.alert_frequency(alerts)
        self.assertEqual(daily["total_alerts"], 3)
        self.assertEqual(daily["buckets"], ["2026-01-01", "2026-01-02"])
        self.assertEqual(daily["by_rule"][RULE["id"]]["peak"], 2)
        hourly = dl.alert_frequency(alerts, bucket="hour")
        self.assertEqual(len(hourly["buckets"]), 2)
        limited = dl.alert_frequency(
            alerts, bucket="hour", end="2026-01-01T12:00:00Z"
        )
        self.assertEqual(limited["total_alerts"], 2)

    def test_g0873_silent_rules_are_not_classified_as_useless(self) -> None:
        other = json.loads(json.dumps(RULE))
        other["id"] = "55555555-6666-7777-8888-999999999999"
        alerts = [{"rule_id": other["id"], "timestamp": "2026-01-01T00:00:00Z"}]
        report = dl.rules_without_alerts([RULE, other], alerts)
        self.assertEqual(report["silent"], [{"rule_id": RULE["id"], "alerts": 0}])
        self.assertEqual(report["with_alerts"][0]["alerts"], 1)
        self.assertFalse(report["automatic_useless_classification"])
        self.assertEqual(report["classifications"], [])

    def test_g0874_noisy_rules_for_review_only(self) -> None:
        other = json.loads(json.dumps(RULE))
        other["id"] = "66666666-7777-8888-9999-000000000000"
        alerts = [
            {"rule_id": RULE["id"], "timestamp": "2026-01-01T10:00:00Z"},
            {"rule_id": RULE["id"], "timestamp": "2026-01-01T10:10:00Z"},
            {"rule_id": RULE["id"], "timestamp": "2026-01-01T10:20:00Z"},
            {"rule_id": other["id"], "timestamp": "2026-01-02T10:00:00Z"},
        ]
        report = dl.noisy_rules(
            [RULE, other], alerts, threshold=3, window_seconds="30m"
        )
        self.assertEqual(report["window_seconds"], 1800)
        self.assertEqual([item["rule_id"] for item in report["review"]], [RULE["id"]])
        self.assertEqual(report["review"][0]["peak"], 3)
        self.assertEqual([item["rule_id"] for item in report["below"]], [other["id"]])
        self.assertIn("revisão de ruído", report["note"])

    def test_g0875_scoped_expiring_justified_suppressions(self) -> None:
        record = dl.register_suppression(
            RULE["id"],
            {"host": ["srv-01", "srv-02"], "user": "batch"},
            "2026-01-02T00:00:00Z",
            "manutenção programada autorizada",
            now="2026-01-01T00:00:00Z",
            registry=self.registry,
        )
        self.assertEqual(record["scope"]["host"], ["srv-01", "srv-02"])
        stored = dl.list_suppressions(registry=self.registry)
        self.assertEqual(len(stored), 1)
        active = dl.active_suppressions(
            stored, at="2026-01-01T12:00:00Z", rule_id=RULE["id"]
        )
        self.assertEqual(active["counts"], {"active": 1, "expired": 0})
        self.assertEqual(active["active"][0]["remaining_seconds"], 43200)
        expired = dl.active_suppressions(stored, at="2026-01-03T00:00:00Z")
        self.assertEqual(expired["counts"], {"active": 0, "expired": 1})
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.register_suppression(
                RULE["id"], {"host": "srv"}, "2025-01-01T00:00:00Z", "justificativa longa o bastante"
            )
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.register_suppression(
                RULE["id"], {}, "2026-01-02T00:00:00Z", "justificativa longa o bastante"
            )

    def test_bounded_input_validation(self) -> None:
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.run_rule_tests(RULE, {"positive": [{}] * (dl.MAX_EVENTS + 1)})
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.convert_rule(RULE, "backend-inexistente")
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.alert_frequency([], bucket="month")
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.noisy_rules([RULE], [], threshold=0)


if __name__ == "__main__":
    unittest.main()
