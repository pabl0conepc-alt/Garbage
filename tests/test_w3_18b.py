"""Testes sintéticos e offline do ciclo de vida de detecções (W3-18B)."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import detection_lifecycle as dl


def sample_rule(**changes):
    rule = {
        "id": "11111111-2222-3333-4444-555555555555",
        "title": "Execução suspeita",
        "status": "test",
        "spec_version": "2.0",
        "license": "DRL-1.1",
        "author": "Equipe sintética",
        "source": "catálogo local",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {
            "selection": {"Image|endswith": "\\cmd.exe"},
            "filter": {"User": "SYSTEM"},
            "condition": "selection and not filter",
        },
    }
    rule.update(changes)
    return rule


def sample_package(**changes):
    rules = changes.pop("rules", [sample_rule()])
    package = dl.build_content_package(
        changes.pop("name", "pacote"),
        changes.pop("version", "1.0"),
        changes.pop("environment", "producao"),
        rules,
        generated_at="2026-01-01T00:00:00Z",
    )
    package.update(changes)
    return package


YARA_SOURCE = """\
rule Synthetic_One : tag_one tag_two {
    meta:
        description = "regra sintetica"
        reference = "REF-1"
        author = "Equipe sintetica"
    strings:
        $a = "needle"
        $b = { 4A 4B }
    condition:
        $a or $b
}

rule Synthetic_Two : tag_two {
    meta:
        reference = "REF-2"
    strings:
        $z = "ausente-esta-cadeia"
    condition:
        $z
}
"""


class SuppressionTests(unittest.TestCase):
    def test_g_0876_divergences_are_reported_without_copy_actions(self):
        result = dl.compare_suppressions(
            {
                "producao": [
                    {
                        "rule_id": "R1",
                        "scope": {"host": "host-a"},
                        "expires_at": "2026-02-01",
                        "justification": "manutenção",
                        "owner": "ana",
                    }
                ],
                "homologacao": [
                    {
                        "rule_id": "R1",
                        "scope": {"host": "host-a"},
                        "expires_at": "2026-03-01",
                        "justification": "manutenção",
                        "owner": "ana",
                    }
                ],
            }
        )
        self.assertEqual(result["summary"]["divergent"], 1)
        self.assertEqual(result["entries"][0]["present_in"], ["homologacao", "producao"])
        self.assertEqual(result["entries"][0]["differences"][0]["field"], "expires_at")
        self.assertEqual(result["copy_actions"], [])

    def test_g_0876_environment_specific_suppression(self):
        result = dl.compare_suppressions(
            {
                "producao": [{"rule_id": "R1", "scope": "global"}],
                "homologacao": [],
            }
        )
        self.assertEqual(result["summary"]["environment_specific"], 1)
        self.assertEqual(result["entries"][0]["only_in"], ["producao"])

    def test_g_0876_invalid_entry_and_empty_input(self):
        result = dl.compare_suppressions(
            {"a": [{}, {"rule_id": "R1", "scope": "x"}, {"rule_id": "R1", "scope": "x"}]}
        )
        self.assertEqual(len(result["invalid"]), 2)
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.compare_suppressions({})


class PackageTests(unittest.TestCase):
    def test_g_0877_manifest_is_deterministic(self):
        first = sample_package()
        second = sample_package()
        self.assertEqual(first, second)
        manifest = first["manifest"]
        self.assertEqual(manifest["version"], "1.0")
        self.assertEqual(manifest["environment"], "producao")
        self.assertEqual(manifest["rule_count"], 1)
        self.assertTrue(dl._SHA256.fullmatch(manifest["rules_digest"]))
        self.assertTrue(dl._SHA256.fullmatch(manifest["manifest_digest"]))

    def test_g_0878_release_notes_classify_changes(self):
        old = [sample_rule(), sample_rule(id="R2", title="Segunda")]
        new = [
            sample_rule(level="high"),
            sample_rule(id="R3", title="Terceira"),
        ]
        notes = dl.release_notes(old, new, version="2.0")
        self.assertEqual(notes["version"], "2.0")
        self.assertEqual(notes["summary"], {"added": 1, "modified": 1, "removed": 1, "unchanged": 0})
        modified = notes["modified"][0]
        self.assertTrue(any(change["field"] == "level" for change in modified["changes"]))

    def test_g_0879_manifest_checks_without_files(self):
        report = dl.verify_package(sample_package())
        self.assertTrue(report["integrity"])
        self.assertFalse(report["verified_locally"])
        self.assertEqual([item["status"] for item in report["manifest_checks"]], ["ok", "ok"])
        self.assertEqual(report["files"], [])

    def test_g_0879_detects_altered_and_missing_local_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.json"
            content = b'{"rules": []}'
            path.write_bytes(content)
            expected = hashlib.sha256(content).hexdigest()
            package = {"files": {"rules.json": expected, "absent.json": "0" * 64}}
            report = dl.verify_package(package, base_dir=directory)
            by_path = {item["path"]: item for item in report["files"]}
            self.assertEqual(by_path["rules.json"]["status"], "ok")
            self.assertEqual(by_path["absent.json"]["status"], "missing")
            path.write_bytes(b'{"rules": [1]}')
            report = dl.verify_package(package, base_dir=directory)
            by_path = {item["path"]: item for item in report["files"]}
            self.assertEqual(by_path["rules.json"]["status"], "mismatch")
            self.assertFalse(report["integrity"])

    def test_g_0879_rejects_path_outside_base_dir(self):
        package = {"files": {"../segredo.txt": "0" * 64}}
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.verify_package(package, base_dir=tempfile.gettempdir())


class YaraTests(unittest.TestCase):
    def test_g_0880_tags_meta_references_and_evidence(self):
        result = dl.import_yara_rules(
            YARA_SOURCE,
            evidence={"REF-1": [{"source": "relatorio", "location": "linha 7", "sha256": "abc"}]},
        )
        self.assertEqual(result["rule_count"], 2)
        first, second = result["rules"]
        self.assertEqual(first["name"], "Synthetic_One")
        self.assertEqual(first["tags"], ["tag_one", "tag_two"])
        self.assertEqual(first["references"], ["REF-1"])
        self.assertEqual(first["meta"]["description"], "regra sintetica")
        self.assertEqual(first["strings_count"], 2)
        self.assertEqual(first["evidence"][0]["location"], "linha 7")
        self.assertEqual(second["unmatched_references"], ["REF-2"])
        self.assertTrue(first["has_condition"])

    def test_g_0880_rejects_source_without_rules(self):
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.import_yara_rules("condition: true")

    def test_g_0881_benign_corpus_and_expected_matches(self):
        report = dl.validate_yara_rules(
            YARA_SOURCE,
            benign_corpus=[{"name": "benigno", "data": "texto sem agulha"}],
            test_samples=[
                {"name": "positivo", "data": "needle", "expect": "match"},
                {"name": "negativo", "data": "sem agulha", "expect": "no_match"},
            ],
        )
        self.assertTrue(report["evaluated"])
        self.assertTrue(report["passed"])
        self.assertEqual(report["summary"]["false_positives"], 0)
        self.assertTrue(all(item["status"] == "ok" for item in report["samples"]))

    def test_g_0881_flags_false_positive_and_missed_match(self):
        report = dl.validate_yara_rules(
            'rule A { strings: $a = "needle" condition: $a }',
            benign_corpus=[{"name": "falso-positivo", "data": "needle"}],
            test_samples=[{"name": "perdido", "data": "outro texto", "expect": "match"}],
        )
        self.assertEqual(report["summary"]["false_positives"], 1)
        self.assertEqual(report["summary"]["missed_matches"], 1)
        self.assertFalse(report["passed"])

    def test_g_0881_compile_failure_is_reported_not_raised(self):
        report = dl.validate_yara_rules(
            'rule A { condition: }',
            test_samples=[{"name": "x", "data": "x"}],
        )
        self.assertFalse(report["evaluated"])
        self.assertTrue(report["compile_errors"])

    def test_g_0881_without_samples_does_not_claim_validation(self):
        report = dl.validate_yara_rules(YARA_SOURCE)
        self.assertFalse(report["evaluated"])
        self.assertTrue(report["compile_errors"])


class SigmaAndControlsTests(unittest.TestCase):
    def test_g_0882_coverage_by_source_and_format(self):
        rules = [sample_rule(), sample_rule(id="R2", title="Sem fonte", logsource={"product": "linux"})]
        report = dl.sigma_coverage_report(
            rules,
            [
                {"product": "windows", "category": "process_creation", "formats": ["wineventlog", "json"]}
            ],
        )
        self.assertEqual(report["summary"]["covered"], 1)
        self.assertEqual(report["summary"]["uncovered"], 1)
        self.assertEqual(report["rules"][0]["formats"], ["json", "wineventlog"])
        self.assertIn("wineventlog", report["format_index"])

    def test_g_0883_explicit_and_tag_based_control_mapping(self):
        controls = [
            {"id": "AC-1", "name": "Controle A", "tags": ["execucao"]},
            {"id": "AC-2", "name": "Controle B"},
        ]
        rules = [
            sample_rule(controls=["AC-1"]),
            sample_rule(id="R2", title="Por tag", tags=["ac-2"]),
            sample_rule(id="R3", title="Sem controle"),
        ]
        report = dl.map_controls(rules, controls, mapping={rules[0]["id"]: ["AC-2"]})
        self.assertEqual(report["rules"][0]["controls"], ["AC-1", "AC-2"])
        self.assertEqual(report["rules"][1]["controls"], ["AC-2"])
        self.assertEqual(report["rules"][1]["method"], "tag")
        self.assertEqual(report["unmapped_rules"], [rules[2]["id"]])

    def test_g_0884_parser_catalog_indexes_and_conflicts(self):
        catalog = dl.parser_catalog(
            {
                "splunk": {
                    "parsers": [
                        {"name": "win", "format": "wineventlog", "version": "1", "fields": ["Image", "User"]},
                        {"name": "win", "format": "wineventlog", "version": "1", "fields": ["Image"]},
                    ]
                },
                "elastic": {
                    "parsers": [
                        {"name": "win", "format": "wineventlog", "version": "1", "fields": ["Image"]}
                    ]
                },
            }
        )
        self.assertEqual(len(catalog["parsers"]), 3)
        self.assertEqual(catalog["by_format"]["wineventlog"], ["elastic:win", "splunk:win", "splunk:win"])
        self.assertEqual(catalog["by_field"]["User"], ["splunk:win"])
        self.assertTrue(any(item["kind"] == "duplicate_parser" for item in catalog["conflicts"]))
        self.assertTrue(
            any(item["kind"] == "overlapping_format_version" for item in catalog["conflicts"])
        )


class FieldAndSensorTests(unittest.TestCase):
    def test_g_0885_declared_and_inferred_renames(self):
        report = dl.detect_field_renames(
            [
                {"version": "v1", "fields": ["EventData.Name", "User"]},
                {
                    "version": "v2",
                    "fields": ["EventData.NewName", "UserName"],
                    "renames": [{"from": "User", "to": "UserName"}],
                },
            ]
        )
        transition = report["transitions"][0]
        self.assertEqual(transition["renames"][0]["status"], "declared")
        inferred = [item for item in transition["renames"] if item["status"] == "inferred"]
        self.assertEqual(len(inferred), 1)
        self.assertEqual(inferred[0]["from"], "EventData.Name")
        self.assertLess(inferred[0]["score"], 1.0)

    def test_g_0885_threshold_validation(self):
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.detect_field_renames([], threshold=0)

    def test_g_0886_normalizes_events_and_rule_fields_preserving_originals(self):
        rule = sample_rule(
            detection={
                "selection": {"Image|endswith": "cmd.exe"},
                "condition": "selection",
            }
        )
        event = {"Image": "cmd.exe", "User": "synthetic"}
        report = dl.normalize_fields(
            [event],
            {"Image": "process.name", "User": "user.name"},
            rules=[rule],
            schema="ecs",
        )
        result = report["events"][0]
        self.assertEqual(result["normalized"]["process.name"], "cmd.exe")
        self.assertEqual(result["original"], event)
        self.assertEqual(result["mapped"], [{"from": "Image", "to": "process.name"}, {"from": "User", "to": "user.name"}])
        self.assertIn("process.name|endswith", report["rules"][0]["detection"]["selection"])
        self.assertTrue(report["rule_fields_remapped"])

    def test_g_0886_schema_filter_excludes_other_mappings(self):
        report = dl.normalize_fields(
            [{"Image": "x"}],
            [{"from": "Image", "to": "process.name", "schema": "ecs"}, {"from": "Image", "to": "Process.Name", "schema": "ocsf"}],
            schema="ocsf",
        )
        self.assertEqual(report["mapping"], [("Image", "Process.Name")])
        self.assertEqual(report["events"][0]["normalized"], {"Process.Name": "x"})

    def test_g_0887_sensor_field_mapping_and_conflicts(self):
        report = dl.map_sensor_fields(
            {"zeek": ["id.orig_h", "desconhecido"], "suricata": ["src_ip"]},
            overrides={"suricata": {"campo_local": "source.ip"}},
        )
        self.assertEqual(report["sensors"]["zeek"]["mapping"]["id.orig_h"], "source.ip")
        self.assertEqual(report["sensors"]["zeek"]["unmapped"], ["desconhecido"])
        self.assertEqual(report["sensors"]["suricata"]["observed_fields"], ["src_ip"])
        self.assertTrue(
            any(conflict["internal"] == "source.ip" for conflict in report["conflicts"])
        )
        self.assertTrue(report["by_internal"]["source.ip"])

    def test_g_0888_ids_alerts_preserve_signature_revision_and_raw(self):
        alert = {
            "signature_id": 2020001,
            "rev": 4,
            "timestamp": "2026-01-01T00:00:00Z",
            "sensor": "sensor-a",
            "src_ip": "198.51.100.10",
            "dest_ip": "203.0.113.20",
            "proto": "tcp",
            "metadata": {"attack": ["T1059"]},
        }
        report = dl.import_ids_alerts([alert, {"timestamp": "sem-id"}], source="suricata")
        normalized = report["alerts"][0]
        self.assertEqual(normalized["signature_revision"], "4")
        self.assertEqual(normalized["metadata"], {"attack": ["T1059"]})
        self.assertEqual(normalized["raw"], alert)
        self.assertEqual(normalized["source"], "suricata")
        self.assertEqual(normalized["warnings"], [])
        self.assertEqual(report["summary"]["invalid"], 1)

    def test_g_0889_multi_sensor_flow_comparison(self):
        def alert(sensor, sid):
            return {
                "sensor": sensor,
                "signature_id": sid,
                "signature_revision": "1",
                "timestamp": "2026-01-01T00:00:00Z",
                "flow": {
                    "src_ip": "198.51.100.10",
                    "src_port": 1234,
                    "dst_ip": "203.0.113.20",
                    "dst_port": 443,
                    "proto": "tcp",
                },
            }

        report = dl.compare_sensor_alerts(
            [alert("sensor-a", "1"), alert("sensor-b", "1"), alert("sensor-c", "2")],
            window_seconds=60,
        )
        self.assertEqual(report["summary"]["flows"], 1)
        self.assertEqual(report["flows"][0]["agreement"], "divergent")
        self.assertEqual(len(report["divergent_flows"]), 1)
        self.assertEqual(len(report["flows"][0]["alerts"]), 3)

    def test_g_0890_capture_context_records_declared_versions(self):
        report = dl.capture_context(
            {
                "sensor": "suricata",
                "sensor_version": "7.0",
                "ruleset": "local",
                "ruleset_version": "3",
                "captured_at": "2026-01-01T00:00:00Z",
                "capture_sha256": "a" * 64,
            }
        )
        self.assertTrue(report["completeness"]["complete"])
        self.assertEqual(report["record"]["sensor_version"], "7.0")
        incomplete = dl.capture_context({"sensor": "zeek"})
        self.assertEqual(incomplete["completeness"]["missing"], ["sensor_version", "ruleset", "ruleset_version", "captured_at"])


class GovernanceTests(unittest.TestCase):
    def test_g_0891_drift_between_approved_and_observed(self):
        approved = [sample_rule(), sample_rule(id="R2", title="Antiga")]
        observed = [sample_rule(level="high"), sample_rule(id="R3", title="Nova")]
        report = dl.ruleset_drift(approved, observed)
        self.assertEqual(report["summary"]["unapproved_count"], 1)
        self.assertEqual(report["summary"]["missing_approved"], 1)
        self.assertEqual(report["summary"]["changed"], 1)
        self.assertEqual(report["unapproved"][0]["id"], "R3")

    def test_g_0892_checklist_ready_when_evidence_exists(self):
        package = sample_package()
        rule_id = package["rules"][0]["id"]
        report = dl.update_checklist(
            package,
            approvals=[{"rule_id": rule_id, "approver": "ana", "reviewed_at": "2026-01-01"}],
            tests=[{"rule_id": rule_id, "result": "pass", "dataset": "sintetico"}],
            inventory={"process_creation": {"formats": ["wineventlog"]}},
            attribution=True,
            rationale={rule_id: [{"kind": "threshold", "reason": "ruido", "owner": "ana"}]},
            reviewed_diff={"reviewer": "ana", "at": "2026-01-02"},
        )
        self.assertTrue(report["ready"], report["blocking"])
        self.assertTrue(all(check["status"] == "pass" for check in report["checks"]))

    def test_g_0892_checklist_reports_pending_without_evidence(self):
        report = dl.update_checklist(sample_package())
        self.assertFalse(report["ready"])
        self.assertIn("approvals_recorded", report["blocking"])
        self.assertIn("tests_recorded", report["blocking"])

    def test_g_0893_rationale_for_thresholds_and_exceptions(self):
        rule_id = sample_rule()["id"]
        result = dl.record_rationale(
            [sample_rule()],
            {
                rule_id: [
                    {"kind": "threshold", "reason": "ruido conhecido", "owner": "ana"},
                    {"kind": "exception", "reason": "manutencao", "owner": "ana"},
                ]
            },
        )
        self.assertEqual(result["gaps"][0]["reason"], "ausente ou incompleto")
        self.assertTrue(result["rationales"][rule_id][1]["issues"])
        complete = dl.record_rationale(
            [sample_rule()],
            {
                rule_id: [
                    {
                        "kind": "exception",
                        "reason": "manutencao",
                        "owner": "ana",
                        "expires_at": "2026-02-01",
                    }
                ]
            },
        )
        self.assertEqual(complete["gaps"], [])

    def test_g_0894_fork_preserves_upstream(self):
        original = sample_rule()
        before = copy.deepcopy(original)
        result = dl.fork_rule(
            original,
            fork_id="fork-local-1",
            changes={"title": "Fork local", "level": "high"},
            note="ajuste de ambiente",
        )
        self.assertEqual(original, before)
        self.assertEqual(result["fork"]["title"], "Fork local")
        self.assertEqual(result["fork"]["level"], "high")
        self.assertEqual(result["fork"]["upstream"], original["id"])
        self.assertEqual(result["lineage"]["upstream_digest"], dl._rule_fingerprint(before))
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.fork_rule(original, fork_id="x", changes={"id": "sobrescreve"})

    def test_g_0895_attribution_lists_licenses_and_missing_fields(self):
        package = sample_package(
            rules=[sample_rule(), sample_rule(id="R2", title="Sem licenca", license="", author="")]
        )
        report = dl.attribution_report(package)
        self.assertEqual(report["by_license"]["DRL-1.1"], [sample_rule()["id"]])
        self.assertEqual(report["missing"], ["R2"])
        self.assertTrue(any("licença" in line for line in report["notice_lines"]))


class EquivalenceAndExportTests(unittest.TestCase):
    def test_g_0896_normalized_ast_is_commutative(self):
        first = sample_rule(
            detection={"a": {"F": 1}, "b": {"G": 2}, "condition": "a and b"}
        )
        second = sample_rule(
            detection={"b": {"G": 2}, "a": {"F": 1}, "condition": "b AND a"}
        )
        self.assertEqual(dl.normalize_rule_ast(first)["signature"], dl.normalize_rule_ast(second)["signature"])
        self.assertEqual(dl.normalize_rule_ast(first)["ast_text"], ["and(id(a), id(b))"])

    def test_g_0896_double_negation_and_duplicates_are_simplified(self):
        rule = sample_rule(
            detection={"a": {"F": 1}, "condition": "not not a or a"}
        )
        self.assertEqual(dl.normalize_rule_ast(rule)["ast_text"], ["id(a)"])

    def test_g_0896_comparison_reports_differences(self):
        left = sample_rule(detection={"a": {"F": 1}, "condition": "a"})
        right = sample_rule(detection={"a": {"F": 2}, "condition": "a"})
        report = dl.compare_rule_asts(left, right)
        self.assertFalse(report["equivalent"])
        self.assertEqual(report["differences"][0]["field"], "selections")

    def test_g_0896_invalid_condition_is_not_claimed_equivalent(self):
        rule = sample_rule(detection={"a": {"F": 1}, "condition": "a | count() > 1"})
        report = dl.compare_rule_asts(rule, rule)
        self.assertFalse(report["equivalent"])
        self.assertTrue(report["errors"])

    def test_g_0897_duplicate_detection_with_different_titles(self):
        first = sample_rule()
        renamed = sample_rule(id="R-2", title="Outro nome")
        report = dl.find_duplicate_rules([first, renamed])
        self.assertEqual(report["summary"]["duplicate_groups"], 1)
        self.assertEqual(len(report["duplicates"][0]["members"]), 2)

    def test_g_0898_synthetic_examples_are_deterministic_and_fake(self):
        first = dl.synthetic_log_examples("windows", category="process_creation", count=2)
        second = dl.synthetic_log_examples("windows", category="process_creation", count=2)
        self.assertEqual(first, second)
        self.assertEqual(len(first["events"]), 2)
        self.assertTrue(all(event["synthetic"] for event in first["events"]))
        self.assertIn("198.51.100.10", json.dumps(dl.synthetic_log_examples("suricata")["events"]))
        with self.assertRaises(dl.DetectionLifecycleError):
            dl.synthetic_log_examples("windows", count=0)

    def test_g_0899_sigma_version_compatibility(self):
        rules = [
            sample_rule(),
            sample_rule(id="R2", title="Legado", spec_version="0.21"),
            sample_rule(id="R3", title="Futuro", spec_version="9.9"),
            sample_rule(id="R4", title="Sem versao", spec_version=""),
        ]
        report = dl.sigma_compatibility(rules)
        statuses = {entry["id"]: entry["status"] for entry in report["rules"]}
        self.assertEqual(statuses[rules[0]["id"]], "compatible")
        self.assertEqual(statuses["R2"], "legacy")
        self.assertEqual(statuses["R3"], "unsupported")
        self.assertEqual(statuses["R4"], "unknown")

    def test_g_0900_export_writes_simple_structure(self):
        package = sample_package()
        with tempfile.TemporaryDirectory() as directory:
            result = dl.export_package(package, tests=[sample_rule(id="T1", title="Teste")], output_dir=directory)
            export = result["export"]
            self.assertEqual(len(export["rules"]), 1)
            self.assertEqual(len(export["tests"]), 1)
            self.assertEqual(set(export["files"]), {"manifest.json", "rules.json", "tests.json"})
            self.assertEqual(len(result["written"]), 3)
            for name in export["files"]:
                self.assertTrue((Path(directory) / name).is_file())
            verified = dl.verify_package(export, base_dir=directory)
            self.assertTrue(verified["integrity"], verified["files"])
            self.assertTrue(all(item["status"] == "ok" for item in verified["files"]))
            reexported = dl.export_package(package, tests=[sample_rule(id="T1", title="Teste")])
            self.assertEqual(export, reexported["export"])

    def test_g_0900_export_is_read_only_without_output_dir(self):
        result = dl.export_package(sample_package())
        self.assertEqual(result["written"], [])


if __name__ == "__main__":
    unittest.main()
