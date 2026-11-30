"""Regression tests for the 21 open findings of ``docs/W6_REVIEW_04.md``.

Everything is offline, stdlib-only and uses synthetic records only.  The tests
here are additive: existing W3/W6 suites are left untouched.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import (
    acquisition,
    acquisition_ops,
    acquisition_workflow,
    cloud_native_audit,
    data_governance,
    detection_lifecycle as dl,
    forensic_acquisition,
    hunt_timeline as ht,
    hunt_workbench as hw,
    iac_code_audit,
    incident_model,
    incident_ops,
    ir_dossier as ir,
    local_app_artifacts,
    mobile_backup,
    runtime_reliability,
    supply_chain,
    validation,
    vuln_lifecycle,
)
from garbage_intel.errors import ValidationError


def dossier() -> ir.IRDossier:
    return ir.IRDossier(
        incident_id="INC-W8-01",
        title="Exercício declarado",
        scope="Serviço local sintético",
    )


def ops_workspace() -> incident_ops.IncidentOperations:
    return incident_ops.IncidentOperations(id="INC-W8-01", category="phishing")


def sample_rule() -> dict:
    return {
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
            "condition": "selection",
        },
    }


class W5_07DetectionRegistryTests(unittest.TestCase):
    """#6, #14, #16, #17: corrupted registry and package verification."""

    def registry(self, **changes):
        payload = {
            "version": 1,
            "datasets": {},
            "false_positives": {},
            "approvals": {},
            "states": {},
            "alerts": [],
            "suppressions": [],
        }
        payload.update(changes)
        return payload

    def test_corrupted_alert_entry_raises_lifecycle_error(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "records.json"
            path.write_text(
                json.dumps(self.registry(alerts=[{}])), encoding="utf-8"
            )
            with self.assertRaises(dl.DetectionLifecycleError):
                dl.import_siem_alerts(
                    [{"id": "A-1", "rule_id": "R1", "timestamp": "2026-01-01T00:00:00Z"}],
                    registry=path,
                )
            with self.assertRaises(dl.DetectionLifecycleError):
                dl.list_alerts(registry=path)

    def test_corrupted_state_entry_raises_lifecycle_error(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "records.json"
            path.write_text(
                json.dumps(self.registry(states={"R1": "corrupted"})), encoding="utf-8"
            )
            with self.assertRaises(dl.DetectionLifecycleError):
                dl.rule_state("R1", registry=path)
            with self.assertRaises(dl.DetectionLifecycleError):
                dl.approve_rule(
                    "R1", "reviewer", revision="rev-1", state="test", registry=path
                )

    def test_write_refuses_registry_above_the_read_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "records.json"
            payload = self.registry(
                states={"R1": {"state": "draft", "note": "x" * (5 * 1024 * 1024)}}
            )
            with self.assertRaises(dl.DetectionLifecycleError):
                dl._write_records(payload, path)
            self.assertFalse(path.exists())

    def test_registry_path_rejects_non_path_values(self):
        for bad in (123, [], {"a": 1}, 4.5):
            with self.subTest(value=bad), self.assertRaises(dl.DetectionLifecycleError):
                dl._registry_path(bad)
        self.assertEqual(dl._registry_path(None), dl._registry_path(""))

    def test_verify_package_accepts_the_export_envelope(self):
        package = dl.build_content_package("pacote", "1.0", "producao", [sample_rule()])
        exported = dl.export_package(package)
        report = dl.verify_package(exported)
        self.assertEqual(len(report["files"]), 3)
        self.assertEqual(len(report["manifest_checks"]), 2)
        self.assertTrue(report["integrity"])
        tampered = json.loads(json.dumps(exported))
        tampered["export"]["manifest"]["rules_digest"] = "0" * 64
        self.assertFalse(dl.verify_package(tampered)["integrity"])


class W5_07SigmaAndExportTests(unittest.TestCase):
    """#7, #8: Sigma ``|all`` semantics and documented export limits."""

    def test_all_modifier_requires_every_field_value_to_match(self):
        clause = {"field": "Image", "values": ["cmd.exe"], "modifiers": ["all"]}
        self.assertFalse(dl._eval_clause(clause, {"Image": ["cmd.exe", "evil.exe"]}))
        self.assertTrue(dl._eval_clause(clause, {"Image": ["cmd.exe"]}))
        self.assertTrue(
            dl._eval_clause(
                {"field": "Image", "values": ["a.exe", "b.exe"], "modifiers": ["all"]},
                {"Image": ["a.exe", "b.exe"]},
            )
        )

    def test_aggregate_export_stays_within_documented_row_limit(self):
        records = [{"field": f"v-{index}"} for index in range(hw.MAX_ROWS + 1)]
        with self.assertRaises(hw.WorkbenchError):
            hw.aggregate_export(records, ["field"])
        self.assertEqual(
            len(hw.aggregate_export(records[: hw.MAX_ROWS], ["field"]).rows),
            hw.MAX_ROWS,
        )

    def test_record_export_stays_within_documented_byte_limit(self):
        records = [{"payload": "x" * 200} for _ in range(9_000)]
        with self.assertRaises(hw.WorkbenchError):
            hw.export_hunt_records(records)
        self.assertEqual(
            len(hw.export_hunt_records(records[:10])["records"]), 10
        )


class W5_07HuntAndIncidentTests(unittest.TestCase):
    """#9, #10, #11, #12, #13, #15: timelines, history and gates."""

    def test_confirm_root_cause_requires_a_validated_hypothesis(self):
        item = ops_workspace()
        incident_ops.record_retrospective(item, technical_cause="causa técnica")
        with self.assertRaises(ValidationError):
            incident_ops.confirm_root_cause(item, "Falha de disco", "note://raiz")
        incident_ops.add_hypothesis(item, "h1", "Falha de disco")
        with self.assertRaises(ValidationError):
            incident_ops.confirm_root_cause(item, "Falha de disco", "note://raiz")
        incident_ops.set_hypothesis_status(item, "h1", "validated")
        self.assertEqual(
            incident_ops.confirm_root_cause(item, "Falha de disco", "note://raiz"),
            "Falha de disco",
        )

    def test_offset_layer_display_fields_agree(self):
        events = [ht.event("e1", "src", "2026-01-01T00:00:10Z")]
        layer = ht.create_offset_layer(events, {"src": 5.0})
        entry = ht.render_timeline(events, layer=layer)["events"][0]
        self.assertTrue(entry["offset_applied"])
        self.assertEqual(entry["display"], layer.entries[0]["display"])
        self.assertEqual(entry["display_utc"], layer.entries[0]["display_utc"])
        self.assertEqual(entry["interval"]["start"], layer.entries[0]["interval_start"])

    def test_numeric_epoch_precision_ignores_a_trailing_dot_zero(self):
        integer = ht.parse_timestamp(1700000000)
        floating = ht.parse_timestamp(1700000000.0)
        self.assertEqual(integer.precision, "second")
        self.assertEqual(floating.precision, "second")
        self.assertEqual(ht.parse_timestamp(1700000000.125).precision, "ms")

    def test_query_history_from_json_is_strict(self):
        store = hw.new_versioned_query("q1")
        hw.add_query_version(store, "count event_id = 1")
        restored = hw.VersionedQuery.from_json(store.to_json())
        self.assertEqual(restored.versions[0].statement, "count event_id = 1")
        for payload in (
            '{"version": 1, "query_id": "q1", "versions": {}}',
            '{"version": 1, "query_id": "q1", "versions": [1]}',
            json.dumps(
                {
                    **json.loads(store.to_json()),
                    "versions": [
                        {**json.loads(store.to_json())["versions"][0], "digest": "0" * 64}
                    ],
                }
            ),
        ):
            with self.subTest(payload=payload[:60]), self.assertRaises(hw.WorkbenchError):
                hw.VersionedQuery.from_json(payload)

    def test_hunt_index_from_json_rejects_empty_and_malformed_entries(self):
        index = hw.HuntIndex()
        hw.add_index_entry(index, "Firewall", ["windows"], entry_id="e1")
        restored = hw.HuntIndex.from_json(index.to_json())
        self.assertEqual(restored.entries[0].entry_id, "e1")
        for payload in (
            '{"version": 1, "entries": {}}',
            '{"version": 1, "entries": [1]}',
        ):
            with self.subTest(payload=payload), self.assertRaises(hw.WorkbenchError):
                hw.HuntIndex.from_json(payload)

    def test_dossier_json_round_trip_and_strict_header(self):
        item = dossier()
        self.assertEqual(ir.IRDossier.from_json(item.to_json()).to_dict(), item.to_dict())
        with self.assertRaises(ValidationError):
            ir.IRDossier.from_json(
                json.dumps({**item.to_dict(), "format": "unknown"})
            )
        with self.assertRaises(ValidationError):
            ir.IRDossier.from_json(
                json.dumps({**item.to_dict(), "version": 99})
            )

    def test_preservation_gate_requires_real_booleans(self):
        with self.assertRaises(ValidationError):
            ir.preservation_gate(
                "srv", "desligar", evidence_present="no",
                volatile_at_risk=False, authorization_ref="note://auth",
                preserved_ref="BK-1",
            )
        self.assertEqual(
            ir.preservation_gate(
                "srv", "desligar", evidence_present=False,
                volatile_at_risk=True, authorization_ref="note://auth",
                preserved_ref="BK-1",
            )["recommendation"],
            "preserve_before_action",
        )


class W5_09DisambiguationTests(unittest.TestCase):
    """The eight remaining name collisions are renamed *with aliases*."""

    COLLISIONS = (
        (acquisition_ops, "AcquisitionRetentionPolicy", "RetentionPolicy"),
        (data_governance, "DataRetentionPolicy", "RetentionPolicy"),
        (vuln_lifecycle, "VulnDependencyNode", "DependencyNode"),
        (supply_chain, "SbomDependencyNode", "DependencyNode"),
        (hw, "HuntIndexEntry", "IndexEntry"),
        (supply_chain, "ComponentIndexEntry", "IndexEntry"),
        (acquisition_ops, "verify_acquisition_package", "verify_package"),
        (dl, "verify_detection_package", "verify_package"),
        (cloud_native_audit, "analyze_compose_references", "analyze_compose"),
        (iac_code_audit, "analyze_compose_exposure", "analyze_compose"),
        (mobile_backup, "backup_coverage_report", "coverage_report"),
        (vuln_lifecycle, "vuln_coverage_report", "coverage_report"),
        (local_app_artifacts, "artifact_sqlite_integrity", "sqlite_integrity"),
        (runtime_reliability, "check_sqlite_integrity", "sqlite_integrity"),
        (acquisition, "acquisition_to_json", "to_json"),
        (acquisition_workflow, "workflow_to_json", "to_json"),
        (forensic_acquisition, "forensic_acquisition_to_json", "to_json"),
    )

    def test_canonical_names_and_compat_aliases_are_both_exported(self):
        for module, canonical, legacy in self.COLLISIONS:
            with self.subTest(module=module.__name__, name=canonical):
                self.assertTrue(hasattr(module, canonical))
                self.assertTrue(hasattr(module, legacy))
                self.assertIs(getattr(module, canonical), getattr(module, legacy))
                declared = getattr(module, "__all__", None)
                if declared is not None:
                    self.assertIn(canonical, declared)
                    self.assertIn(legacy, declared)

    def test_distinct_models_are_not_silently_merged(self):
        self.assertIsNot(
            acquisition_ops.AcquisitionRetentionPolicy,
            data_governance.DataRetentionPolicy,
        )
        self.assertIsNot(vuln_lifecycle.VulnDependencyNode, supply_chain.SbomDependencyNode)
        self.assertIsNot(hw.HuntIndexEntry, supply_chain.ComponentIndexEntry)
        self.assertIsNot(dl.verify_detection_package, acquisition_ops.verify_acquisition_package)
        self.assertIsNot(cloud_native_audit.analyze_compose_references, iac_code_audit.analyze_compose_exposure)

    def test_serialisation_helpers_are_shared(self):
        record = acquisition.AcquisitionSource("Acme", "Disk", "SN-1", 1_000_000)
        self.assertEqual(
            acquisition.acquisition_to_json(record),
            validation.json_records(record, (acquisition.AcquisitionSource,), "acquisition record"),
        )
        incident = incident_model.Incident(
            id="INC", title="T", category="phishing", scope="local", impact="declared"
        )
        self.assertEqual(
            incident.to_json(), validation.JsonRecordMixin.to_json(incident)
        )
        self.assertEqual(
            json.loads(validation.json_payload({"b": 1, "a": 2})),
            {"a": 2, "b": 1},
        )


if __name__ == "__main__":
    unittest.main()
