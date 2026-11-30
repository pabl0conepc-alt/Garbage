"""Regressões do W6-FIX-05 (w3-20a, w3-19c, w3-18a, w3-20b).

Quatro bugs confirmados em docs/W4_AUDIT_07.md: crescimento 2^n do histórico de
retenção, digest de fixture nunca fixado no replay, validação que reavalia os
predicados originais em vez dos renderizados, e dependências não declaradas que
não bloqueiam a recuperação. Somente stdlib, sem rede e sem efeitos externos.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from garbage_intel import detection_lifecycle as dl
from garbage_intel import hunt_workbench as hw
from garbage_intel import incident_ops as io
from garbage_intel import ir_dossier as ir
from garbage_intel.errors import ValidationError


def _dossier() -> ir.IRDossier:
    return ir.IRDossier(
        incident_id="INC-W6-FIX-05",
        title="Exercício de resposta declarada",
        scope="Serviço interno; sem ações automáticas",
    )


def _rule(selection: dict[str, object], rule_id: str) -> dict[str, object]:
    return {
        "title": "Execução suspeita de cmd",
        "id": rule_id,
        "status": "test",
        "spec_version": "2.0",
        "logsource": {"product": "windows", "category": "process_creation"},
        "tags": ["attack.execution", "attack.t1059"],
        "detection": {"selection": selection, "condition": "selection"},
    }


class RetentionHistoryRegressionTests(unittest.TestCase):
    def test_history_is_linear_and_never_nests_previous_history(self):
        item = _dossier()
        for index in range(15):
            window = ir.set_retention_window(
                item,
                start="2026-11-29",
                end="2026-12-03",
                reason=f"declaração {index}",
                declared_at=f"2026-11-29T09:{index:02d}:00Z",
            )
        self.assertEqual(len(window.history), 14)
        for entry in window.history:
            self.assertEqual(
                set(entry), {"start", "end", "reason", "declared_at"}
            )
            self.assertNotIn("history", entry)
        self.assertEqual(window.history[-1]["reason"], "declaração 13")
        # 15 shallow snapshots stay far below the old ~1.8 MB payload.
        self.assertLess(len(json.dumps(window.to_dict())), 5_000)

    def test_change_limit_still_enforced_with_shallow_history(self):
        item = _dossier()
        for index in range(101):
            ir.set_retention_window(
                item,
                start="2026-11-29",
                end="2026-12-03",
                reason=f"declaração {index}",
                declared_at=f"2026-11-29T09:{index % 60:02d}:00Z",
            )
        self.assertEqual(len(item.retention.history), 100)
        with self.assertRaises(ValidationError):
            ir.set_retention_window(
                item,
                start="2026-11-29",
                end="2026-12-03",
                reason="demais",
                declared_at="2026-11-29T10:00:00Z",
            )


class FixturePinningRegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "events.log"
        self.path.write_bytes(b"line one\nline two\n")
        self.fixture = hw.hash_fixture(self.path, "fixture-1")

    def test_first_replay_pins_digest_and_rejects_tampered_bytes(self):
        store = hw.new_versioned_query("q1")
        hw.add_query_version(store, "count event_id = 1", "initial", created_at="v1")
        self.assertEqual(store.versions[0].fixture_digest, "")
        calls: list[int] = []

        def executor(version, fixed):
            calls.append(version.version)
            return {"lines": 2}

        first = hw.replay_on_fixture(store, "q1", 1, self.fixture, executor)
        self.assertTrue(first.ok)
        self.assertEqual(store.versions[0].fixture_digest, self.fixture.sha256)

        self.path.write_bytes(b"TAMPERED\n")
        changed = hw.hash_fixture(self.path, "fixture-1")
        second = hw.replay_on_fixture(store, "q1", 1, changed, executor)
        self.assertFalse(second.same_bytes)
        self.assertFalse(second.ok)
        self.assertEqual(second.expected_digest, self.fixture.sha256)
        self.assertEqual(calls, [1])  # executor was not called for changed bytes

        restored = hw.VersionedQuery.from_json(store.to_json())
        self.assertEqual(restored.versions[0].fixture_digest, self.fixture.sha256)
        third = hw.replay_on_fixture(restored, "q1", 1, changed, executor)
        self.assertFalse(third.ok)
        self.assertEqual(calls, [1])


class ConversionValidationRegressionTests(unittest.TestCase):
    def test_lossy_conversion_is_not_reported_as_valid(self):
        rule = _rule({"Image|re": r".*cmd\.exe"}, "33333333-2222-3333-4444-555555555555")
        conversion = dl.convert_rule(rule, "elasticsearch")
        self.assertTrue(conversion["dropped"])
        report = dl.validate_conversion(rule, conversion, [{"Image": "cmd.exe"}])
        self.assertIn("modifier 're' not supported", report["warnings"])
        self.assertFalse(report["valid"])
        self.assertEqual(report["mismatches"], 1)

    def test_aliased_fields_are_evaluated_in_rule_namespace(self):
        rule = _rule({"Image|endswith": r"\cmd.exe"}, "44444444-2222-3333-4444-555555555555")
        backend = {"name": "sql", "field_aliases": {"Image": "process_path"}}
        conversion = dl.convert_rule(rule, backend)
        self.assertEqual(conversion["field_map"], {"Image": "process_path"})
        rendered = conversion["predicates"][0]["groups"][0][0]
        self.assertEqual(rendered["field"], "process_path")
        self.assertIn("process_path", conversion["query"])
        events = [
            {"Image": "C:\\Windows\\cmd.exe"},
            {"Image": "C:\\Windows\\powershell.exe"},
        ]
        report = dl.validate_conversion(rule, conversion, events)
        self.assertTrue(report["valid"], report["results"])
        self.assertEqual(report["equivalent"], 2)
        self.assertEqual(report["mismatches"], 0)


class RecoveryOrderRegressionTests(unittest.TestCase):
    def test_undeclared_dependency_blocks_all_dependents(self):
        result = io.build_recovery_order(
            [
                {"service": "web", "depends_on": ["db"]},
                {"service": "db", "depends_on": ["storage"]},
            ]
        )
        self.assertEqual(result["order"], [])
        self.assertEqual(result["blocked"], ["db", "web"])
        self.assertTrue(result["cyclic"])

    def test_declared_dependencies_keep_expected_order(self):
        result = io.build_recovery_order(
            [
                {"service": "web", "depends_on": ["db"], "criticality": 5},
                {"service": "db", "depends_on": ["storage"], "criticality": 4},
                {"service": "storage", "criticality": 3},
            ]
        )
        self.assertEqual(result["order"], ["storage", "db", "web"])
        self.assertEqual(result["blocked"], [])
        self.assertFalse(result["cyclic"])


if __name__ == "__main__":
    unittest.main()
