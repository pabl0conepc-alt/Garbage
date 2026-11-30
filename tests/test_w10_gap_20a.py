"""Regression tests closing the W10 gaps of catalogue block G-0951..G-0975.

Only the declared dossier / incident model is exercised: no system is
contacted, no command is run and no real clock, log or backup is read.
"""

import ast
import inspect
import re
import unittest
from pathlib import Path

from garbage_intel import incident_model, ir_dossier as ir
from garbage_intel.errors import ValidationError

ID_RE = re.compile(r"G-09(5[1-9]|6[0-9]|7[0-5])")
FORBIDDEN_IMPORTS = {
    "asyncio", "ctypes", "http", "multiprocessing", "os", "pathlib",
    "random", "requests", "shutil", "socket", "sqlite3", "subprocess",
    "time", "urllib",
}
FORBIDDEN_CALLS = {
    "Popen", "compile", "eval", "exec", "fromtimestamp", "input", "monotonic",
    "now", "open", "popen", "sleep", "system", "time", "today", "urlopen",
    "utcnow",
}


def dossier() -> ir.IRDossier:
    return ir.IRDossier("INC-GAP-20A", "Exercício declarado", "Serviço interno")


class RegressionTests(unittest.TestCase):
    def test_g0971_situation_update_lists_only_unmet_blockers(self):
        """A task whose dependencies are all done is ready, not 'em aberto'."""
        item = dossier()
        ir.add_task(item, id="dep", title="Autorização", role="analyst")
        ir.add_task(
            item, id="ready", title="Coletar memória", role="operator",
            depends_on=["dep"],
        )
        ir.add_task(item, id="blocker", title="Aguardar janela", role="operator")
        ir.add_task(
            item, id="blocked", title="Restaurar", role="operator",
            blocked_by=["blocker"],
        )
        ir.mark_task_done(item, "dep", True)

        self.assertEqual(
            [task.id for task in ir.ready_tasks(item)], ["ready", "blocker"]
        )
        update = ir.situation_update(item)
        open_section = update.split("Tarefas com dependências ou bloqueios em aberto:")[1]
        self.assertNotIn("ready:", open_section)
        self.assertIn("blocked:", open_section)

    def test_g0974_restore_isolation_rejects_timestamp_before_isolation(self):
        """A service cannot be declared restored before it was isolated."""
        item = dossier()
        ir.isolate_service(
            item, id="ISO-1", service="portal", at="2026-11-29T11:45:00Z",
            reason="contenção declarada", reversal_criteria="validação",
        )
        with self.assertRaises(ValidationError):
            ir.restore_isolation(item, "ISO-1", at="2026-11-29T09:00:00Z")
        self.assertEqual(ir.active_isolations(item)[0].restored_at, "")

        restored = ir.restore_isolation(item, "ISO-1", at="2026-11-29T12:00:00Z")
        self.assertEqual(restored.restored_at, "2026-11-29T12:00:00Z")
        with self.assertRaises(ValidationError):
            ir.restore_isolation(item, "ISO-1", at="2026-11-29T11:50:00Z")
        self.assertEqual(ir.active_isolations(item), [])

    def test_g0951_g0952_g0953_skipped_ids_keep_nominal_declarations(self):
        """The three IDs marked 'skipped' in W3_20A remain usable and offline."""
        incident = incident_model.Incident(
            id="INC-GAP-20A", title="E-mail suspeito", category="phishing",
            scope="Caixa de entrada", impact="Exposição não confirmada",
            classification="exercise",
        )
        self.assertEqual(incident.category, "phishing")
        self.assertEqual(incident.classification, "exercise")
        self.assertEqual(len(incident_model.IR_PHASES), 6)
        step = incident_model.update_step(
            incident, "detection", "signals", True, "sinal declarado"
        )
        self.assertTrue(step["done"])
        self.assertEqual(step["note"], "sinal declarado")


class CoverageGuards(unittest.TestCase):
    def test_public_api_docstrings_cite_catalogue_ids(self):
        """Every public callable in both modules names its G-0951..G-0975 ID."""
        for name in ir.__all__:
            obj = getattr(ir, name)
            if inspect.isfunction(obj) or inspect.isclass(obj):
                with self.subTest(module="ir_dossier", symbol=name):
                    self.assertRegex(inspect.getdoc(obj) or "", ID_RE)
        for name in ("Incident", "build_checklist", "update_step"):
            obj = getattr(incident_model, name)
            with self.subTest(module="incident_model", symbol=name):
                self.assertRegex(inspect.getdoc(obj) or "", ID_RE)

    def test_modules_remain_offline_stdlib_only(self):
        """No clock, network, subprocess or filesystem access may be added."""
        specs = (
            (ir, {"__future__", "copy", "dataclasses", "datetime", "json",
                  "typing", "errors", "validation"}),
            (incident_model, {"__future__", "copy", "dataclasses", "json",
                              "typing", "errors", "validation"}),
        )
        for module, allowed in specs:
            with self.subTest(module=module.__name__):
                tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
                imported = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imported.update(a.name.split(".")[0] for a in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module.split(".")[0])
                self.assertEqual(imported, allowed)
                self.assertFalse(imported & FORBIDDEN_IMPORTS)
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    name = (
                        node.func.id if isinstance(node.func, ast.Name)
                        else node.func.attr if isinstance(node.func, ast.Attribute)
                        else ""
                    )
                    self.assertNotIn(name, FORBIDDEN_CALLS)


if __name__ == "__main__":
    unittest.main()
