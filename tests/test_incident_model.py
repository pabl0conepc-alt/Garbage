"""Synthetic tests for the declared incident model and local IR checklist."""

import json
import unittest
from pathlib import Path

from garbage_intel import incident_model
from garbage_intel.errors import ValidationError
from garbage_intel.incident_model import (
    CLASSIFICATIONS,
    IR_PHASES,
    Incident,
    build_checklist,
    update_step,
)


def incident(**overrides):
    data = {
        "id": "INC-G0951",
        "title": "E-mail suspeito recebido",
        "category": "phishing",
        "scope": "Caixa de entrada de um usuário; nenhum host identificado",
        "impact": "Possível exposição de credenciais; impacto não confirmado",
        "classification": "suspected",
        "timeline": [
            {
                "at": "2026-11-29T10:00:00Z",
                "summary": "E-mail sinalizado pelo usuário",
                "source": "note://triagem",
            }
        ],
        "evidence_refs": ["note://triagem-inicial", "ev-0951"],
    }
    data.update(overrides)
    return Incident(**data)


class DeclarationTests(unittest.TestCase):
    def test_category_scope_and_impact_are_declared_and_required(self):
        item = incident()
        self.assertEqual(item.category, "phishing")
        self.assertTrue(item.scope.startswith("Caixa de entrada"))
        self.assertTrue(item.impact.startswith("Possível exposição"))
        for field in ("id", "title", "category", "scope", "impact"):
            with self.subTest(field=field):
                with self.assertRaises(ValidationError):
                    incident(**{field: "   "})

    def test_classification_separates_confirmed_suspected_and_exercise(self):
        self.assertEqual(set(CLASSIFICATIONS), {"confirmed", "suspected", "exercise"})
        for value in CLASSIFICATIONS:
            with self.subTest(value=value):
                self.assertEqual(incident(classification=value).classification, value)
        with self.assertRaises(ValidationError):
            incident(classification="provavelmente")
        self.assertEqual(
            Incident("I", "T", "C", "S", "I").classification, "suspected"
        )

    def test_timeline_and_evidence_refs_are_normalized(self):
        item = incident(
            timeline=["registro curto", {"at": "2026-11-29T11:00:00Z", "extra": 1}],
            evidence_refs=["note://a", "note://b"],
        )
        self.assertEqual(item.timeline[0], {"at": "", "summary": "registro curto"})
        self.assertEqual(item.timeline[1]["extra"], 1)
        self.assertEqual(item.evidence_refs, ["note://a", "note://b"])
        with self.assertRaises(ValidationError):
            incident(evidence_refs=["ok", 17])
        with self.assertRaises(ValidationError):
            incident(timeline=[42])


class ChecklistTests(unittest.TestCase):
    def test_six_phases_are_present_with_stable_step_ids(self):
        item = incident()
        checklist = build_checklist(item)
        self.assertEqual(tuple(checklist), IR_PHASES)
        self.assertEqual(len(IR_PHASES), 6)
        self.assertEqual(
            set(incident_model.PHASE_LABELS), set(IR_PHASES)
        )
        for phase in IR_PHASES:
            with self.subTest(phase=phase):
                self.assertTrue(checklist[phase])
                for step in checklist[phase]:
                    self.assertEqual(
                        set(step) >= {"id", "title", "done", "note"}, True
                    )
                    self.assertFalse(step["done"])
                    self.assertEqual(step["note"], "")

    def test_incidents_do_not_share_checklist_state(self):
        first, second = incident(), incident()
        update_step(first, "detection", "signals", True, "somente o primeiro")
        self.assertIsNot(first.checklist, second.checklist)
        self.assertIsNot(first.checklist["detection"], second.checklist["detection"])
        step = next(
            step for step in second.checklist["detection"] if step["id"] == "signals"
        )
        self.assertFalse(step["done"])
        self.assertEqual(step["note"], "")

    def test_operator_note_survives_done_changes_and_rebuild(self):
        item = incident()
        step = update_step(
            item, "analysis", "hypotheses", True, "Hipótese registrada pelo operador"
        )
        self.assertTrue(step["done"])
        self.assertEqual(step["note"], "Hipótese registrada pelo operador")
        update_step(item, "analysis", "hypotheses", False)
        stored = next(
            s for s in item.checklist["analysis"] if s["id"] == "hypotheses"
        )
        self.assertFalse(stored["done"])
        self.assertEqual(stored["note"], "Hipótese registrada pelo operador")
        build_checklist(item)
        self.assertEqual(stored["note"], "Hipótese registrada pelo operador")
        update_step(item, "analysis", "hypotheses", True, "")
        self.assertEqual(stored["note"], "")

    def test_extra_steps_are_kept_and_invalid_updates_are_rejected(self):
        item = incident()
        item.checklist["recovery"].append(
            {"id": "custom", "title": "Pendência local", "done": False, "note": "manual"}
        )
        build_checklist(item)
        update_step(item, "recovery", "custom", True)
        self.assertEqual(
            next(s for s in item.checklist["recovery"] if s["id"] == "custom"),
            {"id": "custom", "title": "Pendência local", "done": True, "note": "manual"},
        )
        with self.assertRaises(ValidationError):
            update_step(item, "lessons", "custom", True)
        with self.assertRaises(ValidationError):
            update_step(item, "recovery", "missing", True)
        with self.assertRaises(ValidationError):
            update_step(item, "recovery", "custom", "yes")

    def test_checklist_is_documentation_only(self):
        source = Path(incident_model.__file__).read_text(encoding="utf-8")
        for forbidden in ("subprocess", "socket", "requests", "sqlite3"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)


class JsonTests(unittest.TestCase):
    def test_round_trip_keeps_declaration_checklist_and_notes(self):
        item = incident()
        update_step(item, "preparation", "scope", True, "Escopo revisado")
        payload = item.to_json()
        self.assertEqual(json.loads(payload)["format"], "garbage-incident")
        self.assertEqual(json.loads(payload)["version"], 1)
        restored = Incident.from_json(payload)
        self.assertEqual(restored.to_dict(), item.to_dict())
        self.assertEqual(
            next(s for s in restored.checklist["preparation"] if s["id"] == "scope")[
                "note"
            ],
            "Escopo revisado",
        )

    def test_from_json_accepts_dict_and_rejects_bad_payloads(self):
        item = incident()
        self.assertEqual(
            Incident.from_json(item.to_dict()).to_dict(), item.to_dict()
        )
        with self.assertRaises(ValidationError):
            Incident.from_json("{not json")
        with self.assertRaises(ValidationError):
            Incident.from_json({"format": "other", "version": 1})
        with self.assertRaises(ValidationError):
            Incident.from_json({"format": "garbage-incident", "version": 99})
        with self.assertRaises(ValidationError):
            Incident.from_json({"format": "garbage-incident", "version": 1})


if __name__ == "__main__":
    unittest.main()
