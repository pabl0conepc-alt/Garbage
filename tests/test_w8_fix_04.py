"""W8-FIX-04 — regressões para as 2 ressalvas de W6-REVIEW-03 e os 5 achados.

Escopo: stdlib, sem rede, sem dependências novas.  As sondas abaixo cobrem
apenas os módulos alterados por esta correção.
"""

from __future__ import annotations

import unittest

from garbage_intel import data_workbench as dw
from garbage_intel import iac_code_audit as ia
from garbage_intel import operator_workbench as ow
from garbage_intel import privacy_governance as pg


class RegexStepCeilingExactTests(unittest.TestCase):
    """Ressalva 1: `steps` deve ser `max_steps` exato no teto global."""

    ADVERSARIAL_PATTERN = "(a|a){50}z"

    def test_ceiling_reports_exact_max_steps(self) -> None:
        for ceiling in (1, 2, 5, 10, 100, 10_000):
            with self.subTest(max_steps=ceiling):
                result = dw.regex_search(
                    "a" * 4000, self.ADVERSARIAL_PATTERN, max_steps=ceiling
                )
                self.assertTrue(result["limited"])
                self.assertEqual(result["reason"], "step_budget")
                self.assertEqual(result["steps"], ceiling)
                self.assertLessEqual(result["steps"], ceiling)

    def test_steps_never_exceed_the_documented_ceiling(self) -> None:
        for ceiling in (3, 7, 25, 1_000):
            with self.subTest(max_steps=ceiling):
                result = dw.regex_search(
                    "a" * 2000, self.ADVERSARIAL_PATTERN, max_steps=ceiling
                )
                self.assertLessEqual(result["steps"], ceiling)

    def test_bounded_match_does_not_count_the_refused_edge(self) -> None:
        program = dw._RegexProgram()
        start, end = program.compile(dw._RegexParser("abc", "").parse())
        for budget in (1, 2, 3):
            with self.subTest(budget=budget):
                matched, _, steps = dw._bounded_match(
                    program, start, end, "zzz", 0, full=False, budget=budget
                )
                self.assertLessEqual(steps, budget)


class HiddenCharacterIndicatorTests(unittest.TestCase):
    """Ressalva 2: `characters_hidden` conta caracteres distintos, não soma."""

    SECRET = "SENSITIVE123456"  # 15 caracteres

    def test_two_rules_on_15_chars_report_15_not_28(self) -> None:
        result = ow.apply_field_masks(
            {"secret": self.SECRET},
            [
                {"field": "secret", "mode": "all"},
                {"field": "secret", "mode": "prefix", "keep": 2},
            ],
        )
        total = sum(e["characters_hidden"] for e in result["masked_fields"])
        self.assertEqual(total, len(self.SECRET))
        for entry in result["masked_fields"]:
            self.assertLessEqual(entry["characters_hidden"], len(self.SECRET))

    def test_reversed_rule_order_also_reports_15(self) -> None:
        result = ow.apply_field_masks(
            {"secret": self.SECRET},
            [
                {"field": "secret", "mode": "prefix", "keep": 2},
                {"field": "secret", "mode": "all"},
            ],
        )
        self.assertEqual(
            sum(e["characters_hidden"] for e in result["masked_fields"]),
            len(self.SECRET),
        )

    def test_single_rule_indicators_are_unchanged(self) -> None:
        result = ow.apply_field_masks(
            {"api_key": "abcdef123456", "code": "AB-1234"},
            [
                {"field": "api_key", "mode": "prefix", "keep": 3},
                {"field": "code", "mode": "pattern", "pattern": r"\d+"},
            ],
        )
        hidden = {e["field"]: e["characters_hidden"] for e in result["masked_fields"]}
        self.assertEqual(hidden["api_key"], 9)
        self.assertEqual(hidden["code"], 4)

    def test_no_prefix_is_reexposed(self) -> None:
        result = ow.apply_field_masks(
            {"secret": self.SECRET},
            [
                {"field": "secret", "mode": "all"},
                {"field": "secret", "mode": "prefix", "keep": 2},
            ],
        )
        self.assertNotIn("SE", result["value"]["secret"])
        self.assertNotIn(self.SECRET, str(result))


class FiveFindingsRemainFixedTests(unittest.TestCase):
    """Os 5 achados confirmados por W6-REVIEW-03 continuam corrigidos."""

    def test_redact_text_masks_the_captured_value(self) -> None:
        self.assertEqual(ia.redact_text("password=password"), "password=pa****rd")
        self.assertEqual(ia.redact_text("api_key=api_key"), "api_key=ap****ey")

    def test_share_case_fields_drops_contact_entities(self) -> None:
        payload = {
            "cases": [
                {"type": "email", "value": "ana@example.org"},
                {"type": "phone", "value": "+55 11 99999-1234"},
                {"entity_type": "email", "value": "bob@example.org"},
            ]
        }
        result = pg.share_case_fields(payload, "public")
        self.assertEqual(result["shared"], {"cases": []})
        self.assertEqual(len(result["dropped"]), 3)
        self.assertNotIn("ana@example.org", str(result))

    def test_regex_ceiling_is_global_not_per_position(self) -> None:
        result = dw.regex_search("a" * 4000, "(a|a){50}z", max_steps=10_000)
        self.assertTrue(result["limited"])
        self.assertEqual(result["reason"], "step_budget")
        self.assertEqual(result["steps"], 10_000)


if __name__ == "__main__":
    unittest.main()
