"""Synthetic, offline tests for the local Sigma validator."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from garbage_intel.sigma_validator import (
    DEFAULT_REGISTRY,
    SigmaHistoryError,
    SigmaPinError,
    SigmaValidatorError,
    parse_condition,
    pin_ruleset,
    rule_history,
    validate_rule,
)


def sample_rule(**changes):
    rule = {
        "title": "Execução suspeita",
        "id": "11111111-2222-3333-4444-555555555555",
        "status": "test",
        "spec_version": "2.0",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {
            "selection": {"Image|endswith": "\\cmd.exe"},
            "filter": {"User": "SYSTEM"},
            "condition": "selection and not filter",
        },
    }
    rule.update(changes)
    return rule


YAML_RULE = """\
title: Regra sintética
id: 11111111-2222-3333-4444-555555555555
status: experimental
spec_version: '2.0'
tags:
  - attack.t1059
  - attack.execution
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\cmd.exe'
    CommandLine|contains: whoami
  condition:
    - selection
    - not filter
  filter:
    User: SYSTEM
"""


class ValidateRuleTests(unittest.TestCase):
    def test_valid_dict_rule_report(self):
        report = validate_rule(sample_rule())

        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["spec_version"], "2.0")
        self.assertEqual(report["spec_version_source"], "rule")
        self.assertEqual(report["identifiers"], ["filter", "selection"])
        self.assertEqual(len(report["conditions"]), 1)
        self.assertTrue(report["conditions"][0]["valid"])
        self.assertEqual(report["fields"]["id"], sample_rule()["id"])

    def test_each_required_field_is_reported(self):
        for field in ("title", "id", "status", "logsource", "detection"):
            with self.subTest(field=field):
                rule = sample_rule()
                del rule[field]
                report = validate_rule(rule)
                self.assertFalse(report["valid"])
                self.assertTrue(
                    any(field in message for message in report["errors"]),
                    report["errors"],
                )

        rule = sample_rule()
        del rule["detection"]["condition"]
        report = validate_rule(rule)
        self.assertFalse(report["valid"])
        self.assertTrue(
            any("condition" in message for message in report["errors"]),
            report["errors"],
        )

    def test_empty_required_values_are_rejected(self):
        rule = sample_rule(title="  ", logsource={}, detection={"condition": "a"})
        report = validate_rule(rule)
        self.assertFalse(report["valid"])
        self.assertTrue(any("title" in item for item in report["errors"]))
        self.assertTrue(any("logsource" in item for item in report["errors"]))
        self.assertTrue(
            any("selection identifier" in item for item in report["errors"])
        )

    def test_spec_version_argument_mismatch_is_an_error(self):
        report = validate_rule(sample_rule(), spec_version="1.0")
        self.assertFalse(report["valid"])
        self.assertTrue(
            any("conflicts" in item for item in report["errors"]), report["errors"]
        )

    def test_spec_version_argument_without_declaration(self):
        rule = sample_rule()
        del rule["spec_version"]
        report = validate_rule(rule, spec_version="2.0")
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["spec_version_source"], "argument")
        self.assertIsNone(report["declared_spec_version"])

    def test_missing_spec_version_defaults_with_warning(self):
        rule = sample_rule()
        del rule["spec_version"]
        report = validate_rule(rule)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["spec_version"], "2.0")
        self.assertEqual(report["spec_version_source"], "default")
        self.assertTrue(any("not declared" in item for item in report["warnings"]))

    def test_unsupported_spec_version_only_warns(self):
        report = validate_rule(sample_rule(spec_version="9.9"))
        self.assertTrue(report["valid"], report["errors"])
        self.assertTrue(
            any("unsupported spec_version" in item for item in report["warnings"])
        )

    def test_json_text_input(self):
        report = validate_rule(json.dumps(sample_rule()))
        self.assertTrue(report["valid"], report["errors"])

    def test_simple_yaml_subset_input(self):
        report = validate_rule(YAML_RULE)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["identifiers"], ["filter", "selection"])
        self.assertEqual(len(report["conditions"]), 2)
        self.assertEqual(
            sorted(
                identifier
                for condition in report["conditions"]
                for identifier in condition["identifiers"]
            ),
            ["filter", "selection"],
        )

    def test_undefined_identifier_is_an_error(self):
        rule = sample_rule()
        rule["detection"]["condition"] = "selection and missing"
        report = validate_rule(rule)
        self.assertFalse(report["valid"])
        self.assertTrue(
            any("undefined detection identifier: missing" in item for item in report["errors"]),
            report["errors"],
        )

    def test_malformed_condition_is_an_error(self):
        rule = sample_rule()
        rule["detection"]["condition"] = "selection and"
        report = validate_rule(rule)
        self.assertFalse(report["valid"])
        self.assertTrue(
            any("condition" in item for item in report["errors"]), report["errors"]
        )

    def test_uuid_and_status_are_warnings(self):
        report = validate_rule(sample_rule(id="not-a-uuid", status="novo"))
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(len(report["warnings"]), 2)

    def test_invalid_input_types(self):
        with self.assertRaises(SigmaValidatorError):
            validate_rule(42)
        with self.assertRaises(SigmaValidatorError):
            validate_rule(b"\xff\xfe")
        with self.assertRaises(SigmaValidatorError):
            validate_rule("[1, 2, 3]")


class ParseConditionTests(unittest.TestCase):
    def test_valid_expressions(self):
        for expression, identifiers, root in (
            ("selection", ["selection"], "identifier"),
            ("selection and not filter", ["filter", "selection"], "and"),
            ("(a or b) and c", ["a", "b", "c"], "and"),
            ("NOT NOT a", ["a"], "not"),
            ("a or b and c", ["a", "b", "c"], "or"),
        ):
            with self.subTest(expression=expression):
                parsed = parse_condition(expression)
                self.assertTrue(parsed["valid"], parsed["errors"])
                self.assertEqual(parsed["identifiers"], identifiers)
                self.assertEqual(parsed["ast"]["type"], root)
                self.assertIsInstance(parsed["tokens"], list)

    def test_keywords_are_case_insensitive_identifiers_are_not(self):
        parsed = parse_condition("Selection AND Selection")
        self.assertTrue(parsed["valid"], parsed["errors"])
        self.assertEqual(parsed["identifiers"], ["Selection"])
        self.assertEqual(
            [token["type"] for token in parsed["tokens"]],
            ["IDENT", "AND", "IDENT"],
        )

    def test_invalid_expressions(self):
        for expression in (
            "",
            "   ",
            "selection and",
            "(selection",
            "selection)",
            "()",
            "and selection",
            "selection & filter",
            "1 of them",
            "selection | count() > 5",
            "selection*",
            None,
        ):
            with self.subTest(expression=expression):
                parsed = parse_condition(expression)
                self.assertFalse(parsed["valid"])
                self.assertTrue(parsed["errors"])


class PinRulesetTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        # resolve(): on macOS the temp dir is /var -> /private/var.
        self.root = Path(self.temp_dir.name).resolve()
        self.rules = self.root / "rules"
        self.rules.mkdir()
        (self.rules / "rule.yml").write_text("title: teste\n", encoding="utf-8")
        self.registry = self.root / "registry" / "pins.json"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_pin_is_recorded_and_replaced(self):
        digest = "a" * 64
        first = pin_ruleset(
            self.rules, "ABC1234", f"sha256:{digest}", registry=self.registry
        )
        self.assertTrue(first["pinned"])
        self.assertIsNone(first["previous"])
        self.assertEqual(first["commit"], "abc1234")
        self.assertEqual(first["path"], str(self.rules))
        self.assertTrue(self.registry.is_file())

        second = pin_ruleset(self.rules, "def5678", "b" * 64, registry=self.registry)
        self.assertEqual(second["previous"]["commit"], "abc1234")
        stored = json.loads(self.registry.read_text(encoding="utf-8"))
        self.assertEqual(stored["pins"][str(self.rules)]["commit"], "def5678")

    def test_multiple_paths_are_keyed_separately(self):
        other = self.root / "other"
        other.mkdir()
        pin_ruleset(self.rules, "abc1234", "a" * 64, registry=self.registry)
        pin_ruleset(other, "def5678", "b" * 64, registry=self.registry)
        stored = json.loads(self.registry.read_text(encoding="utf-8"))
        self.assertEqual(len(stored["pins"]), 2)

    def test_default_registry_path(self):
        self.assertEqual(
            str(DEFAULT_REGISTRY), str(Path(".garbage") / "sigma_validator" / "pins.json")
        )
        previous_cwd = os.getcwd()
        try:
            os.chdir(self.root)
            result = pin_ruleset(self.rules, "abc1234", "a" * 64)
            self.assertEqual(result["registry"], str(self.root / DEFAULT_REGISTRY))
            self.assertTrue((self.root / DEFAULT_REGISTRY).is_file())
        finally:
            os.chdir(previous_cwd)

    def test_invalid_inputs_are_rejected(self):
        for commit, digest in (
            ("abc", "a" * 64),
            ("xyz1234", "a" * 64),
            ("abc1234", "short"),
            ("abc1234", "g" * 64),
        ):
            with self.subTest(commit=commit, digest=digest):
                with self.assertRaises(SigmaPinError):
                    pin_ruleset(self.rules, commit, digest, registry=self.registry)

        with self.assertRaises(SigmaPinError):
            pin_ruleset(self.root / "missing", "abc1234", "a" * 64, registry=self.registry)
        with self.assertRaises(SigmaValidatorError):
            pin_ruleset(self.rules, "abc1234", "a" * 64, registry=42)

    def test_symlinks_are_rejected(self):
        link = self.root / "link"
        try:
            link.symlink_to(self.rules, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"symbolic links unavailable: {error}")
        with self.assertRaises(SigmaValidatorError):
            pin_ruleset(link, "abc1234", "a" * 64, registry=self.registry)

    def test_malformed_registry_is_rejected(self):
        self.registry.parent.mkdir(parents=True, exist_ok=True)
        self.registry.write_text("not json", encoding="utf-8")
        with self.assertRaises(SigmaPinError):
            pin_ruleset(self.rules, "abc1234", "a" * 64, registry=self.registry)


class RuleHistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_json_history_and_transitions(self):
        history = self.root / "history.json"
        history.write_text(
            json.dumps(
                {
                    "revisions": [
                        {
                            "revision": "aaa1111",
                            "date": "2026-11-01",
                            "rule_id": "rule-a",
                            "action": "added",
                            "message": "regra criada",
                        },
                        {
                            "revision": "bbb2222",
                            "date": "2026-11-02",
                            "rule_id": "rule-a",
                            "action": "modified",
                            "changes": ["condition"],
                        },
                        {
                            "revision": "bbb2222",
                            "date": "2026-11-02",
                            "rule_id": "rule-b",
                            "action": "deleted",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        result = rule_history(history)

        self.assertEqual(result["count"], 3)
        self.assertEqual(result["sources"], ["history.json"])
        self.assertEqual(
            [item["action"] for item in result["entries"]],
            ["added", "modified", "removed"],
        )
        self.assertEqual([item["revision"] for item in result["revisions"]],
                         ["aaa1111", "bbb2222"])
        transition = result["transitions"][0]
        self.assertEqual(transition["from"], "aaa1111")
        self.assertEqual(transition["to"], "bbb2222")
        self.assertEqual(transition["modified"], ["rule-a"])
        self.assertEqual(transition["removed"], ["rule-b"])
        self.assertEqual(result["errors"], [])

    def test_jsonl_and_text_files_in_directory(self):
        (self.root / "a.jsonl").write_text(
            "\n".join(
                [
                    json.dumps(
                        {"commit": "ccc3333", "date": "2026-11-03",
                         "id": "rule-c", "type": "created"}
                    ),
                    "not json",
                ]
            ),
            encoding="utf-8",
        )
        (self.root / "b.txt").write_text(
            "# histórico local\n"
            "revision ddd4444 2026-11-04\n"
            "rule rule-c modified: ajuste de condition\n",
            encoding="utf-8",
        )
        (self.root / "ignore.log").write_text("ignored", encoding="utf-8")

        result = rule_history(self.root)

        self.assertEqual(result["sources"], ["a.jsonl", "b.txt"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["entries"][0]["revision"], "ccc3333")
        self.assertEqual(result["entries"][1]["action"], "modified")
        self.assertEqual(len(result["transitions"]), 1)
        self.assertTrue(any("not json" in item or "invalid JSON" in item
                            for item in result["errors"]), result["errors"])

    def test_invalid_json_and_non_object_entries_are_reported(self):
        history = self.root / "history.json"
        history.write_text('{"revisions": ["bad", 42]}', encoding="utf-8")
        result = rule_history(history)
        self.assertEqual(result["count"], 0)
        self.assertEqual(len(result["errors"]), 2)

    def test_size_limit_skips_large_file(self):
        history = self.root / "history.jsonl"
        history.write_text(json.dumps({"revision": "a" * 7, "rule_id": "r"}) + "\n",
                           encoding="utf-8")
        result = rule_history(history, max_bytes=10)
        self.assertEqual(result["count"], 0)
        self.assertTrue(any("exceeds" in item for item in result["errors"]))

    def test_invalid_paths(self):
        with self.assertRaises(SigmaHistoryError):
            rule_history(self.root / "missing")
        with self.assertRaises(SigmaHistoryError):
            rule_history(self.root, max_bytes=0)
        with self.assertRaises(SigmaHistoryError):
            rule_history(self.root, max_bytes="large")


if __name__ == "__main__":
    unittest.main()
