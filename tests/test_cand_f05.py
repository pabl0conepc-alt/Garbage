"""Testes do lote F05 (CTI: Sigma, MISP, exportação, indicadores e CVE) — fixtures sintéticas, sem rede."""

import csv
import io
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import cti_bundle_compare_cand_f1 as compare_mod
from garbage_intel.modules import cti_bundle_reader_cand_f1 as reader_mod
from garbage_intel.modules import cti_export_cand_f1 as export_mod
from garbage_intel.modules import modules_indicator_tools as ind_mod
from garbage_intel.modules import modules_sigma as sigma_mod
from garbage_intel.modules import sigma_validator_cand_f1 as sigmaval_mod
from garbage_intel.modules import vuln_lifecycle_cand_f1 as vuln_mod

SIGMA_RULE = """title: Processo suspeito com Mimikatz
id: 12345678-1234-1234-1234-123456789012
status: test
description: Detecta uso de Mimikatz via linha de comando
author: Tester
date: 2026-01-15
level: high
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: 'cmd.exe'
    CommandLine|contains:
      - mimikatz
      - sekurlsa
  selection2:
    ParentImage: 'explorer.exe'
  condition: selection or selection2
falsepositives:
  - Uso administrativo legitimo
"""

SIGMA_MINIMAL = {
    "title": "Regra minima",
    "logsource": {"product": "windows"},
    "detection": {"selection": {"Image": "cmd.exe"}, "condition": "selection"},
}


def misp_event(uuid, info="Evento de teste", attributes=None, tags=None):
    event = {"uuid": uuid, "info": info, "threat_level_id": "2",
             "Attribute": attributes or []}
    if tags is not None:
        event["Tag"] = tags
    return event


def misp_attr(attr_type, value, uuid=None, category="Network activity",
              to_ids=True, comment=""):
    attr = {"type": attr_type, "category": category, "value": value,
            "to_ids": to_ids, "comment": comment}
    if uuid is not None:
        attr["uuid"] = uuid
    return attr


class TestSigmaRuleParseRender(unittest.TestCase):
    def test_parse_yaml_rule(self):
        rule = sigma_mod.sigma_rule_parse(SIGMA_RULE)
        self.assertEqual(rule["title"], "Processo suspeito com Mimikatz")
        self.assertEqual(rule["status"], "test")
        self.assertEqual(rule["level"], "high")
        self.assertEqual(rule["tags"], ["attack.execution", "attack.t1059.001"])
        self.assertEqual(rule["logsource"], {"category": "process_creation",
                                             "product": "windows"})
        self.assertEqual(rule["detection"]["condition"], "selection or selection2")
        self.assertEqual(rule["detection"]["selections"]["selection"]
                         ["CommandLine|contains"], ["mimikatz", "sekurlsa"])

    def test_parse_dict_and_json(self):
        from_dict = sigma_mod.sigma_rule_parse(SIGMA_MINIMAL)
        self.assertEqual(from_dict["title"], "Regra minima")
        import json
        from_json = sigma_mod.sigma_rule_parse(json.dumps(SIGMA_MINIMAL))
        self.assertEqual(from_json["title"], "Regra minima")

    def test_parse_missing_title(self):
        bad = dict(SIGMA_MINIMAL)
        del bad["title"]
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_rule_parse(bad)

    def test_parse_missing_logsource_and_detection(self):
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_rule_parse({"title": "T", "detection":
                                        {"selection": {}, "condition": "selection"}})
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_rule_parse({"title": "T",
                                        "logsource": {"product": "windows"},
                                        "detection": {"selection": {}}})
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_rule_parse("")

    def test_parse_invalid_condition(self):
        bad = {"title": "T", "logsource": {"product": "windows"},
               "detection": {"selection": {"Image": "x"},
                             "condition": "selection and"}}
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_rule_parse(bad)

    def test_parse_does_not_mutate_input(self):
        original = dict(SIGMA_MINIMAL)
        sigma_mod.sigma_rule_parse(original)
        self.assertEqual(original, SIGMA_MINIMAL)

    def test_render_round_trip(self):
        rendered = sigma_mod.sigma_rule_render(SIGMA_RULE)
        reparsed = sigma_mod.sigma_rule_parse(rendered)
        self.assertEqual(reparsed["title"], "Processo suspeito com Mimikatz")
        self.assertEqual(reparsed["detection"]["condition"], "selection or selection2")
        self.assertEqual(reparsed["tags"], ["attack.execution", "attack.t1059.001"])
        self.assertIn("title: Processo suspeito com Mimikatz", rendered)
        self.assertIn("level: high", rendered)

    def test_render_normalized_structure(self):
        rendered = sigma_mod.sigma_rule_render(sigma_mod.sigma_rule_parse(SIGMA_RULE))
        self.assertIn("selection:", rendered)
        self.assertNotIn("selections:", rendered)

    def test_render_invalid_rule(self):
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_rule_render({"title": "T"})


class TestSigmaCondition(unittest.TestCase):
    def test_parse_simple(self):
        parsed = sigma_mod.sigma_condition_parse("selection and not selection2")
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["ast"]["type"], "and")
        self.assertEqual(parsed["identifiers"], ["selection", "selection2"])

    def test_parse_quantifiers(self):
        parsed = sigma_mod.sigma_condition_parse("1 of selection* or all of them")
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["ast"]["type"], "or")
        self.assertEqual(parsed["ast"]["operands"][0]["type"], "quantifier")
        self.assertEqual(parsed["ast"]["operands"][0]["count"], 1)
        self.assertEqual(parsed["ast"]["operands"][1]["quantifier"], "all")

    def test_parse_parentheses_and_precedence(self):
        parsed = sigma_mod.sigma_condition_parse("a or b and c")
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["ast"]["type"], "or")
        self.assertEqual(parsed["ast"]["operands"][1]["type"], "and")

    def test_parse_invalid(self):
        parsed = sigma_mod.sigma_condition_parse("selection and")
        self.assertFalse(parsed["valid"])
        self.assertTrue(parsed["errors"])
        self.assertIsNone(parsed["ast"])
        parsed = sigma_mod.sigma_condition_parse("(selection")
        self.assertFalse(parsed["valid"])
        parsed = sigma_mod.sigma_condition_parse("")
        self.assertFalse(parsed["valid"])
        parsed = sigma_mod.sigma_condition_parse("selection $ bad")
        self.assertFalse(parsed["valid"])

    def test_normalize_sorts_and_flattens(self):
        result = sigma_mod.sigma_condition_normalize("b or a or b")
        self.assertEqual(result["expression"], "a or b")
        result = sigma_mod.sigma_condition_normalize("b and (a and c)")
        self.assertEqual(result["expression"], "a and b and c")
        result = sigma_mod.sigma_condition_normalize("not not selection")
        self.assertEqual(result["expression"], "selection")

    def test_normalize_case_insensitive_operators(self):
        result = sigma_mod.sigma_condition_normalize("Selection AND Selection2")
        self.assertEqual(result["expression"], "Selection and Selection2")

    def test_normalize_from_ast(self):
        parsed = sigma_mod.sigma_condition_parse("b or a")
        result = sigma_mod.sigma_condition_normalize(parsed["ast"])
        self.assertEqual(result["expression"], "a or b")

    def test_normalize_invalid(self):
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_condition_normalize("selection and")
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_condition_normalize(42)


class TestSigmaSelectionAndModifiers(unittest.TestCase):
    def test_expand_wildcards(self):
        result = sigma_mod.sigma_selection_expand(
            {"CommandLine": "*mimikatz*", "Image": "cmd*",
             "Parent": "*explorer.exe", "Hash": "abc*def"})
        by_field = {p["field"]: p for p in result["predicates"]}
        self.assertEqual(by_field["CommandLine"]["operator"], "contains")
        self.assertEqual(by_field["CommandLine"]["value"], "mimikatz")
        self.assertEqual(by_field["Image"]["operator"], "startswith")
        self.assertEqual(by_field["Parent"]["operator"], "endswith")
        self.assertEqual(by_field["Hash"]["operator"], "wildcard")

    def test_expand_list_and_modifiers(self):
        result = sigma_mod.sigma_selection_expand(
            {"CommandLine|contains": ["sekurlsa", "lsass"], "Count": 3})
        self.assertEqual(result["predicate_count"], 3)
        self.assertTrue(all(p["group"] == "or"
                            for p in result["predicates"][:2]))
        self.assertEqual(result["predicates"][2]["operator"], "exact")
        self.assertEqual(result["predicates"][2]["value"], 3)

    def test_expand_invalid(self):
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_selection_expand({})
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_selection_expand("not a dict")
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_selection_expand({"Field": []})

    def test_modifier_contains_startswith_endswith(self):
        self.assertEqual(sigma_mod.sigma_modifier_apply("abc", "contains")["operator"],
                         "contains")
        self.assertEqual(sigma_mod.sigma_modifier_apply("abc", ["startswith"])["operator"],
                         "startswith")
        self.assertEqual(sigma_mod.sigma_modifier_apply("abc", "endswith")["operator"],
                         "endswith")

    def test_modifier_re(self):
        result = sigma_mod.sigma_modifier_apply(r"evil[0-9]+", "re")
        self.assertEqual(result["operator"], "regex")
        self.assertEqual(result["pattern"], r"evil[0-9]+")
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_modifier_apply("[invalid", "re")

    def test_modifier_base64(self):
        result = sigma_mod.sigma_modifier_apply("hello", "base64")
        self.assertEqual(result["value"], "aGVsbG8=")
        offset = sigma_mod.sigma_modifier_apply("abc", "base64offset")
        self.assertEqual(len(offset["variants"]), 3)
        self.assertIn("YWJj", offset["variants"])

    def test_modifier_windash_utf16(self):
        result = sigma_mod.sigma_modifier_apply("a-b", "windash")
        self.assertIn("a/b", result["variants"])
        self.assertIn("a-b", result["variants"])
        le = sigma_mod.sigma_modifier_apply("ab", "utf16le")
        self.assertEqual(le["value"], "a\x00b")
        be = sigma_mod.sigma_modifier_apply("ab", "utf16be")
        self.assertEqual(be["value"], "\x00a\x00b")

    def test_modifier_unknown(self):
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_modifier_apply("abc", "nonsense")
        with self.assertRaises(ValidationError):
            sigma_mod.sigma_modifier_apply("abc", [])


class TestMispCorrelation(unittest.TestCase):
    def setUp(self):
        self.event_a = misp_event("event-a", attributes=[
            misp_attr("ip-dst", "10.0.0.5", "attr-1"),
            misp_attr("domain", "evil.example.com", "attr-2"),
            misp_attr("md5", "d41d8cd98f00b204e9800998ecf8427e", "attr-3"),
        ])
        self.event_b = misp_event("event-b", attributes=[
            misp_attr("ip-dst", "10.0.0.5", "attr-4"),
            misp_attr("hostname", "evil.example.com", "attr-5"),
            misp_attr("ip-src", "192.168.1.1", "attr-6"),
        ])

    def test_exact_and_value_matches(self):
        result = compare_mod.misp_correlation_rules(self.event_a, self.event_b)
        rules = {c["rule"] for c in result["correlations"]}
        self.assertIn("exact-match", rules)
        self.assertIn("value-match", rules)
        exact = [c for c in result["correlations"] if c["rule"] == "exact-match"][0]
        self.assertEqual(exact["value"], "10.0.0.5")
        self.assertEqual(result["score"], 1.0)
        self.assertEqual(result["events"], ["event-a", "event-b"])

    def test_no_correlation(self):
        event_c = misp_event("event-c", attributes=[
            misp_attr("url", "https://other.example.org/x", "attr-9")])
        result = compare_mod.misp_correlation_rules(self.event_a, event_c)
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["score"], 0.0)

    def test_custom_rules_with_types(self):
        rules = [{"name": "ip-only", "match": "exact", "score": 0.9,
                  "types": ["ip-dst"]}]
        result = compare_mod.misp_correlation_rules(self.event_a, self.event_b,
                                                    rules=rules)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["correlations"][0]["rule"], "ip-only")

    def test_invalid_inputs(self):
        with self.assertRaises(ValidationError):
            compare_mod.misp_correlation_rules("nope", self.event_b)
        with self.assertRaises(ValidationError):
            compare_mod.misp_correlation_rules(self.event_a, self.event_b,
                                               rules=[{"name": "x", "match": "bogus"}])
        with self.assertRaises(ValidationError):
            compare_mod.misp_correlation_rules(self.event_a, self.event_b, rules=[])


class TestMispDiffMerge(unittest.TestCase):
    def test_diff_added_removed_changed(self):
        old = misp_event("e1", attributes=[
            misp_attr("ip-dst", "10.0.0.1", "a1"),
            misp_attr("domain", "old.example.com", "a2"),
            misp_attr("md5", "d41d8cd98f00b204e9800998ecf8427e", "a3",
                      comment="antes"),
        ], tags=[{"name": "tlp:green"}])
        new = misp_event("e1", info="Evento atualizado", attributes=[
            misp_attr("ip-dst", "10.0.0.1", "a1"),
            misp_attr("domain", "new.example.com", "a4"),
            misp_attr("md5", "d41d8cd98f00b204e9800998ecf8427e", "a3",
                      comment="depois"),
        ], tags=[{"name": "tlp:green"}, {"name": "campaign:x"}])
        diff = compare_mod.misp_event_diff(old, new)
        self.assertEqual(len(diff["added"]), 1)
        self.assertEqual(diff["added"][0]["value"], "new.example.com")
        self.assertEqual(len(diff["removed"]), 1)
        self.assertEqual(diff["removed"][0]["value"], "old.example.com")
        self.assertEqual(len(diff["changed"]), 1)
        self.assertIn("comment", diff["changed"][0]["fields"])
        self.assertEqual(diff["tags_added"], ["campaign:x"])
        self.assertEqual(diff["metadata_changed"]["info"],
                         ["Evento de teste", "Evento atualizado"])
        self.assertEqual(diff["summary"]["added"], 1)

    def test_diff_identical(self):
        event = misp_event("e1", attributes=[misp_attr("ip-dst", "10.0.0.1", "a1")])
        diff = compare_mod.misp_event_diff(event, event)
        self.assertEqual(diff["summary"], {"added": 0, "removed": 0, "changed": 0,
                                           "tags_added": 0, "tags_removed": 0,
                                           "metadata_changed": 0})

    def test_merge_preserves_all(self):
        event_a = misp_event("e1", attributes=[
            misp_attr("ip-dst", "10.0.0.1", "a1")],
            tags=[{"name": "tlp:green"}])
        event_a["Sighting"] = [{"attribute_uuid": "a1", "source": "local",
                                "date_sighting": "2026-01-01"}]
        event_b = misp_event("e2", attributes=[
            misp_attr("ip-dst", "10.0.0.1", "a1"),
            misp_attr("domain", "evil.example.com", "a2")],
            tags=[{"name": "tlp:green"}, {"name": "malware:x"}])
        event_b["Sighting"] = [{"attribute_uuid": "a2", "source": "local",
                                "date_sighting": "2026-01-02"}]
        result = compare_mod.misp_event_merge(event_a, event_b)
        merged = result["event"]
        self.assertEqual(result["added_attributes"], 1)
        self.assertEqual(len(merged["Attribute"]), 2)
        self.assertEqual(result["added_tags"], 1)
        self.assertEqual(len(merged["Sighting"]), 2)
        self.assertEqual(merged["uuid"], "e1")

    def test_merge_conflict_keeps_first(self):
        event_a = misp_event("e1", attributes=[
            misp_attr("ip-dst", "10.0.0.1", "a1", comment="a")])
        event_b = misp_event("e2", attributes=[
            misp_attr("ip-dst", "10.0.0.1", "a1", comment="b")])
        result = compare_mod.misp_event_merge(event_a, event_b)
        self.assertEqual(len(result["conflicts"]), 1)
        self.assertEqual(result["event"]["Attribute"][0]["comment"], "a")
        self.assertEqual(result["added_attributes"], 0)

    def test_merge_invalid(self):
        with self.assertRaises(ValidationError):
            compare_mod.misp_event_merge("nope", misp_event("e1"))


class TestMispAttributeTypeValidate(unittest.TestCase):
    def test_valid_values(self):
        cases = [
            ("ip-src", "192.168.0.1"), ("ip-dst", "2001:db8::1"),
            ("domain", "evil.example.com"), ("hostname", "host01"),
            ("url", "https://example.com/path?q=1"),
            ("email", "a@example.com"),
            ("md5", "d41d8cd98f00b204e9800998ecf8427e"),
            ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ("filename", "malware.exe"),
            ("regkey", r"HKEY_LOCAL_MACHINE\Software\Foo"),
            ("port", "443"), ("vulnerability", "CVE-2024-1234"),
            ("mac-address", "00:11:22:33:44:55"),
            ("AS", "AS15169"), ("mutex", "Global\\FooMutex"),
        ]
        for attr_type, value in cases:
            with self.subTest(attr_type=attr_type):
                result = reader_mod.misp_attribute_type_validate(attr_type, value)
                self.assertTrue(result["valid"], result["errors"])

    def test_invalid_values(self):
        cases = [
            ("ip-src", "999.1.1.1"), ("domain", "not a domain"),
            ("url", "notaurl"), ("email", "sem-arroba"),
            ("md5", "xyz"), ("sha256", "a" * 63),
            ("filename", "a/b/c.exe"), ("port", "70000"),
            ("vulnerability", "CVE-2024-12"), ("mac-address", "00:11:22"),
        ]
        for attr_type, value in cases:
            with self.subTest(attr_type=attr_type):
                result = reader_mod.misp_attribute_type_validate(attr_type, value)
                self.assertFalse(result["valid"])
                self.assertTrue(result["errors"])

    def test_composite_types(self):
        result = reader_mod.misp_attribute_type_validate("ip-dst|port", "10.0.0.1|443")
        self.assertTrue(result["valid"])
        result = reader_mod.misp_attribute_type_validate(
            "filename|sha256", "evil.exe|" + "a" * 64)
        self.assertTrue(result["valid"])
        result = reader_mod.misp_attribute_type_validate("ip-dst|port", "10.0.0.1")
        self.assertFalse(result["valid"])
        result = reader_mod.misp_attribute_type_validate("domain|ip",
                                                         "example.com|10.0.0.1")
        self.assertTrue(result["valid"])

    def test_unknown_type_and_bad_input(self):
        result = reader_mod.misp_attribute_type_validate("made-up-type", "x")
        self.assertFalse(result["valid"])
        result = reader_mod.misp_attribute_type_validate("ip-src", "")
        self.assertFalse(result["valid"])
        with self.assertRaises(ValidationError):
            reader_mod.misp_attribute_type_validate("", "x")
        with self.assertRaises(ValidationError):
            reader_mod.misp_attribute_type_validate("ip-src", 123)


class TestMispObjectTemplate(unittest.TestCase):
    TEMPLATE = {
        "name": "file",
        "meta-category": "file",
        "description": "Objeto de arquivo",
        "attributes": {
            "filename": {"misp-attribute": "filename", "required": True,
                         "description": "Nome do arquivo"},
            "md5": {"misp-attribute": "md5", "required": False},
            "size-in-bytes": {"misp-attribute": "text", "required": False,
                              "multiple": False},
        },
    }

    def test_parse_template(self):
        parsed = reader_mod.misp_object_template_parse(self.TEMPLATE)
        self.assertEqual(parsed["name"], "file")
        self.assertEqual(parsed["required_attributes"], ["filename"])
        self.assertIn("md5", parsed["optional_attributes"])
        self.assertEqual(parsed["attributes"]["md5"]["misp-attribute"], "md5")

    def test_parse_top_level_required_list(self):
        template = dict(self.TEMPLATE)
        template["required"] = ["md5"]
        parsed = reader_mod.misp_object_template_parse(template)
        self.assertIn("md5", parsed["required_attributes"])

    def test_parse_invalid(self):
        with self.assertRaises(ValidationError):
            reader_mod.misp_object_template_parse({"attributes": {}})
        with self.assertRaises(ValidationError):
            reader_mod.misp_object_template_parse(
                {"name": "x", "attributes": {"a": {"description": "sem tipo"}}})
        with self.assertRaises(ValidationError):
            reader_mod.misp_object_template_parse("not a dict")

    def test_validate_ok(self):
        obj = {"name": "file", "Attribute": [
            {"object_relation": "filename", "type": "filename", "value": "evil.exe"},
            {"object_relation": "md5", "type": "md5",
             "value": "d41d8cd98f00b204e9800998ecf8427e"},
        ]}
        result = reader_mod.misp_object_validate(obj, self.TEMPLATE)
        self.assertTrue(result["valid"], result["errors"])

    def test_validate_missing_unknown_and_bad_type(self):
        obj = {"name": "file", "Attribute": [
            {"object_relation": "md5", "type": "md5", "value": "not-a-hash"},
            {"object_relation": "weird", "type": "text", "value": "x"},
        ]}
        result = reader_mod.misp_object_validate(obj, self.TEMPLATE)
        self.assertFalse(result["valid"])
        self.assertEqual(result["missing"], ["filename"])
        self.assertEqual(result["unknown_relations"], ["weird"])
        self.assertEqual(len(result["type_errors"]), 1)
        self.assertIn("missing required attribute: filename", result["errors"])

    def test_validate_wrong_declared_type_and_duplicate(self):
        obj = {"name": "file", "Attribute": [
            {"object_relation": "filename", "type": "md5", "value": "evil.exe"},
            {"object_relation": "size-in-bytes", "type": "text", "value": "10"},
            {"object_relation": "size-in-bytes", "type": "text", "value": "20"},
        ]}
        result = reader_mod.misp_object_validate(obj, self.TEMPLATE)
        self.assertFalse(result["valid"])
        self.assertTrue(any("declares type" in e for e in result["errors"]))
        self.assertTrue(any("must not appear more than once" in e
                            for e in result["errors"]))

    def test_validate_name_mismatch(self):
        obj = {"name": "other", "Attribute": [
            {"object_relation": "filename", "type": "filename", "value": "a.exe"}]}
        result = reader_mod.misp_object_validate(obj, self.TEMPLATE)
        self.assertFalse(result["valid"])


class TestCtiExport(unittest.TestCase):
    def test_misp_export_csv(self):
        event = misp_event("event-1", "Campanha X", attributes=[
            misp_attr("ip-dst", "10.0.0.5", "a1", comment="C2",
                      to_ids=True),
            misp_attr("domain", "evil.example.com", "a2", to_ids=False),
        ])
        event["Attribute"][0]["Tag"] = [{"name": "tlp:amber"}]
        text = export_mod.misp_export_csv(event)
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["value"], "10.0.0.5")
        self.assertEqual(rows[0]["to_ids"], "1")
        self.assertEqual(rows[0]["tags"], "tlp:amber")
        self.assertEqual(rows[1]["to_ids"], "0")
        self.assertEqual(rows[0]["event_uuid"], "event-1")

    def test_misp_export_csv_empty_and_invalid(self):
        text = export_mod.misp_export_csv(misp_event("e1"))
        self.assertEqual(text.strip(),
                         "event_uuid,event_info,attribute_uuid,category,type,"
                         "value,comment,to_ids,timestamp,tags")
        with self.assertRaises(ValidationError):
            export_mod.misp_export_csv("not an event")

    def test_attack_matrix_export_csv(self):
        matrix = {"tactics": [
            {"id": "TA0001", "name": "Initial Access",
             "techniques": [
                 {"id": "T1566", "name": "Phishing", "covered": True,
                  "score": "0.9"},
                 {"id": "T1078", "name": "Valid Accounts", "covered": False}]},
            {"id": "TA0002", "name": "Execution",
             "techniques": [{"id": "T1059", "name": "Command Interpreter",
                             "covered": True}]},
        ]}
        text = export_mod.attack_matrix_export_csv(matrix)
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["technique_id"], "T1566")
        self.assertEqual(rows[0]["covered"], "1")
        self.assertEqual(rows[1]["covered"], "0")
        self.assertEqual(rows[2]["tactic_name"], "Execution")

    def test_attack_matrix_flat_list(self):
        matrix = [
            {"tactic": "Execution", "id": "T1059", "name": "CLI",
             "covered": True},
            {"tactic": "Execution", "id": "T1053", "name": "Scheduled Task",
             "covered": False},
        ]
        rows = list(csv.DictReader(
            io.StringIO(export_mod.attack_matrix_export_csv(matrix))))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["tactic_name"], "Execution")
        with self.assertRaises(ValidationError):
            export_mod.attack_matrix_export_csv("not a matrix")

    def test_ioc_export_blocklist_text(self):
        indicators = [
            {"type": "domain", "value": "evil.example.com"},
            {"type": "domain", "value": "bad.example.org"},
            {"type": "ip-dst", "value": "10.0.0.5"},
            {"type": "ip-dst", "value": "10.0.0.9", "active": False},
            {"type": "domain", "value": "evil.example.com"},
        ]
        result = export_mod.ioc_export_blocklist(indicators)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["skipped_inactive"], 1)
        self.assertEqual(result["types"], ["domain", "ip-dst"])
        self.assertEqual(result["blocklists"]["domain"],
                         "bad.example.org\nevil.example.com\n")
        self.assertEqual(result["blocklists"]["ip-dst"], "10.0.0.5\n")

    def test_ioc_export_blocklist_hosts_and_csv(self):
        indicators = [{"type": "domain", "value": "evil.example.com"},
                      {"type": "ip-dst", "value": "10.0.0.5"}]
        hosts = export_mod.ioc_export_blocklist(indicators, format="hosts")
        self.assertEqual(hosts["blocklists"]["domain"],
                         "0.0.0.0 evil.example.com\n")
        self.assertEqual(hosts["blocklists"]["ip-dst"], "10.0.0.5\n")
        as_csv = export_mod.ioc_export_blocklist(indicators, format="csv")
        self.assertEqual(as_csv["blocklists"]["domain"],
                         "domain,evil.example.com\n")
        with self.assertRaises(ValidationError):
            export_mod.ioc_export_blocklist(indicators, format="yaml")
        with self.assertRaises(ValidationError):
            export_mod.ioc_export_blocklist([{"type": "domain"}])
        with self.assertRaises(ValidationError):
            export_mod.ioc_export_blocklist("not a list")


class TestIndicatorTools(unittest.TestCase):
    def test_enrich_with_context(self):
        indicator = {"type": "domain", "value": "evil.example.com"}
        context = {
            "campaigns": [{"name": "Campanha X",
                           "indicators": ["evil.example.com", "10.0.0.5"]}],
            "actors": [{"name": "Grupo Y",
                        "indicators": ["evil.example.com"]}],
            "techniques": [{"name": "T1059",
                            "indicators": ["other.example.com"]}],
        }
        result = ind_mod.ioc_context_enrich(indicator, context)
        self.assertEqual(result["context"]["campaigns"], ["Campanha X"])
        self.assertEqual(result["context"]["actors"], ["Grupo Y"])
        self.assertEqual(result["context"]["techniques"], [])
        self.assertIn("10.0.0.5", result["context"]["related_indicators"])
        self.assertGreater(result["context"]["score"], 0)
        self.assertEqual(result["context"]["matched_records"], 2)
        self.assertEqual(result["value"], "evil.example.com")

    def test_enrich_no_match_and_list_context(self):
        indicator = {"type": "ip-dst", "value": "8.8.8.8"}
        result = ind_mod.ioc_context_enrich(
            indicator, [{"kind": "campaign", "name": "C",
                         "indicators": ["1.1.1.1"]}])
        self.assertEqual(result["context"]["score"], 0.0)
        self.assertEqual(result["context"]["matched_records"], 0)
        result = ind_mod.ioc_context_enrich(indicator)
        self.assertEqual(result["context"]["campaigns"], [])

    def test_enrich_invalid(self):
        with self.assertRaises(ValidationError):
            ind_mod.ioc_context_enrich({"type": "domain"})
        with self.assertRaises(ValidationError):
            ind_mod.ioc_context_enrich("evil.example.com")

    def test_relationship_link_shared(self):
        indicators = [
            {"id": "i1", "type": "domain", "value": "a.evil.example.com",
             "campaign": "Campanha X", "infrastructure": "infra-1"},
            {"id": "i2", "type": "domain", "value": "b.evil.example.com",
             "campaign": "Campanha X", "infrastructure": "infra-1"},
            {"id": "i3", "type": "ip-dst", "value": "10.0.0.5",
             "campaign": "Outra"},
        ]
        result = ind_mod.ioc_relationship_link(indicators)
        reasons = {e["reason"] for e in result["edges"]}
        self.assertIn("shared-campaign", reasons)
        self.assertIn("shared-infrastructure", reasons)
        self.assertIn("shared-domain", reasons)
        self.assertEqual(result["node_count"], 3)
        self.assertEqual(result["group_count"], 2)
        group_with_i1 = [g for g in result["groups"] if "i1" in g][0]
        self.assertEqual(group_with_i1, ["i1", "i2"])

    def test_relationship_link_duplicate_and_explicit(self):
        indicators = [
            {"type": "domain", "value": "evil.example.com"},
            {"type": "domain", "value": "evil.example.com"},
            {"type": "ip-dst", "value": "10.0.0.5"},
        ]
        result = ind_mod.ioc_relationship_link(
            indicators,
            links=[{"source": "domain:evil.example.com",
                    "target": "ip-dst:10.0.0.5", "reason": "resolves-to"}])
        reasons = {e["reason"] for e in result["edges"]}
        self.assertIn("duplicate", reasons)
        self.assertIn("resolves-to", reasons)
        self.assertEqual(result["group_count"], 1)

    def test_relationship_link_invalid(self):
        with self.assertRaises(ValidationError):
            ind_mod.ioc_relationship_link([])
        with self.assertRaises(ValidationError):
            ind_mod.ioc_relationship_link([{"type": "domain"}])
        with self.assertRaises(ValidationError):
            ind_mod.ioc_relationship_link(
                [{"type": "domain", "value": "a.example.com"}],
                links=[{"source": "a", "target": "b"}])


class TestSigmaMetadataValidate(unittest.TestCase):
    def test_valid_metadata(self):
        result = sigmaval_mod.sigma_rule_metadata_validate(SIGMA_RULE)
        self.assertTrue(result["valid"], result["errors"])
        self.assertEqual(result["metadata"]["author"], "Tester")
        self.assertEqual(result["metadata"]["status"], "test")
        self.assertEqual(result["metadata"]["level"], "high")
        self.assertEqual(result["warnings"], [])

    def test_missing_metadata(self):
        rule = {"title": "Sem metadados", "logsource": {"product": "windows"},
                "detection": {"selection": {"Image": "x"}, "condition": "selection"}}
        result = sigmaval_mod.sigma_rule_metadata_validate(rule)
        self.assertFalse(result["valid"])
        self.assertIn("missing required metadata: author", result["errors"])
        self.assertIn("missing required metadata: date", result["errors"])
        self.assertIn("missing required metadata: status", result["errors"])
        self.assertIn("missing required metadata: level", result["errors"])

    def test_invalid_date_status_level_id(self):
        rule = {"title": "Ruim", "id": "not-a-uuid", "author": "A",
                "date": "2026-13-40", "status": "weird", "level": "severe",
                "logsource": {"product": "windows"},
                "detection": {"selection": {"Image": "x"}, "condition": "selection"}}
        result = sigmaval_mod.sigma_rule_metadata_validate(rule)
        self.assertFalse(result["valid"])
        self.assertTrue(any("invalid date" in e for e in result["errors"]))
        self.assertTrue(any("unknown status" in e for e in result["errors"]))
        self.assertTrue(any("unknown level" in e for e in result["errors"]))
        self.assertTrue(any("invalid id" in e for e in result["errors"]))

    def test_warnings(self):
        rule = dict(SIGMA_MINIMAL)
        rule.update({"author": "A", "date": "2026-01-01", "status": "stable",
                     "level": "low", "tags": ["weird-tag"],
                     "references": ["not-a-url"]})
        result = sigmaval_mod.sigma_rule_metadata_validate(rule)
        self.assertTrue(result["valid"])
        self.assertTrue(any("attack.*" in w for w in result["warnings"]))
        self.assertTrue(any("not an http(s) URL" in w for w in result["warnings"]))

    def test_invalid_rule_input(self):
        with self.assertRaises(ValidationError):
            sigmaval_mod.sigma_rule_metadata_validate("")


class TestCvePatchTrack(unittest.TestCase):
    def test_patched_and_vulnerable(self):
        result = vuln_mod.cve_patch_track(
            "CVE-2024-1234",
            products=[
                {"product": "FooApp", "version": "2.1.0", "fixed_in": "2.0.5"},
                {"product": "BarLib", "version": "1.0.0", "fixed_in": "1.2.0"},
            ])
        self.assertEqual(result["cve"], "CVE-2024-1234")
        by_product = {p["product"]: p for p in result["products"]}
        self.assertEqual(by_product["FooApp"]["status"], "patched")
        self.assertTrue(by_product["FooApp"]["patched"])
        self.assertEqual(by_product["BarLib"]["status"], "vulnerable")
        self.assertEqual(result["summary"], {"patched": 1, "vulnerable": 1,
                                             "not-affected": 0, "unknown": 0,
                                             "total": 2})
        self.assertEqual(result["overall"], "partially-patched")

    def test_cve_dict_with_patches(self):
        cve = {"id": "cve-2024-9999",
               "patches": [{"product": "FooApp", "fixed_in": "3.0.0",
                            "status": "patched", "date": "2024-06-01"}]}
        result = vuln_mod.cve_patch_track(
            cve, products=[{"product": "FooApp", "version": "3.0.1"}])
        self.assertEqual(result["cve"], "CVE-2024-9999")
        self.assertEqual(result["products"][0]["status"], "patched")
        self.assertEqual(result["products"][0]["patch_date"], "2024-06-01")
        self.assertEqual(result["overall"], "patched")

    def test_not_affected_and_unknown(self):
        cve = {"id": "CVE-2024-5555", "affected": ["FooApp"]}
        result = vuln_mod.cve_patch_track(
            cve, products=[{"product": "OtherApp", "version": "1.0"},
                           {"product": "FooApp", "version": "1.0"}])
        by_product = {p["product"]: p for p in result["products"]}
        self.assertEqual(by_product["OtherApp"]["status"], "not-affected")
        self.assertEqual(by_product["FooApp"]["status"], "unknown")
        self.assertEqual(result["overall"], "unknown")

    def test_version_comparison(self):
        result = vuln_mod.cve_patch_track(
            "CVE-2024-0001",
            products=[{"product": "App", "version": "1.10.0",
                       "fixed_in": "1.9.9"}])
        self.assertEqual(result["products"][0]["status"], "patched")
        result = vuln_mod.cve_patch_track(
            "CVE-2024-0001",
            products=[{"product": "App", "version": "1.9.9",
                       "fixed_in": "1.9.9"}])
        self.assertEqual(result["products"][0]["status"], "patched")

    def test_invalid_cve_and_products(self):
        with self.assertRaises(ValidationError):
            vuln_mod.cve_patch_track("not-a-cve", products=[])
        with self.assertRaises(ValidationError):
            vuln_mod.cve_patch_track("CVE-2024-1234",
                                     products=[{"product": "App"}])
        with self.assertRaises(ValidationError):
            vuln_mod.cve_patch_track("CVE-2024-1234", products="nope")
        with self.assertRaises(ValidationError):
            vuln_mod.cve_patch_track(123)


if __name__ == "__main__":
    unittest.main()
