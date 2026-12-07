"""Testes do lote F02 (CTI: YARA, STIX bundle, OpenCTI e decay) — fixtures sintéticas, sem rede."""

import json
import math
import os
import tempfile
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import cti_bundle_model_cand_f1 as bundle_mod
from garbage_intel.modules import cti_decay as decay_mod
from garbage_intel.modules import cti_opencti as opencti_mod
from garbage_intel.modules import cti_yara as yara_mod

RULE = """import "pe"

rule test_malware : trojan testfam {
    meta:
        author = "Tester"
        description = "Regra de teste"
        date = "2026-01-01"
        family = "TestFam"
        mitre_attack = "T1059.001"
    strings:
        $a = "malware" ascii nocase
        $b = { 4D 5A ?? 90 }
        $c = /evil[0-9]+/ nocase
    condition:
        any of them
}
"""

RULE2 = """rule test_malware2 : testfam {
    meta:
        author = "Tester"
        description = "Segunda regra"
        date = "2026-02-01"
        family = "TestFam"
    strings:
        $a = "malware" ascii
        $b = "payload" ascii
    condition:
        $a and $b
}
"""

RULE_OLD = """rule old_rule : testfam {
    meta:
        author = "Tester"
        description = "Regra antiga"
        date = "2020-01-01"
        family = "OldFam"
    strings:
        $a = "oldstring" ascii
    condition:
        $a
}
"""


def stix_obj(oid, otype, **fields):
    obj = {"type": otype, "id": oid, "created": "2026-01-01T00:00:00Z",
           "modified": "2026-01-02T00:00:00Z"}
    obj.update(fields)
    return obj


def bundle(*objects):
    return {"type": "bundle", "id": "bundle--test", "objects": list(objects)}


IND = stix_obj("indicator--1", "indicator", name="Bad IP", pattern="[ipv4-addr:value='10.0.0.1']")
MAL = stix_obj("malware--1", "malware", name="TestMalware", aliases=["TestMal"])
INTR = stix_obj("intrusion-set--1", "intrusion-set", name="TestGroup",
                aliases=["TG"], primary_motivation="espionage")
CAMP = stix_obj("campaign--1", "campaign", name="TestCampaign", first_seen="2026-01-05T00:00:00Z")
REL = stix_obj("relationship--1", "relationship", relationship_type="uses",
               source_ref="intrusion-set--1", target_ref="malware--1")
REL2 = stix_obj("relationship--2", "relationship", relationship_type="uses",
                source_ref="malware--1", target_ref="attack-pattern--1")
AP = stix_obj("attack-pattern--1", "attack-pattern", name="PowerShell",
              external_references=[{"source_name": "mitre-attack", "external_id": "T1059.001"}])
SIGHT = stix_obj("sighting--1", "sighting", sighting_of_ref="indicator--1",
                 first_seen="2026-01-03T00:00:00Z", last_seen="2026-01-10T00:00:00Z")
VULN = stix_obj("vulnerability--1", "vulnerability", name="CVE-2026-1234",
                external_references=[{"source_name": "cve", "external_id": "CVE-2026-1234"}])
IDENT = stix_obj("identity--1", "identity", name="Acme Corp", identity_class="organization")
IDENT2 = stix_obj("identity--2", "identity", name="acme corp", identity_class="organization")
TOOL = stix_obj("tool--1", "tool", name="Mimikatz")


class TestYara(unittest.TestCase):
    def test_parse(self):
        parsed = yara_mod.yara_rule_parse(RULE)
        self.assertEqual(parsed["name"], "test_malware")
        self.assertEqual(parsed["tags"], ["trojan", "testfam"])
        self.assertEqual(parsed["meta"]["author"], "Tester")
        self.assertEqual(len(parsed["strings"]), 3)
        self.assertEqual(parsed["strings"][0]["type"], "text")
        self.assertEqual(parsed["strings"][1]["type"], "hex")
        self.assertEqual(parsed["strings"][2]["type"], "regex")
        self.assertEqual(parsed["imports"], ["pe"])
        self.assertIn("any of them", parsed["condition"])

    def test_parse_invalid(self):
        with self.assertRaises(ValidationError):
            yara_mod.yara_rule_parse("isto não é uma regra")
        with self.assertRaises(ValidationError):
            yara_mod.yara_rule_parse("")

    def test_lint_clean_and_dirty(self):
        self.assertEqual(yara_mod.yara_rule_lint(RULE), [])
        bad = "rule x {\n meta:\n  author = \"A\"\n strings:\n  $a = \"ab\" ascii\n condition:\n  $b\n}"
        issues = yara_mod.yara_rule_lint(bad)
        codes = {i["code"] for i in issues}
        self.assertIn("undefined-string", codes)
        self.assertIn("short-string", codes)
        self.assertIn("missing-description", codes)

    def test_meta_validate(self):
        ok = yara_mod.yara_meta_validate({"author": "A", "description": "d", "date": "2026-01-01"})
        self.assertTrue(ok["valid"])
        bad = yara_mod.yara_meta_validate({"author": "", "date": "01/01/2026"})
        self.assertFalse(bad["valid"])
        self.assertIn("author", bad["missing"])
        self.assertTrue(bad["errors"])
        from_text = yara_mod.yara_meta_validate(RULE)
        self.assertTrue(from_text["valid"])
        with self.assertRaises(ValidationError):
            yara_mod.yara_meta_validate("não é dict")

    def test_string_extract(self):
        strings = yara_mod.yara_string_extract(RULE)
        self.assertEqual([s["name"] for s in strings], ["$a", "$b", "$c"])
        self.assertIn("nocase", strings[0]["modifiers"])
        self.assertEqual(strings[1]["value"], "4D 5A ?? 90")

    def test_condition_analyze(self):
        info = yara_mod.yara_condition_analyze(RULE2)
        self.assertEqual(info["referenced"], ["$a", "$b"])
        self.assertEqual(info["undefined"], [])
        self.assertIn("and", info["operators"])
        self.assertFalse(info["uses_filesize"])

    def test_performance_estimate(self):
        est = yara_mod.yara_rule_performance_estimate(RULE)
        self.assertGreater(est["total_cost"], 0)
        self.assertEqual(est["string_count"], 3)
        self.assertIn(est["level"], ("baixo", "médio", "alto"))
        self.assertEqual(len(est["per_string"]), 3)

    def test_imports_list(self):
        imports = yara_mod.yara_imports_list(RULE)
        self.assertEqual(imports[0]["module"], "pe")
        self.assertFalse(imports[0]["used"])
        self.assertTrue(imports[0]["known"])
        self.assertEqual(yara_mod.yara_imports_list(RULE2), [])

    def test_rule_set_build(self):
        built = yara_mod.yara_rule_set_build([RULE, RULE2, RULE_OLD], tag="testfam")
        self.assertEqual(built["count"], 3)
        by_author = yara_mod.yara_rule_set_build([RULE, RULE2], author="tester")
        self.assertEqual(by_author["count"], 2)
        by_family = yara_mod.yara_rule_set_build([RULE, RULE_OLD], family="OldFam")
        self.assertEqual(by_family["count"], 1)
        with self.assertRaises(ValidationError):
            yara_mod.yara_rule_set_build("não é lista")

    def test_rule_test_samples(self):
        result = yara_mod.yara_rule_test_samples(RULE, [b"tem MALWARE aqui", b"nada"])
        self.assertEqual(result["matches"], 1)
        self.assertTrue(result["results"][0]["matched"])
        self.assertIn("$a", result["results"][0]["strings_matched"])
        self.assertAlmostEqual(result["match_rate"], 0.5)
        result2 = yara_mod.yara_rule_test_samples(RULE2, [{"name": "s1", "data": b"malware payload"}])
        self.assertEqual(result2["matches"], 1)
        hex_result = yara_mod.yara_rule_test_samples(RULE, [bytes([0x4D, 0x5A, 0x00, 0x90])])
        self.assertEqual(hex_result["matches"], 1)
        with self.assertRaises(ValidationError):
            yara_mod.yara_rule_test_samples(RULE, "não é lista")

    def test_provenance(self):
        prov = yara_mod.yara_rule_provenance(RULE, source="feed-x")
        self.assertEqual(prov["rule"], "test_malware")
        self.assertEqual(prov["source"], "feed-x")
        self.assertEqual(prov["author"], "Tester")
        self.assertIn("recorded_at", prov)
        with self.assertRaises(ValidationError):
            yara_mod.yara_rule_provenance(RULE, history="não é lista")

    def test_version_diff(self):
        diff = yara_mod.yara_rule_version_diff(RULE, RULE.replace('"Regra de teste"', '"Regra nova"'))
        self.assertTrue(diff["changed"])
        self.assertIn("description", diff["meta_changed"])
        self.assertFalse(diff["condition_changed"])
        same = yara_mod.yara_rule_version_diff(RULE, RULE)
        self.assertFalse(same["changed"])

    def test_string_entropy(self):
        ent = yara_mod.yara_string_entropy(RULE)
        self.assertEqual(len(ent["per_string"]), 3)
        self.assertGreaterEqual(ent["average_entropy"], 0)
        self.assertIn(ent["most_specific"], ("$a", "$b", "$c"))

    def test_hex_validate(self):
        ok = yara_mod.yara_hex_string_validate("4D 5A ?? [0-10] 90")
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["bytes"], 3)
        self.assertEqual(ok["wildcards"], 1)
        self.assertEqual(ok["jumps"], 1)
        bad = yara_mod.yara_hex_string_validate("ZZ 4D")
        self.assertFalse(bad["valid"])
        from_rule = yara_mod.yara_hex_string_validate(RULE)
        self.assertTrue(from_rule["valid"])
        with self.assertRaises(ValidationError):
            yara_mod.yara_hex_string_validate(123)

    def test_regex_validate(self):
        ok = yara_mod.yara_regex_validate("evil[0-9]+")
        self.assertTrue(ok["valid"])
        self.assertFalse(ok["risky"])
        bad = yara_mod.yara_regex_validate("([a-z]+)+")
        self.assertTrue(bad["valid"])
        self.assertTrue(bad["risky"])
        invalid = yara_mod.yara_regex_validate("[abc")
        self.assertFalse(invalid["valid"])
        from_rule = yara_mod.yara_regex_validate(RULE)
        self.assertTrue(from_rule["valid"])

    def test_tag_index(self):
        index = yara_mod.yara_rule_tag_index([RULE, RULE2, RULE_OLD])
        self.assertEqual(index["testfam"], ["old_rule", "test_malware", "test_malware2"])
        self.assertEqual(index["trojan"], ["test_malware"])

    def test_author_index(self):
        index = yara_mod.yara_rule_author_index([RULE, RULE2, RULE_OLD])
        self.assertEqual(index["Tester"]["count"], 3)
        self.assertIn("TestFam", index["Tester"]["families"])

    def test_family_group(self):
        groups = yara_mod.yara_rule_family_group([RULE, RULE2, RULE_OLD])
        self.assertEqual(groups["TestFam"], ["test_malware", "test_malware2"])
        self.assertEqual(groups["OldFam"], ["old_rule"])

    def test_expire(self):
        result = yara_mod.yara_rule_expire([RULE, RULE_OLD], max_age_days=365,
                                           reference_date="2026-12-06")
        by_name = {r["rule"]: r for r in result}
        self.assertFalse(by_name["test_malware"]["expired"])
        self.assertTrue(by_name["old_rule"]["expired"])
        extinct = yara_mod.yara_rule_expire([RULE], extinct_families=["TestFam"])
        self.assertTrue(extinct[0]["expired"])
        with self.assertRaises(ValidationError):
            yara_mod.yara_rule_expire([RULE], max_age_days=-1)

    def test_supersede(self):
        out = yara_mod.yara_rule_supersede("old_rule", "test_malware", [])
        self.assertEqual(out["record"]["superseded_by"], "test_malware")
        self.assertEqual(len(out["registry"]), 1)
        out2 = yara_mod.yara_rule_supersede("old_rule", "test_malware2", out["registry"])
        self.assertEqual(out2["record"]["superseded_by"], "test_malware2")
        with self.assertRaises(ValidationError):
            yara_mod.yara_rule_supersede("a", "a", [])

    def test_module_usage_map(self):
        usage = yara_mod.yara_module_usage_map([RULE, RULE2])
        self.assertEqual(usage["pe"]["count"], 1)
        self.assertEqual(usage["pe"]["rules"], ["test_malware"])

    def test_condition_complexity(self):
        simple = yara_mod.yara_condition_complexity(RULE)
        self.assertIn(simple["level"], ("simples", "moderada", "complexa"))
        complex_rule = yara_mod.yara_condition_complexity(RULE2.replace("$a and $b", "($a and $b) or (not $a and $b)"))
        self.assertGreater(complex_rule["score"], simple["score"])

    def test_render_roundtrip(self):
        rendered = yara_mod.yara_rule_render(RULE)
        parsed = yara_mod.yara_rule_parse(rendered)
        self.assertEqual(parsed["name"], "test_malware")
        self.assertEqual(parsed["meta"]["author"], "Tester")
        self.assertEqual(len(parsed["strings"]), 3)
        self.assertEqual(yara_mod.yara_rule_render(RULE2).count("rule test_malware2"), 1)

    def test_deduplicate(self):
        out = yara_mod.yara_rule_deduplicate([RULE, RULE, RULE2])
        self.assertEqual(len(out["rules"]), 2)
        self.assertEqual(out["removed"], 1)
        self.assertEqual(out["duplicates"], ["test_malware"])

    def test_coverage_map(self):
        coverage = yara_mod.yara_rule_coverage_map([RULE, RULE2])
        self.assertEqual(coverage["TestFam"]["rules"], ["test_malware", "test_malware2"])
        self.assertIn("T1059.001", coverage["TestFam"]["techniques"])


class TestBundleModel(unittest.TestCase):
    def test_object_versioning(self):
        v1 = stix_obj("malware--1", "malware", name="Old", modified="2026-01-01T00:00:00Z")
        v2 = stix_obj("malware--1", "malware", name="New", modified="2026-02-01T00:00:00Z")
        out = bundle_mod.stix_object_versioning(v2, [v1])
        self.assertEqual(out["current"]["name"], "New")
        self.assertEqual(out["version_count"], 2)
        self.assertEqual(out["history"][0]["name"], "Old")

    def test_relationship_graph(self):
        graph = bundle_mod.stix_relationship_graph(bundle(IND, MAL, INTR, REL))
        self.assertEqual(graph["node_count"], 4)
        self.assertEqual(graph["edge_count"], 1)
        self.assertIn("malware--1", graph["adjacency"]["intrusion-set--1"])

    def test_graph_shortest_path(self):
        b = bundle(IND, MAL, INTR, AP, REL, REL2)
        path = bundle_mod.stix_graph_shortest_path(b, "intrusion-set--1", "attack-pattern--1")
        self.assertTrue(path["found"])
        self.assertEqual(path["path"], ["intrusion-set--1", "malware--1", "attack-pattern--1"])
        self.assertEqual(path["length"], 2)
        missing = bundle_mod.stix_graph_shortest_path(b, "intrusion-set--1", "indicator--1")
        self.assertFalse(missing["found"])
        with self.assertRaises(ValidationError):
            bundle_mod.stix_graph_shortest_path(b, "", "indicator--1")

    def test_sighting_summary(self):
        summary = bundle_mod.stix_sighting_summary(bundle(IND, SIGHT))
        self.assertEqual(summary["indicator--1"]["count"], 1)
        self.assertEqual(summary["indicator--1"]["first_seen"], "2026-01-03T00:00:00Z")
        self.assertEqual(summary["indicator--1"]["last_seen"], "2026-01-10T00:00:00Z")

    def test_marking_apply_and_filter(self):
        marked = bundle_mod.stix_marking_apply(bundle(IND), "TLP:AMBER")
        self.assertTrue(any(o["type"] == "marking-definition" for o in marked["objects"]))
        self.assertIn("marking-definition--tlp-amber", marked["objects"][0]["object_marking_refs"])
        visible = bundle_mod.stix_marking_filter(marked, ["TLP:GREEN"])
        self.assertEqual(visible["objects"], [])
        visible2 = bundle_mod.stix_marking_filter(marked, ["TLP:RED"])
        self.assertEqual(len(visible2["objects"]), 2)
        with self.assertRaises(ValidationError):
            bundle_mod.stix_marking_apply(bundle(IND), "TLP:ROSA")

    def test_bundle_split(self):
        split = bundle_mod.stix_bundle_split(bundle(IND, MAL, INTR), by="type")
        self.assertEqual(sorted(split), ["indicator", "intrusion-set", "malware"])
        self.assertEqual(len(split["malware"]["objects"]), 1)
        with self.assertRaises(ValidationError):
            bundle_mod.stix_bundle_split(bundle(IND), by="outro")

    def test_bundle_merge(self):
        merged = bundle_mod.stix_bundle_merge([bundle(IND), bundle(MAL, IND)])
        self.assertEqual(len(merged["objects"]), 2)
        self.assertEqual(merged["merged_from"], 2)
        with self.assertRaises(ValidationError):
            bundle_mod.stix_bundle_merge([])

    def test_bundle_deduplicate(self):
        out = bundle_mod.stix_bundle_deduplicate(bundle(IND, IND, MAL))
        self.assertEqual(out["removed"], 1)
        self.assertEqual(out["count"], 2)
        self.assertEqual(len(out["bundle"]["objects"]), 2)

    def test_extension_register_validate(self):
        reg = bundle_mod.stix_extension_register("x-test", {"score": "integer", "note": "string"})
        self.assertEqual(reg["fields"]["score"], "integer")
        obj = {"type": "malware", "id": "malware--1",
               "extensions": {"x-test": {"score": 80, "note": "ok"}}}
        self.assertTrue(bundle_mod.stix_extension_validate(obj, "x-test")["valid"])
        bad = {"type": "malware", "id": "malware--1",
               "extensions": {"x-test": {"score": "alto"}}}
        result = bundle_mod.stix_extension_validate(bad, "x-test")
        self.assertFalse(result["valid"])
        unknown = bundle_mod.stix_extension_validate(
            {"type": "malware", "id": "malware--1", "extensions": {"x-nope": {}}})
        self.assertIn("x-nope", unknown["unknown_fields"])
        with self.assertRaises(ValidationError):
            bundle_mod.stix_extension_register("x-bad", {"f": "desconhecido"})

    def test_custom_object_parse(self):
        parsed = bundle_mod.stix_custom_object_parse(
            {"type": "x-custom", "id": "x-custom--1", "created": "2026-01-01T00:00:00Z",
             "custom_field": 42})
        self.assertEqual(parsed["custom_fields"]["custom_field"], 42)
        self.assertIn("created", parsed["known_fields"])
        with self.assertRaises(ValidationError):
            bundle_mod.stix_custom_object_parse({"type": "x-custom"})

    def test_language_content(self):
        obj = {"type": "malware", "id": "malware--1",
               "langs": {"en": {"name": "Bad"}, "pt-BR": {"name": "Ruim"}}}
        out = bundle_mod.stix_language_content(obj, "pt-BR")
        self.assertEqual(out["language"], "pt-BR")
        self.assertEqual(out["content"]["name"], "Ruim")
        fallback = bundle_mod.stix_language_content(obj, "fr")
        self.assertEqual(fallback["language"], "en")
        plain = bundle_mod.stix_language_content({"type": "malware", "id": "m--1", "name": "X"})
        self.assertEqual(plain["language"], "und")

    def test_identity_resolve(self):
        out = bundle_mod.stix_identity_resolve(bundle(IDENT, IDENT2))
        self.assertEqual(out["canonical"]["acme corp"], "identity--1")
        self.assertEqual(out["duplicates"]["identity--2"], "identity--1")

    def test_location_resolve(self):
        loc = bundle_mod.stix_location_resolve(
            {"type": "location", "name": "Brasil", "country": "BR",
             "latitude": -22.9, "longitude": -43.1})
        self.assertTrue(loc["valid"])
        self.assertEqual(loc["country"], "BR")
        bad = bundle_mod.stix_location_resolve({"type": "location", "latitude": 200})
        self.assertFalse(bad["valid"])
        by_name = bundle_mod.stix_location_resolve("Brasil")
        self.assertEqual(by_name["name"], "Brasil")

    def test_infrastructure_chain(self):
        infra = stix_obj("infrastructure--1", "infrastructure", name="C2")
        rel = stix_obj("relationship--9", "relationship", relationship_type="uses",
                       source_ref="malware--1", target_ref="infrastructure--1")
        out = bundle_mod.stix_infrastructure_chain(bundle(MAL, infra, rel), "malware--1")
        self.assertEqual(out["infrastructure"], ["infrastructure--1"])
        self.assertEqual(out["length"], 2)
        with self.assertRaises(ValidationError):
            bundle_mod.stix_infrastructure_chain(bundle(MAL), "inexistente--1")

    def test_malware_family_group(self):
        other = stix_obj("malware--2", "malware", name="TestMal", aliases=["TestMalware"])
        groups = bundle_mod.stix_malware_family_group(bundle(MAL, other))
        # Família canônica é o menor nome conhecido entre nome e aliases.
        self.assertEqual(groups["testmal"], ["malware--1", "malware--2"])

    def test_campaign_timeline(self):
        timeline = bundle_mod.stix_campaign_timeline(bundle(CAMP, IND, SIGHT))
        self.assertGreater(timeline["event_count"], 0)
        self.assertEqual(timeline["events"][0]["id"], "indicator--1")

    def test_intrusion_set_profile(self):
        profile = bundle_mod.stix_intrusion_set_profile(bundle(INTR, MAL, AP, REL, REL2), "intrusion-set--1")
        self.assertEqual(profile["name"], "TestGroup")
        self.assertEqual(profile["primary_motivation"], "espionage")
        self.assertIn("PowerShell", profile["techniques"])
        with self.assertRaises(ValidationError):
            bundle_mod.stix_intrusion_set_profile(bundle(MAL), "malware--1")

    def test_tool_capability_map(self):
        rel = stix_obj("relationship--3", "relationship", relationship_type="uses",
                       source_ref="tool--1", target_ref="attack-pattern--1")
        mapping = bundle_mod.stix_tool_capability_map(bundle(TOOL, AP, rel))
        self.assertEqual(mapping["Mimikatz"], ["PowerShell"])

    def test_vulnerability_link(self):
        links = bundle_mod.stix_vulnerability_link(bundle(VULN, IDENT))
        self.assertEqual(links["vulnerability--1"]["cves"], ["CVE-2026-1234"])

    def test_observable_deref(self):
        obs = stix_obj("observed-data--1", "observed-data",
                       objects={"0": {"type": "ipv4-addr", "value": "10.0.0.1"}})
        out = bundle_mod.stix_observable_deref(bundle(obs), "observed-data--1")
        self.assertTrue(out["resolved"])
        inner = stix_obj("artifact--1", "artifact", value="payload")
        ref = stix_obj("observed-data--2", "observed-data", object_refs=["artifact--1"])
        out2 = bundle_mod.stix_observable_deref(bundle(ref, inner), "observed-data--2")
        self.assertEqual(out2["value"], "payload")
        with self.assertRaises(ValidationError):
            bundle_mod.stix_observable_deref(bundle(obs), "inexistente--1")

    def test_misp_sighting_record(self):
        rec = bundle_mod.misp_sighting_record("attr-uuid-1", source="sensor-1",
                                              when="2026-01-01T00:00:00Z")
        self.assertEqual(rec["attribute"], "attr-uuid-1")
        self.assertEqual(rec["type_label"], "seen")
        rec2 = bundle_mod.misp_sighting_record({"uuid": "u2"}, sighting_type=1)
        self.assertEqual(rec2["type_label"], "false-positive")
        with self.assertRaises(ValidationError):
            bundle_mod.misp_sighting_record("x", sighting_type=9)
        with self.assertRaises(ValidationError):
            bundle_mod.misp_sighting_record("")


class TestOpenCTI(unittest.TestCase):
    def test_entity_parse(self):
        parsed = opencti_mod.opencti_entity_parse(MAL)
        self.assertEqual(parsed["category"], "threat")
        self.assertTrue(parsed["known_type"])
        self.assertEqual(opencti_mod.opencti_entity_parse(IND)["category"], "observable")
        with self.assertRaises(ValidationError):
            opencti_mod.opencti_entity_parse({"type": "malware"})

    def test_observable_classify(self):
        ok = opencti_mod.opencti_observable_classify({"type": "IPv4-Addr", "value": "10.0.0.1"})
        self.assertTrue(ok["valid"])
        bad = opencti_mod.opencti_observable_classify({"type": "IPv4-Addr", "value": "999.1.1.1"})
        self.assertFalse(bad["valid"])
        sha = opencti_mod.opencti_observable_classify({"type": "SHA-256", "value": "a" * 64})
        self.assertTrue(sha["valid"])
        unknown = opencti_mod.opencti_observable_classify({"type": "X-Addr", "value": "1"})
        self.assertFalse(unknown["valid"])
        with self.assertRaises(ValidationError):
            opencti_mod.opencti_observable_classify({"value": "10.0.0.1"})

    def test_relation_validate(self):
        ok = opencti_mod.opencti_relation_validate(INTR, "uses", MAL)
        self.assertTrue(ok["valid"])
        bad = opencti_mod.opencti_relation_validate(MAL, "uses", IDENT)
        self.assertFalse(bad["valid"])
        self.assertIn("não permitida", bad["reason"])
        by_type = opencti_mod.opencti_relation_validate("intrusion-set", "targets", "location")
        self.assertTrue(by_type["valid"])

    def test_label_apply(self):
        out = opencti_mod.opencti_label_apply(
            MAL, [{"label": "ransomware", "field": "name", "pattern": "malware"}])
        self.assertIn("ransomware", out["labels"])
        self.assertEqual(out["applied"], ["ransomware"])
        out2 = opencti_mod.opencti_label_apply(
            MAL, [{"label": "x", "field": "name", "pattern": "zzz"}])
        self.assertEqual(out2["applied"], [])
        with self.assertRaises(ValidationError):
            opencti_mod.opencti_label_apply(MAL, [{"field": "name"}])

    def test_marking_resolve(self):
        marking = stix_obj("marking-definition--1", "marking-definition", name="TLP:RED",
                           definition={"tlp": "TLP:RED"})
        ind = dict(IND, object_marking_refs=["marking-definition--1"])
        rel = stix_obj("relationship--5", "relationship", relationship_type="indicates",
                       source_ref="indicator--1", target_ref="malware--1")
        out = opencti_mod.opencti_marking_resolve(bundle(ind, MAL, marking, rel))
        self.assertEqual(out["indicator--1"]["marking"], "TLP:RED")
        self.assertEqual(out["malware--1"]["marking"], "TLP:RED")
        self.assertIn("indicator--1", out["malware--1"]["inherited_from"])

    def test_workspace_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ws.json")
            out = opencti_mod.opencti_workspace_export(
                {"name": "Caso 1", "entities": [MAL, IND]}, path)
            self.assertEqual(out["entities"], 2)
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            self.assertEqual(data["name"], "Caso 1")
            self.assertEqual(len(data["entities"]), 2)

    def test_connector_manifest(self):
        manifest = opencti_mod.opencti_connector_manifest(
            {"name": "feed-x", "version": "1.0", "types": ["malware", "indicator"]})
        self.assertTrue(manifest["valid"])
        self.assertEqual(manifest["types"], ["indicator", "malware"])
        invalid = opencti_mod.opencti_connector_manifest({"name": "", "types": []})
        self.assertFalse(invalid["valid"])

    def test_stix_import_map(self):
        out = opencti_mod.opencti_stix_import_map(bundle(MAL, IND, {"type": "x-custom", "id": "x--1"}))
        self.assertEqual(out["mapping"]["malware--1"], "malware")
        self.assertEqual(out["unknown"], ["x--1"])
        self.assertEqual(out["mapped"], 2)

    def test_report_parse(self):
        report = {"type": "report", "id": "report--1", "name": "Relatório",
                  "content": "O malware usa CVE-2026-1234 e o IP 10.0.0.1.",
                  "object_refs": ["malware--1"]}
        out = opencti_mod.opencti_report_parse(report)
        self.assertEqual(out["indicators"]["cves"], ["CVE-2026-1234"])
        self.assertEqual(out["indicators"]["ipv4"], ["10.0.0.1"])
        self.assertEqual(out["entities"], ["malware--1"])

    def test_note_link(self):
        note = {"type": "note", "id": "note--1", "content": "Análise do TestMalware.",
                "object_refs": ["indicator--1"]}
        out = opencti_mod.opencti_note_link(note, [MAL, IND])
        self.assertEqual(out["linked"], ["indicator--1", "malware--1"])

    def test_case_incident_link(self):
        case = {"type": "case-incident", "id": "case--1", "name": "Caso",
                "object_refs": ["incident--1"]}
        incident = stix_obj("incident--1", "incident", name="Incidente")
        out = opencti_mod.opencti_case_incident_link(case, [incident, IND])
        self.assertEqual(out["incidents"], ["incident--1"])

    def test_grouping_create(self):
        grouping = opencti_mod.opencti_grouping_create([MAL, IND], name="Grupo A", context="teste")
        self.assertEqual(grouping["type"], "grouping")
        self.assertEqual(grouping["entity_count"], 2)
        self.assertEqual(grouping["by_type"], {"indicator": 1, "malware": 1})
        with self.assertRaises(ValidationError):
            opencti_mod.opencti_grouping_create([], name="Vazio")

    def test_kill_chain_map(self):
        ap = dict(AP, kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": "execution"}])
        out = opencti_mod.opencti_kill_chain_map([ap, MAL])
        self.assertEqual(out["phases"], {"execution": ["attack-pattern--1"]})
        self.assertEqual(out["unmapped"], ["malware--1"])

    def test_diamond_model_map(self):
        out = opencti_mod.opencti_diamond_model_map([INTR, MAL, IDENT])
        self.assertEqual(out["vertices"]["adversary"], ["intrusion-set--1"])
        self.assertEqual(out["vertices"]["capability"], ["malware--1"])
        self.assertEqual(out["vertices"]["victim"], ["identity--1"])

    def test_attack_pattern_link(self):
        out = opencti_mod.opencti_attack_pattern_link([AP, MAL])
        self.assertEqual(out["attack-pattern--1"], ["T1059.001"])

    def test_external_reference_check(self):
        good = opencti_mod.opencti_external_reference_check([AP])
        self.assertTrue(good["attack-pattern--1"]["valid"])
        bad_obj = dict(AP, external_references=[{"url": "ftp://x"}])
        bad = opencti_mod.opencti_external_reference_check([bad_obj])
        self.assertFalse(bad["attack-pattern--1"]["valid"])

    def test_identity_merge(self):
        out = opencti_mod.opencti_identity_merge([IDENT, IDENT2])
        self.assertEqual(out["canonical"]["acme corp"], "identity--1")
        self.assertEqual(out["merged"]["identity--2"], "identity--1")

    def test_data_component_map(self):
        comp = stix_obj("data-component--1", "data-component", name="process-creation")
        out = opencti_mod.opencti_data_component_map([comp], ["processo criado no host"])
        self.assertEqual(out["data-component--1"]["local_sources"], ["processo criado no host"])
        empty = opencti_mod.opencti_data_component_map([comp], ["tráfego de rede"])
        self.assertEqual(empty["data-component--1"]["local_sources"], [])


class TestDecay(unittest.TestCase):
    def test_decay_model_apply(self):
        out = decay_mod.decay_model_apply(100, 30, half_life_days=30)
        self.assertAlmostEqual(out["confidence"], 50.0)
        self.assertFalse(out["expired"])
        zero = decay_mod.decay_model_apply(100, 0, half_life_days=30)
        self.assertEqual(zero["confidence"], 100.0)
        expired = decay_mod.decay_model_apply(10, 365, half_life_days=7)
        self.assertTrue(expired["expired"])
        with self.assertRaises(ValidationError):
            decay_mod.decay_model_apply(150, 1)
        with self.assertRaises(ValidationError):
            decay_mod.decay_model_apply(50, -1)
        with self.assertRaises(ValidationError):
            decay_mod.decay_model_apply(50, 1, half_life_days=0)

    def test_half_life_compute(self):
        history = [{"age_days": 0, "confidence": 100}, {"age_days": 30, "confidence": 50},
                   {"age_days": 60, "confidence": 25}]
        out = decay_mod.decay_half_life_compute(history)
        self.assertAlmostEqual(out["half_life_days"], 30.0, delta=1.0)
        self.assertEqual(out["method"], "regression")
        default = decay_mod.decay_half_life_compute([{"age_days": 0, "confidence": 100}])
        self.assertEqual(default["half_life_days"], 30.0)
        with self.assertRaises(ValidationError):
            decay_mod.decay_half_life_compute("não é lista")

    def test_misp_sighting_decay(self):
        sightings = [{"date_sighting": "2026-01-01T00:00:00Z", "confidence": 100}]
        out = decay_mod.misp_sighting_decay(sightings, reference="2026-01-31T00:00:00Z")
        self.assertAlmostEqual(out[0]["decayed_confidence"], 50.0, delta=0.1)
        self.assertAlmostEqual(out[0]["age_days"], 30.0)
        with self.assertRaises(ValidationError):
            decay_mod.misp_sighting_decay([{"confidence": 100}])
        with self.assertRaises(ValidationError):
            decay_mod.misp_sighting_decay("não é lista")

    def test_misp_attribute_decay(self):
        attrs = [{"type": "ip", "timestamp": "2026-01-01T00:00:00Z", "confidence": 100}]
        out = decay_mod.misp_attribute_decay(attrs, reference="2026-01-08T00:00:00Z")
        self.assertEqual(out[0]["half_life_days"], 7.0)
        self.assertAlmostEqual(out[0]["decayed_confidence"], 50.0, delta=0.1)
        hashed = decay_mod.misp_attribute_decay(
            [{"type": "sha256", "age_days": 180, "confidence": 100}])
        self.assertEqual(hashed[0]["half_life_days"], 180.0)
        with self.assertRaises(ValidationError):
            decay_mod.misp_attribute_decay([{"type": "ip"}])

    def test_opencti_decay_rule_apply(self):
        indicators = [{"type": "indicator", "pattern_type": "domain",
                       "valid_from": "2026-01-01T00:00:00Z", "confidence": 100}]
        out = decay_mod.opencti_decay_rule_apply(indicators, reference="2026-01-31T00:00:00Z")
        self.assertEqual(out[0]["status"], "active")
        self.assertAlmostEqual(out[0]["decayed_confidence"], 50.0, delta=0.1)
        old = decay_mod.opencti_decay_rule_apply(
            [{"type": "indicator", "pattern_type": "ip",
              "valid_from": "2025-01-01T00:00:00Z", "confidence": 100}],
            reference="2026-12-06T00:00:00Z")
        self.assertEqual(old[0]["status"], "expired")
        with self.assertRaises(ValidationError):
            decay_mod.opencti_decay_rule_apply([{"type": "indicator"}])


if __name__ == "__main__":
    unittest.main()
