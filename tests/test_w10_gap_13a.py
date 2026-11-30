"""W10 gap closure for catalogue block G-0601..G-0617 (area 13).

For every ID this file checks: (a) implementation, (b) public docstring ID tag,
(c) a nominal scenario, (d) offline/stdlib operation and the documented
non-goals.  It also carries one regression per confirmed finding that was
still open on ``orchestration/wave-3``.  All data is synthetic; no network,
process, credential, real sample or protected document is involved.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

from garbage_intel import vuln_context as vc
from garbage_intel import vuln_import
from garbage_intel.errors import ValidationError

V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
CPE_LOG4J = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
PURL_LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
CVE = "CVE-2021-44228"

# Public symbol -> catalogue ID tag required in its docstring.
ID_TAGS = {
    "VulnContextError": "G-0604", "CPEValidation": "G-0604",
    "CPEDictionary": "G-0604", "parse_cpe": "G-0604",
    "validate_cpe": "G-0604", "associate_cpe": "G-0604",
    "PURL": "G-0605", "is_known_purl_type": "G-0605",
    "parse_purl": "G-0605", "purl_to_package": "G-0605",
    "CVSSVector": "G-0606", "parse_cvss": "G-0606",
    "compare_cvss": "G-0606", "severity_from_score": "G-0606",
    "cvss_components": "G-0607", "review_interpretation": "G-0607",
    "EPSSRecord": "G-0608", "record_epss": "G-0608",
    "epss_context": "G-0608", "rank_epss": "G-0608",
    "VEXStatement": "G-0609", "parse_vex": "G-0609", "apply_vex": "G-0609",
    "validate_vex_statement": "G-0610", "is_valid_vex": "G-0610",
    "VersionRange": "G-0611", "parse_version_range": "G-0611",
    "is_version_affected": "G-0611", "link_cve_to_versions": "G-0611",
    "VersionEvidence": "G-0612", "build_version_evidence": "G-0612",
    "reconcile_versions": "G-0612",
    "ProductAdvisory": "G-0613", "record_advisory": "G-0613",
    "resolve_fix_status": "G-0613",
    "AdvisoryConflict": "G-0614", "detect_advisory_conflicts": "G-0614",
    "EOLRecord": "G-0615", "parse_eol_catalog": "G-0615",
    "is_end_of_life": "G-0615", "highlight_eol": "G-0615",
    "build_eol_calendar": "G-0616",
    "compare_inventory_to_advisories": "G-0617",
}


class TestNominalPerID(unittest.TestCase):
    """One successful scenario for each of the 17 catalogue ideas."""

    def test_g0601_sarif_import(self):
        data = {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "Semgrep"}},
            "results": [{"ruleId": "R1", "level": "error",
                         "message": {"text": "synthetic finding"}}],
        }]}
        findings = vuln_import.import_sarif(data)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].tool, "Semgrep")
        self.assertEqual(findings[0].id, "R1")

    def test_g0602_gvm_import(self):
        data = ('<report><results><result><host>192.0.2.1</host>'
                '<nvt oid="1.2.3"><name>NVT</name><threat>High</threat></nvt>'
                '<description>d</description></result></results></report>')
        findings = vuln_import.import_gvm_xml(data)
        self.assertEqual(findings[0].tool, "gvm")
        self.assertEqual(findings[0].id, "1.2.3")

    def test_g0603_nessus_import(self):
        data = ('<NessusClientData_v2><Report><ReportHost><ReportItem '
                'pluginID="123"><plugin_name>X</plugin_name><severity>3</severity>'
                '<description>d</description></ReportItem></ReportHost></Report>'
                '</NessusClientData_v2>')
        findings = vuln_import.import_nessus(data)
        self.assertEqual(findings[0].tool, "nessus")
        self.assertEqual(findings[0].id, "123")

    def test_g0604_cpe(self):
        dictionary = vc.CPEDictionary([CPE_LOG4J])
        link = vc.associate_cpe("log4j", CPE_LOG4J, dictionary=dictionary)
        self.assertEqual(link["cpe"], CPE_LOG4J)
        self.assertTrue(vc.validate_cpe(CPE_LOG4J, dictionary=dictionary).known)

    def test_g0605_purl(self):
        result = vc.purl_to_package(PURL_LOG4J)
        self.assertEqual(result["ecosystem"], "maven")
        self.assertEqual(result["name"], "log4j-core")
        self.assertEqual(result["version"], "2.14.1")

    def test_g0606_cvss_comparison(self):
        result = vc.compare_cvss(V40, V31)
        self.assertTrue(result["vectors_separate"])
        self.assertEqual(result["v31"]["base_score"], 9.8)
        self.assertEqual(result["v40"]["base_score"], 9.3)

    def test_g0607_cvss_review(self):
        components = vc.cvss_components(V31)
        self.assertEqual(len(components), 8)
        review = vc.review_interpretation(V31, {"AV": "P"})
        self.assertEqual(review["reviewed"]["metrics"]["AV"], "P")
        self.assertEqual(review["original"]["metrics"]["AV"], "N")

    def test_g0608_epss(self):
        record = vc.record_epss(CVE, 0.94, percentile=0.99)
        context = vc.epss_context(record, V31)
        self.assertEqual(context["epss"]["kind"], "probabilistic_estimate")
        self.assertIsNone(context["combined_score"])
        self.assertEqual(vc.rank_epss([record])[0]["band"], "high")

    def test_g0609_vex_application(self):
        statements = vc.parse_vex([{"cve": CVE, "product": "lib", "status": "affected"}])
        rows = vc.apply_vex([{"id": CVE, "product": "lib"}], statements)
        self.assertEqual(rows[0]["vex_status"], "affected")

    def test_g0610_vex_justification(self):
        statement = vc.VEXStatement(CVE, "lib", "not_affected", "not reachable")
        self.assertTrue(vc.is_valid_vex(statement))
        self.assertFalse(vc.is_valid_vex(vc.VEXStatement(CVE, "lib", "not_affected")))
        with self.assertRaises(vc.VulnContextError):
            vc.parse_vex([{"cve": CVE, "product": "lib", "status": "not_affected"}])

    def test_g0611_version_range(self):
        bounds = vc.parse_version_range({"introduced": "2.0.0", "fixed": "2.15.0"})
        self.assertTrue(vc.is_version_affected("2.14.1", bounds))
        links = vc.link_cve_to_versions(CVE, ["2.14.1"], [bounds])
        self.assertEqual(links[0]["cve"], CVE)

    def test_g0612_version_evidence(self):
        evidence = vc.build_version_evidence("lib", detected="1.0", declared="1.0")
        self.assertTrue(vc.reconcile_versions(evidence)["agreement"])

    def test_g0613_advisory_priority(self):
        vendor = vc.record_advisory("V-1", "lib", CVE, "fixed", source="Vendor")
        aggregator = vc.record_advisory("A-1", "lib", CVE, "affected",
                                        source="Agg", source_type="aggregator")
        status = vc.resolve_fix_status([aggregator, vendor], CVE, "lib")
        self.assertEqual(status["status"], "fixed")
        self.assertTrue(status["primary"])

    def test_g0614_advisory_conflict(self):
        advisories = [
            vc.record_advisory("V-1", "lib", CVE, "fixed", source="Vendor"),
            vc.record_advisory("A-1", "lib", CVE, "affected",
                               source="Agg", source_type="aggregator"),
        ]
        conflicts = vc.detect_advisory_conflicts(advisories)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(set(conflicts[0].statuses.values()), {"fixed", "affected"})

    def test_g0615_eol_highlight(self):
        records = vc.parse_eol_catalog([
            {"product": "lib", "version": "1.0", "eol_date": "2025-01-01"},
        ])
        self.assertTrue(vc.is_end_of_life(records[0], "2026-01-01"))
        rows = vc.highlight_eol(records, [{"product": "lib", "version": "1.0"}],
                                "2026-01-01")
        self.assertEqual(len(rows), 1)

    def test_g0616_eol_calendar(self):
        records = vc.parse_eol_catalog([
            {"product": "lib", "version": "1.0", "eol_date": "2025-01-01"},
        ])
        calendar = vc.build_eol_calendar(
            records, [{"product": "lib", "version": "1.0"}], "2024-12-01"
        )
        self.assertEqual(calendar[0]["days_remaining"], 31)
        self.assertTrue(calendar[0]["approaching"])

    def test_g0617_inventory_join(self):
        advisory = vc.record_advisory(
            "V-1", "log4j-core", CVE, "fixed", source="Vendor",
            affected_ranges=[{"introduced": "2.0", "fixed": "2.15.0"}],
        )
        rows = vc.compare_inventory_to_advisories(
            [{"purl": PURL_LOG4J}], [advisory], reference_date="2026-01-01"
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cve"], CVE)


class TestGapRegressions(unittest.TestCase):
    """Confirmed findings that were still open on the wave-3 baseline."""

    def test_w4_05_02_macrovector_tables_and_modified_defaults(self):
        self.assertEqual(len(vc._CVSS40_EQ1_TABLE), 4 * 3 * 3)
        self.assertEqual(len(vc._CVSS40_EQ4_TABLE), 3 * 4 * 4 * 4 * 4)
        vector = ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/"
                  "SC:N/SI:N/SA:N")
        parsed = vc.parse_cvss(vector)
        self.assertEqual(vc._cvss40_macrovector(parsed.metrics), "100200")
        self.assertEqual(parsed.base_score, 8.6)
        safety = ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/"
                  "SC:H/SI:H/SA:N/MSI:S")
        self.assertEqual(vc.parse_cvss(safety).base_score, 10.0)

    def test_w4_05_03_v40_uses_roundup(self):
        self.assertEqual(vc._roundup(9.944), 10.0)
        scope = V40.replace("SC:N/SI:N/SA:N", "SC:H/SI:H/SA:N")
        self.assertEqual(vc.parse_cvss(scope).base_score, 10.0)
        original = vc._round1

        def forbidden(_value):
            raise AssertionError("CVSS v4.0 must not use half-up rounding")

        vc._round1 = forbidden
        try:
            self.assertEqual(vc.parse_cvss(V40).base_score, 9.3)
        finally:
            vc._round1 = original

    def test_w4_05_04_all_metric_domains_validated(self):
        for metric in ("MAV", "CR", "E", "MT", "MSI"):
            with self.subTest(metric=metric):
                with self.assertRaises(vc.VulnContextError):
                    vc.parse_cvss(V40 + f"/{metric}:Z")
        defined = V40 + "/E:X/CR:X/IR:X/AR:X/MAV:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X"
        self.assertEqual(vc.parse_cvss(defined).base_score, 9.3)

    def test_w4_05_06_escaped_colon_survives_normalization(self):
        cpe = r"cpe:2.3:a:acme:my\:product:1.0:*:*:*:*:*:*:*"
        linked = vc.associate_cpe("my-product", cpe)
        self.assertEqual(len(vc._split_cpe(linked["cpe"])), 13)
        self.assertIn(r"my\:product", linked["cpe"])
        self.assertTrue(vc.validate_cpe(linked["cpe"]).valid)

    def test_w4_05_07_vex_is_scoped_to_product_and_cve(self):
        advisory = vc.record_advisory("V-1", "lib", "CVE-2024-0001", "affected",
                                      source="Vendor")
        inventory = [{"product": "lib", "version": "1.0"}]

        def status_for(product):
            statement = vc.parse_vex([{
                "cve": "CVE-2024-0001", "product": product,
                "status": "not_affected", "justification": "not reachable",
            }])
            return vc.compare_inventory_to_advisories(
                inventory, [advisory], vex_statements=statement
            )[0]["vex_status"]

        self.assertEqual(status_for("other-product"), "unknown")
        self.assertEqual(status_for("lib"), "not_affected")
        self.assertEqual(status_for(PURL_LOG4J.replace("log4j-core", "lib")),
                         "not_affected")

    def test_w4_05_08_generators_survive_both_inventory_passes(self):
        advisory = vc.record_advisory("V-1", "lib", "CVE-2024-0002", "affected",
                                      source="Vendor")
        inventory = (item for item in [{"product": "lib", "version": "1.0"}])
        eol = (row for row in vc.parse_eol_catalog([{
            "product": "lib", "version": "1.0", "eol_date": "2025-01-01",
        }]))
        rows = vc.compare_inventory_to_advisories(
            inventory, [advisory], eol_records=eol, reference_date="2026-01-01"
        )
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["out_of_maintenance"])

    def test_w4_05_10_exact_eol_date_is_out_of_maintenance(self):
        record = vc.EOLRecord("lib", "1.0", "2025-01-01")
        self.assertTrue(vc.is_end_of_life(record, "2025-01-01"))
        entry = vc.build_eol_calendar(
            [record], [{"product": "lib", "version": "1.0"}], "2025-01-01"
        )[0]
        self.assertEqual(entry["days_remaining"], 0)
        self.assertTrue(entry["out_of_maintenance"])
        self.assertFalse(entry["approaching"])

    def test_r02_n1_not_defined_keeps_base_nomenclature(self):
        self.assertEqual(vc.parse_cvss(V40).nomenclature, "CVSS-B")
        self.assertEqual(
            vc.parse_cvss(V40 + "/E:X/CR:X/IR:X/AR:X/MAV:X").nomenclature, "CVSS-B"
        )
        self.assertEqual(vc.parse_cvss(V40 + "/E:P").nomenclature, "CVSS-BTE")
        self.assertEqual(vc.parse_cvss(V31 + "/E:F").nomenclature, "CVSS-BTE")

    def test_r02_n3_latest_vendor_advisory_is_independent_of_input_order(self):
        def advisory(identifier, source, status, published):
            return vc.record_advisory(identifier, "lib", "CVE-2021-0001", status,
                                      source=source, published=published)

        old = advisory("V-OLD", "Vendor-Old", "affected", "2024-01-01")
        new = advisory("V-NEW", "Vendor-New", "fixed", "2024-06-01")
        for items in ([old, new], [new, old]):
            with self.subTest(order=[item.advisory_id for item in items]):
                status = vc.resolve_fix_status(items, "CVE-2021-0001", "lib")
                self.assertEqual(status["status"], "fixed")
                self.assertEqual(status["source"], "Vendor-New")
        aggregator = vc.record_advisory(
            "AGG-1", "lib", "CVE-2021-0001", "affected", source="Agg",
            source_type="aggregator", published="2025-01-01",
        )
        for items in ([old, aggregator], [aggregator, old]):
            status = vc.resolve_fix_status(items, "CVE-2021-0001", "lib")
            self.assertTrue(status["primary"])
            self.assertEqual(status["status"], "affected")

    def test_r02_n4_eq1_follows_table_24_membership(self):
        table = vc._CVSS40_EQ1_TABLE
        self.assertEqual(table[("N", "N", "N")], 0)
        for key in (("L", "N", "N"), ("A", "N", "N"), ("N", "L", "N")):
            self.assertEqual(table[key], 1, key)
        for key in (("P", "N", "N"), ("A", "L", "P")):
            self.assertEqual(table[key], 2, key)

    def test_r02_n6_base_safety_values_are_rejected(self):
        for metric in ("SI", "SA"):
            with self.subTest(metric=metric):
                with self.assertRaises(vc.VulnContextError):
                    vc.parse_cvss(V40.replace(f"{metric}:N", f"{metric}:S"))
        modified = V40 + "/MSI:S/MSA:S"
        self.assertEqual(vc.parse_cvss(modified).base_score, 10.0)


class TestAuditMeta(unittest.TestCase):
    """Docstring tags, offline contract, non-goals and no module duplication."""

    def test_every_public_symbol_carries_its_catalogue_tag(self):
        source = (Path(__file__).resolve().parents[1] / "garbage_intel"
                  / "vuln_context.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        nodes = {node.name: node for node in tree.body
                 if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        exported = set()
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                    getattr(target, "id", "") == "__all__" for target in node.targets):
                exported = set(ast.literal_eval(node.value))
        self.assertTrue(set(ID_TAGS).issubset(exported))
        for name, identifier in ID_TAGS.items():
            with self.subTest(symbol=name):
                doc = ast.get_docstring(nodes[name]) or ""
                self.assertIn(identifier, doc)

    def test_module_is_offline_stdlib_only(self):
        source = (Path(__file__).resolve().parents[1] / "garbage_intel"
                  / "vuln_context.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        forbidden_modules = {"socket", "subprocess", "http", "requests", "os",
                             "pathlib", "shutil", "urllib.request"}
        forbidden_calls = {"open", "exec", "eval", "getenv", "input"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0] if alias.name != "urllib"
                                     else "urllib.request", forbidden_modules)
            if isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module, forbidden_modules)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, forbidden_calls)
        for text in ("os.environ", "getenv", "requests.", "socket.", "subprocess."):
            self.assertNotIn(text, source)

    def test_non_goals_are_preserved(self):
        doc = vc.__doc__ or ""
        normalized = " ".join(doc.split())
        for phrase in ("no network I/O", "spawns no processes",
                       "never reads credentials or personal data"):
            self.assertIn(phrase, normalized)
        # EPSS stays a probability and VEX never silently clears a finding.
        context = vc.epss_context(vc.record_epss(CVE, 0.99), V31)
        self.assertIsNone(context["combined_score"])
        self.assertNotEqual(
            vc.parse_vex([{"cve": CVE, "product": "lib", "status": "affected"}])[0].status,
            "not_affected",
        )
        self.assertTrue(issubclass(vc.VulnContextError, ValidationError))

    def test_module_is_not_duplicated(self):
        root = Path(__file__).resolve().parents[1]
        matches = list((root / "garbage_intel").glob("vuln_context*.py"))
        self.assertEqual([path.name for path in matches], ["vuln_context.py"])
        self.assertEqual(Path(vc.__file__).resolve(),
                         (root / "garbage_intel" / "vuln_context.py").resolve())


if __name__ == "__main__":
    unittest.main()
