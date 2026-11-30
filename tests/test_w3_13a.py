"""Tests for catalogue area 13, wave W3-13A (G-0604..G-0617).

All fixtures are invented and local.  Every exercise is offline and uses only
the standard library; no scanner, network service or credential is involved.
"""

import unittest
from pathlib import Path

from garbage_intel import vuln_context as vc
from garbage_intel.errors import ValidationError

CPE_LOG4J = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
V31_MAX = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V40_MAX = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
V40_SCOPE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
V40_LOW = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"


class TestG0604CPE(unittest.TestCase):
    def test_parse_cpe_fields(self):
        parts = vc.parse_cpe(CPE_LOG4J)
        self.assertEqual(parts["vendor"], "apache")
        self.assertEqual(parts["product"], "log4j")
        self.assertEqual(parts["version"], "2.14.1")
        self.assertEqual(len(parts), 11)

    def test_escaped_colon_is_kept_inside_a_field(self):
        parts = vc.parse_cpe(r"cpe:2.3:a:acme:my\:product:1.0:*:*:*:*:*:*:*")
        self.assertEqual(parts["product"], "my:product")

    def test_malformed_cpe_is_rejected(self):
        for value in ("cpe:2.3:a:acme", "cpe:2.2:a:acme:prod:1.0:*:*:*:*:*:*:*",
                      "cpe:2.3:z:acme:prod:1.0:*:*:*:*:*:*:*", "not-a-cpe"):
            with self.assertRaises(vc.VulnContextError):
                vc.parse_cpe(value)

    def test_local_dictionary_controls_association(self):
        dictionary = vc.CPEDictionary([CPE_LOG4J])
        known = vc.validate_cpe(CPE_LOG4J, dictionary=dictionary)
        self.assertTrue(known.valid)
        self.assertTrue(known.known)
        unknown = vc.validate_cpe(
            "cpe:2.3:a:acme:other:1.0:*:*:*:*:*:*:*", dictionary=dictionary
        )
        self.assertFalse(unknown.valid)
        self.assertIn("local dictionary", unknown.issues[0])
        with self.assertRaises(vc.VulnContextError):
            vc.associate_cpe("other", "cpe:2.3:a:acme:other:1.0:*:*:*:*:*:*:*",
                             dictionary=dictionary)
        self.assertEqual(
            vc.associate_cpe("log4j", CPE_LOG4J, dictionary=dictionary)["cpe"],
            CPE_LOG4J,
        )

    def test_error_is_a_validation_error(self):
        self.assertTrue(issubclass(vc.VulnContextError, ValidationError))


class TestG0605PURL(unittest.TestCase):
    def test_maven_purl(self):
        result = vc.purl_to_package(
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        )
        self.assertEqual(result["ecosystem"], "maven")
        self.assertEqual(result["namespace"], "org.apache.logging.log4j")
        self.assertEqual(result["name"], "log4j-core")
        self.assertEqual(result["version"], "2.14.1")
        self.assertTrue(result["known_ecosystem"])

    def test_qualifiers_subpath_and_percent_decoding(self):
        purl = vc.parse_purl("pkg:npm/%40angular/animation@12.3.1?arch=x86#src/lib")
        self.assertEqual(purl.namespace, "@angular")
        self.assertEqual(purl.qualifiers, {"arch": "x86"})
        self.assertEqual(purl.subpath, "src/lib")

    def test_invalid_purls(self):
        for value in ("https://example.test/pkg", "pkg:", "pkg:npm", "pkg:npm/x?BAD=1"):
            with self.assertRaises(vc.VulnContextError):
                vc.parse_purl(value)
        self.assertFalse(vc.is_known_purl_type("made-up"))


class TestG0606CVSSComparison(unittest.TestCase):
    def test_v31_base_score(self):
        self.assertEqual(vc.parse_cvss(V31_MAX).base_score, 9.8)
        self.assertEqual(vc.parse_cvss(V31_MAX).severity, "critical")

    def test_v40_scores_match_first_macrovector_tables(self):
        self.assertEqual(vc.parse_cvss(V40_MAX).base_score, 9.3)
        self.assertEqual(vc.parse_cvss(V40_SCOPE).base_score, 10.0)
        self.assertEqual(vc.parse_cvss(V40_LOW).base_score, 1.0)
        self.assertEqual(
            vc.parse_cvss(V40_MAX + "/E:P").base_score, 8.9
        )

    def test_no_impact_shortcut(self):
        vector = ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/"
                  "SC:N/SI:N/SA:N")
        self.assertEqual(vc.parse_cvss(vector).base_score, 0.0)

    def test_mixed_vectors_are_refused(self):
        with self.assertRaises(vc.VulnContextError):
            vc.parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AT:N")
        with self.assertRaises(vc.VulnContextError):
            vc.parse_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/"
                          "SC:N/SI:N/SA:N/C:H")
        with self.assertRaises(vc.VulnContextError):
            vc.compare_cvss(V31_MAX, V31_MAX)

    def test_comparison_keeps_vectors_separate(self):
        result = vc.compare_cvss(V40_MAX, V31_MAX)
        self.assertTrue(result["vectors_separate"])
        self.assertEqual(result["v31"]["version"], "3.1")
        self.assertEqual(result["v40"]["version"], "4.0")
        self.assertEqual(result["delta"], -0.5)
        self.assertEqual(result["ordering"], "v31_higher")
        self.assertNotIn("AT:", result["v31"]["vector"])
        self.assertNotIn("SC:", result["v31"]["vector"])
        self.assertNotIn("/S:", result["v40"]["vector"])
        self.assertNotIn("/C:", result["v40"]["vector"])
        self.assertNotIn("/I:", result["v40"]["vector"])
        self.assertNotIn("/A:", result["v40"]["vector"])


class TestG0607CVSSReview(unittest.TestCase):
    def test_components_have_names_and_groups(self):
        components = vc.cvss_components(V31_MAX)
        self.assertEqual(len(components), 8)
        attack_vector = next(c for c in components if c["metric"] == "AV")
        self.assertEqual(attack_vector["name"], "Attack Vector")
        self.assertEqual(attack_vector["group"], "exploitability")

    def test_review_does_not_mutate_original(self):
        result = vc.review_interpretation(V31_MAX, {"AV": "P", "AC": "H"})
        self.assertEqual(result["original"]["metrics"]["AV"], "N")
        self.assertEqual(result["reviewed"]["metrics"]["AV"], "P")
        self.assertEqual(len(result["changes"]), 2)
        self.assertEqual(result["changes"][0]["metric"], "AV")
        self.assertLess(result["score_delta"], 0)

    def test_review_rejects_unknown_metric(self):
        with self.assertRaises(vc.VulnContextError):
            vc.review_interpretation(V40_MAX, {"AT": "N", "ZZ": "H"})


class TestG0608EPSS(unittest.TestCase):
    def test_epss_is_not_a_severity(self):
        record = vc.record_epss("CVE-2021-44228", 0.94, percentile=0.99, date="2026-11-29")
        context = vc.epss_context(record, V31_MAX)
        self.assertEqual(context["epss"]["kind"], "probabilistic_estimate")
        self.assertEqual(context["cvss"]["kind"], "severity_score")
        self.assertIsNone(context["combined_score"])
        self.assertEqual(context["cvss"]["severity"], "critical")

    def test_probability_bounds_and_ranking(self):
        with self.assertRaises(vc.VulnContextError):
            vc.record_epss("CVE-2021-44228", 9.4)
        with self.assertRaises(vc.VulnContextError):
            vc.record_epss("not-a-cve", 0.4)
        ranked = vc.rank_epss([
            vc.record_epss("CVE-2021-44228", 0.2),
            vc.record_epss("CVE-2020-1234", 0.8),
        ])
        self.assertEqual(ranked[0]["cve"], "CVE-2020-1234")
        self.assertEqual(ranked[0]["band"], "high")


class TestG0609VEX(unittest.TestCase):
    def test_parse_generic_and_cyclonedx_forms(self):
        generic = vc.parse_vex([{
            "cve": "CVE-2021-44228", "product": "log4j-core",
            "status": "affected", "justification": "confirmed installed",
        }])
        self.assertEqual(generic[0].status, "affected")
        cyclonedx = vc.parse_vex({
            "vulnerabilities": [{
                "id": "CVE-2021-44228",
                "affects": [{"ref": "pkg:maven/org/apache/log4j-core@2.14.1"}],
                "analysis": {"state": "not_affected", "justification": "feature_disabled"},
            }]
        })
        self.assertEqual(cyclonedx[0].status, "not_affected")
        self.assertEqual(cyclonedx[0].justification, "feature_disabled")

    def test_not_affected_requires_justification(self):
        with self.assertRaises(vc.VulnContextError):
            vc.parse_vex([{
                "cve": "CVE-2021-44228", "product": "log4j-core",
                "status": "not_affected", "justification": "",
            }])
        statement = vc.VEXStatement("CVE-2021-44228", "log4j-core", "not_affected",
                                    "code_path_not_reachable")
        self.assertTrue(vc.is_valid_vex(statement))
        other = vc.VEXStatement("CVE-2021-44228", "log4j-core", "not_affected")
        self.assertFalse(vc.is_valid_vex(other))
        self.assertIn("justification", vc.validate_vex_statement(other)[0])

    def test_apply_vex_marks_findings(self):
        statements = vc.parse_vex([{
            "cve": "CVE-2021-44228", "product": "log4j-core",
            "status": "under_investigation", "justification": "review pending",
        }])
        rows = vc.apply_vex(
            [{"id": "CVE-2021-44228", "product": "log4j-core", "severity": "critical"},
             {"id": "CVE-2020-1234", "product": "other"}],
            statements,
        )
        self.assertEqual(rows[0]["vex_status"], "under_investigation")
        self.assertEqual(rows[1]["vex_status"], "unknown")
        self.assertEqual(rows[0]["severity"], "critical")


class TestG0611VersionRanges(unittest.TestCase):
    def test_explicit_range_boundaries(self):
        bounds = vc.parse_version_range({"introduced": "2.0.0", "fixed": "2.15.0"})
        self.assertTrue(vc.is_version_affected("2.14.1", bounds))
        self.assertFalse(vc.is_version_affected("1.9.0", bounds))
        self.assertFalse(vc.is_version_affected("2.15.0", bounds))
        with self.assertRaises(vc.VulnContextError):
            vc.parse_version_range({"introduced": "3.0", "fixed": "2.0"})

    def test_link_cve_to_installed_versions(self):
        links = vc.link_cve_to_versions(
            "cve-2021-44228", ["1.2.17", "2.14.1", "2.17.0"],
            [{"introduced": "2.0-beta9", "fixed": "2.15.0"}],
        )
        self.assertEqual([item["version"] for item in links], ["2.14.1"])
        self.assertEqual(links[0]["cve"], "CVE-2021-44228")
        self.assertEqual(links[0]["range"]["fixed"], "2.15.0")


class TestG0612VersionEvidence(unittest.TestCase):
    def test_channels_are_kept_distinct(self):
        evidence = vc.build_version_evidence(
            "log4j-core", detected="2.14.1", declared="2.17.0",
            inferred="2.14", sources={"detected": "package manager", "inferred": "scanner"},
        )
        reconciled = vc.reconcile_versions(evidence)
        self.assertTrue(reconciled["conflict"])
        self.assertEqual(reconciled["versions"]["detected"], "2.14.1")
        self.assertEqual(reconciled["versions"]["inferred"], "2.14")
        self.assertEqual(reconciled["sources"]["inferred"], "scanner")

    def test_agreement_and_bad_sources(self):
        evidence = vc.build_version_evidence("lib", detected="1.0", declared="1.0")
        self.assertTrue(vc.reconcile_versions(evidence)["agreement"])
        with self.assertRaises(vc.VulnContextError):
            vc.build_version_evidence("lib", sources={"guessed": "unknown"})


class TestG0613Advisories(unittest.TestCase):
    def test_vendor_is_primary(self):
        advisories = [
            vc.record_advisory("AGG-1", "log4j-core", "CVE-2021-44228", "affected",
                               source="Aggregador", source_type="aggregator"),
            vc.record_advisory("VEN-1", "log4j-core", "CVE-2021-44228", "fixed",
                               source="Apache", fixed_versions=["2.15.0"]),
        ]
        status = vc.resolve_fix_status(advisories, "CVE-2021-44228", "log4j-core")
        self.assertEqual(status["status"], "fixed")
        self.assertTrue(status["primary"])
        self.assertEqual(status["source"], "Apache")

    def test_unknown_when_no_advisory_matches(self):
        status = vc.resolve_fix_status([], "CVE-2021-44228", "log4j-core")
        self.assertEqual(status["status"], "unknown")
        self.assertFalse(status["primary"])
        with self.assertRaises(vc.VulnContextError):
            vc.record_advisory("X", "p", "CVE-2021-44228", "maybe", source="v")


class TestG0614Conflicts(unittest.TestCase):
    def test_detect_and_ignore_agreement(self):
        advisories = [
            vc.record_advisory("V-1", "log4j-core", "CVE-2021-44228", "fixed",
                               source="Apache"),
            vc.record_advisory("A-1", "log4j-core", "CVE-2021-44228", "affected",
                               source="Agg", source_type="aggregator"),
            vc.record_advisory("V-2", "other", "CVE-2020-1234", "affected", source="Acme"),
            vc.record_advisory("A-2", "other", "CVE-2020-1234", "affected",
                               source="Agg", source_type="aggregator"),
        ]
        conflicts = vc.detect_advisory_conflicts(advisories)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0].cve, "CVE-2021-44228")
        self.assertEqual(conflicts[0].statuses["Apache"], "fixed")
        self.assertEqual(conflicts[0].statuses["Agg"], "affected")


class TestG0615G0616EOL(unittest.TestCase):
    CATALOG = [
        {"product": "log4j-core", "version": "2.14.1", "eol_date": "2025-12-01",
         "source": "vendor-eol"},
        {"product": "python", "version": "3.8", "eol_date": "2024-10-14"},
    ]
    INVENTORY = [
        {"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
        {"product": "python", "version": "3.8"},
    ]

    def test_catalog_import_and_status(self):
        records = vc.parse_eol_catalog(self.CATALOG)
        self.assertEqual(len(records), 2)
        reference = "2026-11-29"
        self.assertTrue(vc.is_end_of_life(records[0], reference))
        self.assertTrue(vc.is_end_of_life(records[1], reference))
        self.assertFalse(vc.is_end_of_life(records[0], "2025-01-01"))

    def test_calendar_and_highlight(self):
        records = vc.parse_eol_catalog(self.CATALOG)
        calendar = vc.build_eol_calendar(records, self.INVENTORY, "2025-11-29")
        self.assertEqual(len(calendar), 2)
        self.assertEqual(calendar[0]["product"], "python")
        self.assertEqual(calendar[0]["days_remaining"], -411)
        self.assertEqual(calendar[1]["days_remaining"], 2)
        self.assertTrue(calendar[1]["approaching"])
        highlighted = vc.highlight_eol(records, self.INVENTORY, "2026-11-29")
        self.assertEqual(len(highlighted), 2)
        self.assertTrue(all(row["out_of_maintenance"] for row in highlighted))

    def test_bad_dates_are_rejected(self):
        with self.assertRaises(vc.VulnContextError):
            vc.parse_eol_catalog([{"product": "x", "version": "1", "eol_date": "29/11/2026"}])


class TestG0617InventoryComparison(unittest.TestCase):
    def test_full_join(self):
        advisories = [
            vc.record_advisory("VEN-1", "log4j-core", "CVE-2021-44228", "fixed",
                               source="Apache", fixed_versions=["2.15.0"],
                               affected_ranges=[{"introduced": "2.0-beta9", "fixed": "2.15.0"}]),
            vc.record_advisory("AGG-1", "log4j-core", "CVE-2021-44228", "affected",
                               source="Agg", source_type="aggregator"),
        ]
        vex = vc.parse_vex([{
            "cve": "CVE-2021-44228", "product": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "status": "affected", "justification": "installed and reachable",
        }])
        eol = vc.parse_eol_catalog([{
            "product": "log4j-core", "version": "2.14.1", "eol_date": "2025-12-01",
        }])
        inventory = [{"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]
        rows = vc.compare_inventory_to_advisories(
            inventory, advisories, vex_statements=vex, eol_records=eol,
            reference_date="2026-11-29",
        )
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["advisory_id"] for row in rows}, {"VEN-1", "AGG-1"})
        for row in rows:
            self.assertEqual(row["fix_status"], "fixed")
            self.assertTrue(row["primary_source"])
            self.assertEqual(row["vex_status"], "affected")
            self.assertTrue(row["out_of_maintenance"])
            self.assertEqual(row["contradictory_sources"]["statuses"]["Agg"], "affected")

    def test_unaffected_version_is_not_reported(self):
        advisory = vc.record_advisory(
            "VEN-1", "log4j-core", "CVE-2021-44228", "fixed", source="Apache",
            affected_ranges=[{"introduced": "2.0-beta9", "fixed": "2.15.0"}],
        )
        rows = vc.compare_inventory_to_advisories(
            [{"purl": "pkg:maven/org/apache/log4j-core@2.17.0"}], [advisory],
        )
        self.assertEqual(rows, [])


class TestOfflineContract(unittest.TestCase):
    def test_module_uses_only_stdlib_and_no_network(self):
        source = (Path(__file__).resolve().parents[1] / "garbage_intel"
                  / "vuln_context.py").read_text(encoding="utf-8")
        for forbidden in ("urllib.request", "socket", "http.client", "subprocess",
                          "requests", "os.environ", "getenv"):
            self.assertNotIn(forbidden, source)
        for allowed in ("import math", "import re", "from dataclasses", "from datetime"):
            self.assertIn(allowed, source)


if __name__ == "__main__":
    unittest.main()
