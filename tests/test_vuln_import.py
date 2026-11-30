"""Synthetic exports for catalogue area 13: SARIF, GVM XML, Nessus XML.

No real scanner output and no live credentials are used: all secrets below are
invented strings, and the tests only assert that they never survive import.
"""

import json
import unittest
from unittest.mock import patch

from garbage_intel import vuln_import
from garbage_intel.errors import ValidationError
from garbage_intel.vuln_import import (
    Finding,
    VulnImportError,
    import_gvm_xml,
    import_nessus,
    import_sarif,
    is_sensitive_key,
    normalize,
    normalize_severity,
    redact_secrets,
    severity_from_nessus,
    severity_from_score,
)

SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "Semgrep",
                    "rules": [
                        {"id": "python.lang.hardcoded-password", "properties": {"security-severity": "9.1"}},
                        {"id": "rules.debug"},
                    ],
                },
                "extensions": [{"name": "irrelevant", "properties": {"token": "do-not-copy"}}],
            },
            "results": [
                {
                    "ruleId": "python.lang.hardcoded-password",
                    "level": "warning",
                    "message": {"text": "Hardcoded password: hunter2; Authorization: Bearer abcdefgh1234"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "src/app.py"},
                            "region": {"startLine": 42, "snippet": {"text": "password = 's3cr3t!'"}},
                        }
                    }],
                    "properties": {"security-severity": "9.1", "api_token": "top-secret"},
                },
                {
                    "ruleIndex": 1,
                    "level": "note",
                    "message": {"markdown": "Debug statement left in source"},
                    "locations": [{"logicalLocations": [{"fullyQualifiedName": "pkg.mod.main"}]}],
                },
            ],
        },
        {
            "tool": {"driver": {"name": "Bandit"}},
            "results": [{"ruleId": "B101", "level": "error", "message": {"text": "assert used"}}],
        },
    ],
}

GVM_XML = """<?xml version="1.0" encoding="utf-8"?>
<get_reports_response status="200">
  <credentials><login>admin</login><password>gvm-pass</password></credentials>
  <report id="r1">
    <results>
      <result id="res-1">
        <host>192.0.2.10</host><port>443/tcp</port>
        <nvt oid="1.3.6.1.4.1.25623.1.0.100000">
          <name>SSL issue</name><summary>CVE summary</summary>
          <cvss_base>9.8</cvss_base><threat>Critical</threat>
          <description>Generic plugin description, ignore</description>
          <ref type="cve" id="CVE-2024-0001"/>
        </nvt>
        <threat>High</threat>
        <description>Server leaks token: abcdefghijklmnop</description>
      </result>
      <result id="res-2">
        <host>192.0.2.11</host><port>general/tcp</port>
        <nvt oid="1.3.6.1.4.1.25623.1.0.100001">
          <name>Info only</name><threat>None</threat>
          <description>Generic description</description>
        </nvt>
        <description>Version disclosed</description>
      </result>
      <result id="res-3">
        <host>192.0.2.12</host><port>22/tcp</port>
        <nvt oid="1.3.6.1.4.1.25623.1.0.100002"><name>No threat label</name></nvt>
        <description>Scored by cvss_base only</description>
        <cvss_base>7.5</cvss_base>
      </result>
    </results>
  </report>
</get_reports_response>
"""

NESSUS_XML = """<?xml version="1.0" encoding="utf-8"?>
<NessusClientData_v2>
 <Policy><CredentialedScan>yes</CredentialedScan><LoginName>admin</LoginName><Password>policy-pass</Password></Policy>
 <Report name="scan">
  <ReportHost name="192.0.2.20">
   <HostProperties><tag name="Credentialed scan">true</tag><tag name="host-ip">192.0.2.20</tag></HostProperties>
   <ReportItem port="80" svc_name="http" protocol="tcp" severity="3" pluginID="12345" pluginName="Apache vulnerability" pluginFamily="Web Servers">
     <description>Remote code execution; password: hunter2</description>
     <plugin_output>Authorization: Basic dXNlcjpwYXNzd29yZA==&#10;SNMP community: public</plugin_output>
     <solution>Upgrade</solution>
     <risk_factor>High</risk_factor><cvss_base_score>8.9</cvss_base_score><cve>CVE-2024-1111</cve>
   </ReportItem>
   <ReportItem port="0" protocol="tcp" severity="0" pluginID="99999" pluginName="Info only">
     <description>Version only</description>
   </ReportItem>
  </ReportHost>
 </Report>
</NessusClientData_v2>
"""


class VulnImportTests(unittest.TestCase):
    def test_sarif_preserves_origin_tool_and_maps_fields(self):
        findings = import_sarif(json.dumps(SARIF))
        self.assertEqual([item.tool for item in findings], ["Semgrep", "Semgrep", "Bandit"])
        self.assertEqual([item.id for item in findings],
                         ["python.lang.hardcoded-password", "rules.debug", "B101"])
        self.assertEqual([item.severity for item in findings], ["critical", "low", "high"])
        self.assertEqual([item.target for item in findings], ["src/app.py:42", "pkg.mod.main", ""])
        self.assertEqual(findings[0].raw_ref, "sarif:run[0]/results[0]")
        self.assertEqual(findings[2].raw_ref, "sarif:run[1]/results[0]")

    def test_sarif_scrubs_secrets_and_drops_unlisted_properties(self):
        evidence = import_sarif(json.dumps(SARIF))[0].evidence
        self.assertIn("[REDACTED]", evidence)
        for secret in ("hunter2", "abcdefgh1234", "s3cr3t", "top-secret", "do-not-copy"):
            self.assertNotIn(secret, evidence)

    def test_gvm_maps_threat_score_host_port_and_discards_credentials(self):
        findings = import_gvm_xml(GVM_XML)
        self.assertEqual(len(findings), 3)
        self.assertEqual({item.tool for item in findings}, {"gvm"})
        first = findings[0]
        self.assertEqual(first.id, "1.3.6.1.4.1.25623.1.0.100000")
        self.assertEqual(first.severity, "high")  # result threat beats nvt threat
        self.assertEqual(first.target, "192.0.2.10:443/tcp")
        self.assertEqual(first.raw_ref, "gvm:results[0]")
        self.assertIn("CVE-2024-0001", first.evidence)
        self.assertNotIn("abcdefghijklmnop", first.evidence)
        self.assertNotIn("Generic plugin description", first.evidence)
        self.assertNotIn("gvm-pass", first.evidence)
        self.assertNotIn("admin", first.evidence)
        self.assertEqual(findings[1].severity, "info")
        self.assertEqual(findings[1].target, "192.0.2.11")  # general/tcp is not a port
        self.assertEqual(findings[2].severity, "high")  # cvss_base fallback

    def test_nessus_discards_policy_and_host_properties(self):
        findings = import_nessus(NESSUS_XML)
        self.assertEqual(len(findings), 2)
        first = findings[0]
        self.assertEqual((first.tool, first.id, first.severity),
                         ("nessus", "12345", "high"))
        self.assertEqual(first.target, "192.0.2.20:80/tcp")
        self.assertEqual(first.raw_ref, "nessus:Report[0]/ReportHost[0]/ReportItem[0]")
        for secret in ("hunter2", "dXNlcjpwYXNzd29yZA", "policy-pass"):
            self.assertNotIn(secret, first.evidence)
        self.assertIn("[REDACTED]", first.evidence)
        self.assertIn("Upgrade", first.evidence)
        self.assertEqual(findings[1].severity, "info")
        self.assertEqual(findings[1].target, "192.0.2.20")

    def test_normalize_detects_each_format_and_normalises_finding_dicts(self):
        sarif = normalize(json.dumps(SARIF).encode("utf-8"))
        gvm = normalize(GVM_XML.encode("utf-8"))
        nessus = normalize(NESSUS_XML)
        self.assertEqual([item.tool for item in sarif[:1]], ["Semgrep"])
        self.assertEqual([item.tool for item in gvm[:1]], ["gvm"])
        self.assertEqual([item.tool for item in nessus[:1]], ["nessus"])
        self.assertEqual(normalize(SARIF, fmt="sarif"), sarif)
        self.assertEqual(normalize(GVM_XML, fmt="gvm"), gvm)
        self.assertEqual(normalize(NESSUS_XML, fmt="nessus"), nessus)

        raw = {"tool": "manual", "id": "CVE-2024-0002", "severity": "9.3",
               "target": "https://user:pw@example.org/x?token=abcdefghijkl",
               "evidence": "password=secret123", "raw_ref": "note://synthetic"}
        finding = normalize(raw)[0]
        self.assertEqual((finding.tool, finding.id, finding.severity),
                         ("manual", "CVE-2024-0002", "critical"))
        self.assertNotIn("pw@", finding.target)
        self.assertNotIn("abcdefghijkl", finding.target)
        self.assertEqual(finding.evidence, "password=[REDACTED]")
        self.assertEqual(normalize([finding, raw]), [finding, finding])
        self.assertEqual(finding["tool"], "manual")
        self.assertEqual(finding.get("missing", "fallback"), "fallback")
        self.assertEqual(finding.to_dict()["raw_ref"], "note://synthetic")

    def test_severity_scales_and_sensitive_keys(self):
        self.assertEqual([severity_from_score(value) for value in (9.8, 7.0, 4.0, 0.1, 0, "n/a")],
                         ["critical", "high", "medium", "low", "info", "unknown"])
        self.assertEqual([severity_from_nessus(value) for value in ("0", "1", "2", "3", "4", "Medium")],
                         ["info", "low", "medium", "high", "critical", "medium"])
        self.assertEqual(normalize_severity("Warning"), "medium")
        self.assertTrue(is_sensitive_key("API-Key"))
        self.assertTrue(is_sensitive_key("password"))
        self.assertFalse(is_sensitive_key("ruleId"))
        self.assertEqual(redact_secrets("https://u:p@example.org/x?token=abcdefghijkl"),
                         "https://[REDACTED]@example.org/x?token=[REDACTED]")
        self.assertIn("Bearer [REDACTED]", redact_secrets("Authorization: Bearer abcdefgh1234"))
        self.assertNotIn("gvm-pass", redact_secrets("<password>gvm-pass</password>"))

    def test_multiword_quoted_values_and_space_separators_are_redacted(self):
        for text, secret in (
            ('password="super secret value"', "super secret value"),
            ('client_secret = "a b c d e f"', "a b c d e f"),
            ("db password hunter2", "hunter2"),
        ):
            with self.subTest(text=text):
                redacted = redact_secrets(text)
                self.assertNotIn(secret, redacted)
                self.assertIn("[REDACTED]", redacted)
        # Repeated redaction must not nest markers or lose the quotes.
        self.assertEqual(
            redact_secrets('password="[REDACTED]"'), 'password="[REDACTED]"'
        )

    def test_quoted_and_prefixed_secret_keys_are_redacted(self):
        for text, secret in (
            ('{"password": "hunter2"}', "hunter2"),
            ("'api_token': 'abcdefgh1234'", "abcdefgh1234"),
            ("client_secret=supersecret", "supersecret"),
            ("db_password: hunter2", "hunter2"),
        ):
            with self.subTest(text=text):
                redacted = redact_secrets(text)
                self.assertNotIn(secret, redacted)
                self.assertIn("[REDACTED]", redacted)

    def test_malformed_and_unsafe_input_is_rejected(self):
        for data in (b"{not json", {"results": []}, b"<result><host>x</host>"):
            with self.assertRaises(ValidationError):
                normalize(data)
        with self.assertRaises(VulnImportError):
            import_gvm_xml("<!DOCTYPE x [<!ENTITY y 'z'>]><report><results/></report>")
        with self.assertRaises(VulnImportError):
            normalize("unknown format")
        with patch.object(vuln_import, "MAX_INPUT_BYTES", 10):
            with self.assertRaises(VulnImportError):
                normalize(json.dumps(SARIF))

    def test_findings_are_bounded(self):
        export = {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "Bulk"}},
            "results": [{"ruleId": f"r{i}", "message": {"text": "x"}} for i in range(vuln_import.MAX_FINDINGS + 5)],
        }]}
        findings = import_sarif(export)
        self.assertEqual(len(findings), vuln_import.MAX_FINDINGS)
        self.assertTrue(all(isinstance(item, Finding) for item in findings))


if __name__ == "__main__":
    unittest.main()
