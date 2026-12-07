"""Testes das fontes de vulns/exploits (área 17): fixtures sintéticas.

Nenhum teste usa rede ao vivo: o FETCH do módulo é trocado por um stub
que devolve FetchResult em memória. Cobertura: sucesso, erro HTTP,
rate limit (429 com Retry-After) e entrada inválida.
"""

import hashlib
import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_vuln
from garbage_intel.net import FetchResult, NetworkError

CVE = "CVE-2024-1234"


def _result(url, status=200, body=b"", headers=None):
    """Monta um FetchResult sintético."""
    if isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(
        url, url, status, headers or {}, body,
        hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [],
    )


def _json_result(url, payload, status=200, headers=None):
    """Monta um FetchResult sintético com corpo JSON."""
    return _result(url, status, json.dumps(payload), headers)


class _StubFetch:
    """FETCH falso: responde conforme o mapa host/caminho -> FetchResult."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        for needle, result in self.mapping.items():
            if needle in url:
                if isinstance(result, Exception):
                    raise result
                if callable(result):
                    return result(url)
                return result
        return _result(url, 404, b"{}")


class VulnTestCase(unittest.TestCase):
    """Base: instala e restaura o FETCH do módulo."""

    def setUp(self):
        self._original_fetch = osint_sources_vuln.FETCH

    def tearDown(self):
        osint_sources_vuln.FETCH = self._original_fetch

    def _install(self, mapping):
        stub = _StubFetch(mapping)
        osint_sources_vuln.FETCH = stub
        return stub


class CirclTests(VulnTestCase):
    def test_vulnerability_success(self):
        self._install({"vulnerability.circl.lu": _json_result(
            "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-1234",
            {"cveId": CVE, "title": "Falha de exemplo"},
        )})
        out = osint_sources_vuln.circl_vulnerability(CVE)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "circl_vulnerability_lookup")
        self.assertEqual(out["cve"], CVE)
        self.assertEqual(out["vulnerability"]["title"], "Falha de exemplo")

    def test_vulnerability_lowercase_normalized(self):
        stub = self._install({"vulnerability.circl.lu": _json_result(
            "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-1234",
            {"cveId": CVE},
        )})
        out = osint_sources_vuln.circl_vulnerability("cve-2024-1234")
        self.assertTrue(out["ok"])
        self.assertIn("CVE-2024-1234", stub.calls[0][0])

    def test_search_success(self):
        self._install({"vulnerability.circl.lu": _json_result(
            "https://vulnerability.circl.lu/api/search/openssl",
            [{"cveId": CVE}],
        )})
        out = osint_sources_vuln.circl_vulnerability_search("openssl")
        self.assertTrue(out["ok"])
        self.assertEqual(out["results"], [{"cveId": CVE}])

    def test_http_404_returns_error_dict(self):
        self._install({"vulnerability.circl.lu": _result(
            "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-1234",
            404, b"{}",
        )})
        out = osint_sources_vuln.circl_vulnerability(CVE)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 404)
        self.assertIn("error", out)

    def test_http_500_returns_error_dict(self):
        self._install({"vulnerability.circl.lu": _result(
            "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-1234",
            500, b"erro",
        )})
        out = osint_sources_vuln.circl_vulnerability(CVE)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 500)

    def test_rate_limit_429_with_retry_after(self):
        self._install({"vulnerability.circl.lu": _result(
            "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-1234",
            429, b"", {"Retry-After": "30"},
        )})
        out = osint_sources_vuln.circl_vulnerability(CVE)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 30)

    def test_rate_limit_429_without_retry_after(self):
        self._install({"vulnerability.circl.lu": _result(
            "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-1234",
            429, b"",
        )})
        out = osint_sources_vuln.circl_vulnerability(CVE)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertNotIn("retry_after", out)

    def test_invalid_json_returns_error_dict(self):
        self._install({"vulnerability.circl.lu": _result(
            "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-1234",
            200, b"isto nao e json",
        )})
        out = osint_sources_vuln.circl_vulnerability(CVE)
        self.assertFalse(out["ok"])
        self.assertIn("JSON", out["error"])

    def test_network_error_returns_error_dict(self):
        self._install({"vulnerability.circl.lu": NetworkError("timeout")})
        out = osint_sources_vuln.circl_vulnerability(CVE)
        self.assertFalse(out["ok"])
        self.assertIn("timeout", out["error"])

    def test_invalid_cve_raises(self):
        for bad in ("", "CVE-2024", "CVE-24-1234", "1234", None, 42):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    osint_sources_vuln.circl_vulnerability(bad)

    def test_empty_search_raises(self):
        with self.assertRaises(ValidationError):
            osint_sources_vuln.circl_vulnerability_search("   ")

    def test_allowed_hosts_enforced(self):
        stub = self._install({"vulnerability.circl.lu": _json_result(
            "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-1234",
            {"cveId": CVE},
        )})
        osint_sources_vuln.circl_vulnerability(CVE)
        self.assertEqual(stub.calls[0][1]["allowed_hosts"], ("vulnerability.circl.lu",))


class RedHatTests(VulnTestCase):
    def test_cve_success(self):
        self._install({"access.redhat.com": _json_result(
            "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-1234.json",
            {"cve": CVE, "severity": "Moderate", "cvss_score": 5.3},
        )})
        out = osint_sources_vuln.redhat_cve(CVE)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "redhat_security_data")
        self.assertEqual(out["severity"], "Moderate")
        self.assertEqual(out["cvss_score"], 5.3)

    def test_cves_by_package_success(self):
        self._install({"access.redhat.com": _json_result(
            "https://access.redhat.com/hydra/rest/securitydata/cve.json",
            [{"cve": CVE}],
        )})
        out = osint_sources_vuln.redhat_cves_by_package("openssl")
        self.assertTrue(out["ok"])
        self.assertEqual(out["package"], "openssl")
        self.assertEqual(out["cves"], [{"cve": CVE}])

    def test_invalid_cve_raises(self):
        with self.assertRaises(ValidationError):
            osint_sources_vuln.redhat_cve("não-é-cve")

    def test_invalid_package_raises(self):
        for bad in ("", "pacote com espaço", "pacote/", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    osint_sources_vuln.redhat_cves_by_package(bad)

    def test_http_error_returns_error_dict(self):
        self._install({"access.redhat.com": _result(
            "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-1234.json",
            403, b"{}",
        )})
        out = osint_sources_vuln.redhat_cve(CVE)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)


class UbuntuTests(VulnTestCase):
    def test_cve_success(self):
        self._install({"ubuntu.com": _json_result(
            "https://ubuntu.com/security/cves/CVE-2024-1234.json",
            {"cve": CVE, "priority": "medium", "status": "released"},
        )})
        out = osint_sources_vuln.ubuntu_cve(CVE)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "ubuntu_security_data")
        self.assertEqual(out["priority"], "medium")
        self.assertEqual(out["status"], "released")

    def test_cves_by_package_success(self):
        self._install({"ubuntu.com": _json_result(
            "https://ubuntu.com/security/cves.json",
            [{"cve": CVE}],
        )})
        out = osint_sources_vuln.ubuntu_cves_by_package("openssl")
        self.assertTrue(out["ok"])
        self.assertEqual(out["cves"], [{"cve": CVE}])

    def test_invalid_cve_raises(self):
        with self.assertRaises(ValidationError):
            osint_sources_vuln.ubuntu_cve("CVE-9999")

    def test_rate_limit_429(self):
        self._install({"ubuntu.com": _result(
            "https://ubuntu.com/security/cves/CVE-2024-1234.json",
            429, b"", {"retry-after": "120"},
        )})
        out = osint_sources_vuln.ubuntu_cve(CVE)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 120)


class ExploitObserverTests(VulnTestCase):
    def test_by_cve_success_reports_rate_limit(self):
        self._install({"exploit.observer": _json_result(
            "https://exploit.observer/api/exploits",
            [{"id": "EO-1", "cve": CVE}],
        )})
        out = osint_sources_vuln.exploit_observer_by_cve(CVE)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "exploit_observer")
        self.assertEqual(out["exploits"], [{"id": "EO-1", "cve": CVE}])
        self.assertEqual(out["rate_limit"], "5 req/min")

    def test_rate_limit_429(self):
        self._install({"exploit.observer": _result(
            "https://exploit.observer/api/exploits",
            429, b"", {"Retry-After": "60"},
        )})
        out = osint_sources_vuln.exploit_observer_by_cve(CVE)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 60)

    def test_invalid_cve_raises(self):
        with self.assertRaises(ValidationError):
            osint_sources_vuln.exploit_observer_by_cve("")


class CyberDetailsTests(VulnTestCase):
    def test_by_cve_success_reports_rate_limit(self):
        self._install({"cyberdetails.org": _json_result(
            "https://cyberdetails.org/api/exploits",
            [{"id": "CD-1", "cve": CVE}],
        )})
        out = osint_sources_vuln.cyberdetails_exploits_by_cve(CVE)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "cyberdetails")
        self.assertEqual(out["exploits"], [{"id": "CD-1", "cve": CVE}])
        self.assertEqual(out["rate_limit"], "240 req/60s")

    def test_http_404_returns_error_dict(self):
        self._install({"cyberdetails.org": _result(
            "https://cyberdetails.org/api/exploits",
            404, b"{}",
        )})
        out = osint_sources_vuln.cyberdetails_exploits_by_cve(CVE)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 404)

    def test_invalid_cve_raises(self):
        with self.assertRaises(ValidationError):
            osint_sources_vuln.cyberdetails_exploits_by_cve("CVE-2024-12")


class ExploitDbAiTests(VulnTestCase):
    def test_by_cve_success(self):
        self._install({"exploit-db.ai": _json_result(
            "https://exploit-db.ai/api/exploits",
            [{"id": "EDB-1", "cve": CVE}],
        )})
        out = osint_sources_vuln.exploitdb_ai_by_cve(CVE)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "exploit_db_ai")
        self.assertEqual(out["exploits"], [{"id": "EDB-1", "cve": CVE}])

    def test_invalid_json_returns_error_dict(self):
        self._install({"exploit-db.ai": _result(
            "https://exploit-db.ai/api/exploits",
            200, b"<html>nao json</html>",
        )})
        out = osint_sources_vuln.exploitdb_ai_by_cve(CVE)
        self.assertFalse(out["ok"])

    def test_invalid_cve_raises(self):
        with self.assertRaises(ValidationError):
            osint_sources_vuln.exploitdb_ai_by_cve(None)


class EuvdTests(VulnTestCase):
    def test_vulnerability_success(self):
        self._install({"euvd.enisa.europa.eu": _json_result(
            "https://euvd.enisa.europa.eu/api/vulnerability/CVE-2024-1234",
            {"cve": CVE, "description": "Falha na UE"},
        )})
        out = osint_sources_vuln.euvd_vulnerability(CVE)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "euvd")
        self.assertEqual(out["vulnerability"]["description"], "Falha na UE")

    def test_search_success(self):
        self._install({"euvd.enisa.europa.eu": _json_result(
            "https://euvd.enisa.europa.eu/api/search",
            [{"cve": CVE}],
        )})
        out = osint_sources_vuln.euvd_search("openssl")
        self.assertTrue(out["ok"])
        self.assertEqual(out["results"], [{"cve": CVE}])

    def test_rate_limit_429(self):
        self._install({"euvd.enisa.europa.eu": _result(
            "https://euvd.enisa.europa.eu/api/vulnerability/CVE-2024-1234",
            429, b"", {"Retry-After": "10"},
        )})
        out = osint_sources_vuln.euvd_vulnerability(CVE)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 10)

    def test_invalid_cve_raises(self):
        with self.assertRaises(ValidationError):
            osint_sources_vuln.euvd_vulnerability("CVE-2024-123")

    def test_empty_search_raises(self):
        with self.assertRaises(ValidationError):
            osint_sources_vuln.euvd_search("")


class SourcesCatalogTests(unittest.TestCase):
    def test_sources_covers_all_functions(self):
        sources = osint_sources_vuln.SOURCES
        self.assertEqual(len(sources), 7)
        for key, entry in sources.items():
            self.assertEqual(set(entry), {"name", "url", "needs_key", "free_tier", "functions"})
            self.assertFalse(entry["needs_key"])
            self.assertTrue(entry["url"].startswith("https://"))
            for name in entry["functions"]:
                self.assertTrue(callable(getattr(osint_sources_vuln, name, None)), name)
                self.assertIn(name, osint_sources_vuln.__all__)
        listed = {name for entry in sources.values() for name in entry["functions"]}
        self.assertEqual(len(listed), 11)

    def test_all_exports_present(self):
        for name in osint_sources_vuln.__all__:
            self.assertTrue(hasattr(osint_sources_vuln, name), name)


if __name__ == "__main__":
    unittest.main()
