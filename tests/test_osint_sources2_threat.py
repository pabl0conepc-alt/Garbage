"""Testes dos conectores OSINT de threat intel e vulns — sem rede ao vivo.

Todas as fixtures são sintéticas e em memória. As consultas HTTP usam um
FETCH mockado (``osint_sources2_threat.FETCH`` trocado por stub).
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_threat as threat
from garbage_intel.net import FetchResult

# --- Fixtures ----------------------------------------------------------------

GHSA_ID = "GHSA-xxxx-yyyy-zzzz"
CVE_ID = "CVE-2024-12345"
SHA256 = "a" * 64
SHA1 = "b" * 40
MD5 = "c" * 32
IP = "203.0.113.40"
DOMAIN = "malicious.example.com"
URL = "https://malicious.example.com/login.php?x=1"
DATE = "2026-12-02"

ALL_KEYS = {
    "MALTIVERSE_API_KEY": "test-maltiverse-key",
    "PHISHSTATS_API_KEY": "psk_test-key",
    "MALSHARE_API_KEY": "test-malshare-key",
    "MNEMONIC_API_KEY": "test-mnemonic-key",
    "HYBRID_ANALYSIS_API_KEY": "test-hybrid-key",
    "KOODOUS_API_KEY": "test-koodous-token",
    "GITHUB_TOKEN": "test-github-token",
}


# --- Stub de FETCH ------------------------------------------------------------

def _fake_result(url: str, status: int, payload, headers=None) -> FetchResult:
    if isinstance(payload, bytes):
        body = payload
    elif payload is None:
        body = b""
    else:
        body = json.dumps(payload).encode("utf-8")
    return FetchResult(
        url=url, final_url=url, status=status, headers=headers or {},
        body=body, sha256="0" * 64, address="127.0.0.1", elapsed_ms=1,
    )


class _StubFetch:
    """FETCH falso: casa prefixo de URL com (status, payload, headers).

    O valor da rota pode ser um callable ``(url) -> (status, payload, headers)``
    para despachar por parâmetro de consulta. URLs sem rota devolvem 404.
    """

    def __init__(self, routes: dict):
        self.routes = routes
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                if callable(response):
                    status, payload, headers = response(url)
                else:
                    status, payload, headers = response
                return _fake_result(url, status, payload, headers)
        return _fake_result(url, 404, None)


class _ThreatTestCase(unittest.TestCase):
    """Base: instala o stub, as chaves de API e restaura tudo ao fim."""

    routes: dict = {}

    def setUp(self):
        self._orig_fetch = threat.FETCH
        self.stub = _StubFetch(self.routes)
        threat.FETCH = self.stub
        self._env = mock.patch.dict(os.environ, ALL_KEYS)
        self._env.start()

    def tearDown(self):
        self._env.stop()
        threat.FETCH = self._orig_fetch


# --- Validadores ---------------------------------------------------------------

class TestValidators(unittest.TestCase):
    def test_ip_valido_e_invalido(self):
        self.assertEqual(threat._require_ip("203.0.113.40"), "203.0.113.40")
        self.assertEqual(threat._require_ip("2001:db8::1"), "2001:db8::1")
        with self.assertRaises(ValidationError):
            threat._require_ip("999.999.999.999")
        with self.assertRaises(ValidationError):
            threat._require_ip("nao-e-ip")

    def test_dominio_valido_e_invalido(self):
        self.assertEqual(threat._require_domain("Example.COM"), "example.com")
        with self.assertRaises(ValidationError):
            threat._require_domain("https://example.com/x")
        with self.assertRaises(ValidationError):
            threat._require_domain("sem ponto")

    def test_hash_formatos(self):
        self.assertEqual(threat._require_hash(MD5), MD5)
        self.assertEqual(threat._require_hash(SHA1), SHA1)
        self.assertEqual(threat._require_hash(SHA256), SHA256)
        self.assertEqual(threat._require_hash("d" * 128), "d" * 128)
        with self.assertRaises(ValidationError):
            threat._require_hash("xyz")
        with self.assertRaises(ValidationError):
            threat._require_hash("a" * 63)

    def test_ghsa_e_cve(self):
        self.assertEqual(threat._require_ghsa_id("ghsa-xxxx-yyyy-zzzz"), GHSA_ID)
        self.assertEqual(threat._require_cve_id("cve-2024-12345"), CVE_ID)
        with self.assertRaises(ValidationError):
            threat._require_ghsa_id("GHSA-123")
        with self.assertRaises(ValidationError):
            threat._require_cve_id("CVE-123")

    def test_data_valida_e_invalida(self):
        self.assertEqual(threat._require_date("2026-12-02"), "2026-12-02")
        with self.assertRaises(ValidationError):
            threat._require_date("02/12/2026")
        with self.assertRaises(ValidationError):
            threat._require_date("2026-02-30")

    def test_url_valida_e_invalida(self):
        self.assertEqual(threat._require_url(URL), URL)
        with self.assertRaises(ValidationError):
            threat._require_url("malicious.example.com")
        with self.assertRaises(ValidationError):
            threat._require_url("ftp://example.com/x")


# --- GitHub Advisory Database ---------------------------------------------------

_GHSA_ADVISORY = {
    "ghsa_id": GHSA_ID, "cve_id": CVE_ID,
    "summary": "Falha de injeção em pacote de teste",
    "description": "Descrição longa da falha.",
    "severity": "high",
    "cvss": {"score": 8.6, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "cwes": [{"cwe_id": "CWE-79", "name": "Cross-site Scripting"}],
    "references": [{"url": "https://example.com/advisory"}],
    "vulnerabilities": [
        {"package": {"ecosystem": "npm", "name": "pacote-teste"},
         "vulnerable_version_range": ">= 1.0.0, < 1.2.3",
         "first_patched_version": {"identifier": "1.2.3"}},
    ],
    "published_at": "2024-01-15T00:00:00Z",
    "updated_at": "2024-01-16T00:00:00Z",
    "withdrawn_at": None,
    "html_url": f"https://github.com/advisories/{GHSA_ID}",
}


class TestGhsa(_ThreatTestCase):
    routes = {
        "https://api.github.com/advisories/GHSA-": (200, _GHSA_ADVISORY, {}),
        "https://api.github.com/advisories?": (
            200, [_GHSA_ADVISORY], {},
        ),
    }

    def test_advisory_sucesso(self):
        result = threat.ghsa_advisory(GHSA_ID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "ghsa")
        self.assertTrue(result["found"])
        self.assertEqual(result["ghsa_id"], GHSA_ID)
        self.assertEqual(result["cve_id"], CVE_ID)
        self.assertEqual(result["severity"], "high")
        self.assertEqual(result["cvss_score"], 8.6)
        self.assertEqual(result["cwes"], ["CWE-79"])
        self.assertEqual(result["references"], ["https://example.com/advisory"])
        self.assertEqual(result["vulnerabilities"][0]["package"], "pacote-teste")
        self.assertEqual(result["vulnerabilities"][0]["first_patched_version"], "1.2.3")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.github.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-github-token")

    def test_search_sucesso(self):
        result = threat.ghsa_search(ecosystem="npm", severity="high", limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["advisories"][0]["ghsa_id"], GHSA_ID)
        url = self.stub.calls[-1][0]
        self.assertIn("ecosystem=npm", url)
        self.assertIn("severity=high", url)
        self.assertIn("per_page=5", url)

    def test_search_tipo_malware(self):
        result = threat.ghsa_search(advisory_type="malware")
        self.assertTrue(result["ok"])
        self.assertIn("type=malware", self.stub.calls[-1][0])

    def test_by_cve_sucesso(self):
        result = threat.ghsa_by_cve(CVE_ID)
        self.assertTrue(result["ok"])
        self.assertEqual(result["cve_id"], CVE_ID)
        self.assertEqual(result["count"], 1)
        self.assertIn("cve_id=CVE-2024-12345", self.stub.calls[-1][0])

    def test_sem_token_funciona(self):
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": ""}):
            result = threat.ghsa_advisory(GHSA_ID)
        self.assertTrue(result["ok"])
        self.assertNotIn("Authorization", self.stub.calls[-1][1]["headers"])

    def test_ghsa_id_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.ghsa_advisory("GHSA-123")

    def test_cve_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.ghsa_by_cve("CVE-123")

    def test_ecossistema_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.ghsa_search(ecosystem="windows")

    def test_severidade_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            threat.ghsa_search(severity="extrema")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.ghsa_search(limit=0)


class TestGhsaNotFound(_ThreatTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = threat.ghsa_advisory(GHSA_ID)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_404_busca_vira_lista_vazia(self):
        result = threat.ghsa_search(ecosystem="npm")
        self.assertTrue(result["ok"])
        self.assertEqual(result["advisories"], [])


class TestGhsaRateLimit(_ThreatTestCase):
    routes = {"https://api.github.com/advisories": (
        429, {"message": "API rate limit exceeded"},
        {"retry-after": "60", "x-ratelimit-remaining": "0"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = threat.ghsa_advisory(GHSA_ID)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "60")
        self.assertEqual(result["status"], 429)


# --- Maltiverse -------------------------------------------------------------------

_MALTIVERSE_IP = {
    "ip_addr": IP, "classification": "malicious", "asn": 14061,
    "as_name": "DigitalOcean, LLC", "country_code": "US", "city": "New York",
    "blacklist": [{"description": "Emotet C2", "count": 12,
                   "first_seen": "2024-01-01 00:00:00",
                   "last_seen": "2024-02-01 00:00:00", "source": "Maltiverse"}],
    "creation_time": "2024-01-01 00:00:00",
    "modification_time": "2024-02-01 00:00:00",
}


class TestMaltiverse(_ThreatTestCase):
    routes = {
        "https://api.maltiverse.com/ip/": (200, _MALTIVERSE_IP, {}),
        "https://api.maltiverse.com/hostname/": (
            200, {"hostname": DOMAIN, "classification": "malicious",
                  "resolved_ip": [IP],
                  "blacklist": [{"description": "Phishing", "count": 3}],
                  "creation_time": "2024-01-01 00:00:00",
                  "modification_time": "2024-02-01 00:00:00"}, {},
        ),
        "https://api.maltiverse.com/url/": (
            200, {"classification": "suspicious",
                  "blacklist": [{"description": "Phishing kit", "count": 1}],
                  "creation_time": "2024-01-01 00:00:00",
                  "modification_time": "2024-01-02 00:00:00"}, {},
        ),
        "https://api.maltiverse.com/sample/": (
            200, {"md5": MD5, "sha1": SHA1, "sha256": SHA256,
                  "classification": "malicious", "filetype": "PE32",
                  "size": 123456,
                  "blacklist": [{"description": "Trojan", "count": 5}],
                  "creation_time": "2024-01-01 00:00:00",
                  "modification_time": "2024-02-01 00:00:00"}, {},
        ),
        "https://api.maltiverse.com/search?": (
            200, {"total": 1, "has_more": False, "results": [
                {"type": "ip", "ip_addr": IP, "classification": "malicious",
                 "country_code": "US", "asn": 14061}]}, {},
        ),
    }

    def test_ip_sucesso(self):
        result = threat.maltiverse_ip(IP)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "maltiverse")
        self.assertTrue(result["found"])
        self.assertEqual(result["classification"], "malicious")
        self.assertEqual(result["asn"], 14061)
        self.assertEqual(result["country_code"], "US")
        self.assertEqual(result["threats"], ["Emotet C2"])
        self.assertEqual(result["blacklist"][0]["count"], 12)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.maltiverse.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-maltiverse-key")

    def test_hostname_sucesso(self):
        result = threat.maltiverse_hostname(DOMAIN)
        self.assertTrue(result["ok"])
        self.assertEqual(result["resolved_ips"], [IP])
        self.assertEqual(result["threats"], ["Phishing"])

    def test_url_sucesso_usa_checksum_sha256(self):
        result = threat.maltiverse_url(URL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["classification"], "suspicious")
        expected = hashlib.sha256(URL.encode("utf-8")).hexdigest()
        self.assertEqual(result["url_checksum"], expected)
        self.assertIn(f"/url/{expected}", self.stub.calls[-1][0])

    def test_sample_sucesso(self):
        result = threat.maltiverse_sample(SHA256)
        self.assertTrue(result["ok"])
        self.assertEqual(result["filetype"], "PE32")
        self.assertEqual(result["size"], 123456)

    def test_search_sucesso(self):
        result = threat.maltiverse_search("classification:malicious AND type:ip")
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["results"][0]["value"], IP)
        self.assertFalse(result["has_more"])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"MALTIVERSE_API_KEY": ""}):
            result = threat.maltiverse_ip(IP)
        self.assertFalse(result["ok"])
        self.assertIn("MALTIVERSE_API_KEY", result["error"])

    def test_ip_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.maltiverse_ip("nao-e-ip")

    def test_dominio_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.maltiverse_hostname("https://example.com")

    def test_offset_negativo_levanta(self):
        with self.assertRaises(ValidationError):
            threat.maltiverse_search("tag:emotet", offset=-1)


class TestMaltiverseNotFound(_ThreatTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = threat.maltiverse_ip(IP)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestMaltiverseForbidden(_ThreatTestCase):
    routes = {"https://api.maltiverse.com/ip/": (403, {"error": "forbidden"}, {})}

    def test_403_nao_levanta(self):
        result = threat.maltiverse_ip(IP)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)


# --- PhishStats ---------------------------------------------------------------------

_PHISH_RECORD = {
    "id": 3296584, "url": URL, "ip": IP, "countrycode": "US",
    "countryname": "United States", "asn": "AS14061", "isp": "DigitalOcean",
    "title": "Login falso", "score": 8.2, "date": "2026-12-01 10:00:00",
    "date_update": "2026-12-02 10:00:00",
}


class TestPhishStats(_ThreatTestCase):
    routes = {
        "https://api.phishstats.info/api/phishing": (
            200, [_PHISH_RECORD], {},
        ),
        "https://api.phishstats.info/api/stats": (
            200, {"total": 100000, "today": 500, "countries": {"US": 1000}}, {},
        ),
    }

    def test_by_ip_sucesso(self):
        result = threat.phishstats_by_ip(IP)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "phishstats")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["records"][0]["url"], URL)
        self.assertEqual(result["records"][0]["score"], 8.2)
        self.assertEqual(result["records"][0]["asn"], "AS14061")
        url = self.stub.calls[-1][0]
        self.assertIn("%28ip%2Ceq%2C203.0.113.40%29", url)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.phishstats.info", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["X-API-Key"], "psk_test-key")

    def test_by_url_sucesso(self):
        result = threat.phishstats_by_url("malicious.example.com")
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertIn("%28url%2Clike%2Cmalicious.example.com%29", self.stub.calls[-1][0])

    def test_recent_sucesso(self):
        result = threat.phishstats_recent(limit=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        url = self.stub.calls[-1][0]
        self.assertIn("_sort=-date", url)
        self.assertIn("_size=5", url)

    def test_stats_sucesso(self):
        result = threat.phishstats_stats()
        self.assertTrue(result["ok"])
        self.assertEqual(result["stats"]["total"], 100000)

    def test_sem_chave_funciona_anonimo(self):
        with mock.patch.dict(os.environ, {"PHISHSTATS_API_KEY": ""}):
            result = threat.phishstats_by_ip(IP)
        self.assertTrue(result["ok"])
        self.assertNotIn("X-API-Key", self.stub.calls[-1][1]["headers"])

    def test_ip_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.phishstats_by_ip("nao-e-ip")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.phishstats_recent(limit=101)


class TestPhishStatsInvalidJson(_ThreatTestCase):
    routes = {"https://api.phishstats.info/api/phishing": (
        200, b"isto nao e json", {},
    )}

    def test_json_invalido_nao_levanta(self):
        result = threat.phishstats_by_ip(IP)
        self.assertFalse(result["ok"])
        self.assertIn("JSON", result["error"])


# --- MalShare -------------------------------------------------------------------------

_MALSHARE_FILE = {
    "md5": MD5, "sha1": SHA1, "sha256": SHA256, "ssdeep": "768:abc:def",
    "filenames": ["evil.exe"], "filetype": "PE32", "size": 98765,
    "source": "http://example.com/evil.exe", "first_seen": "2024-01-01",
    "yara": ["Trojan_Generic"],
}


class TestMalShare(_ThreatTestCase):
    routes = {
        "https://malshare.com/api.php": lambda url: (
            (200, _MALSHARE_FILE, {}) if "action=details" in url else
            (200, [_MALSHARE_FILE], {}) if "action=search" in url else
            (200, [{"md5": MD5, "sha1": SHA1, "sha256": SHA256}], {})
            if "action=get_list" in url else
            (200, {}, {})
        ),
    }

    def test_details_sucesso(self):
        result = threat.malshare_details(SHA256)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "malshare")
        self.assertTrue(result["found"])
        self.assertEqual(result["md5"], MD5)
        self.assertEqual(result["filenames"], ["evil.exe"])
        self.assertEqual(result["filetype"], "PE32")
        self.assertEqual(result["yara"], ["Trojan_Generic"])
        url = self.stub.calls[-1][0]
        self.assertIn("action=details", url)
        self.assertIn(f"hash={SHA256}", url)
        self.assertIn("api_key=test-malshare-key", url)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("malshare.com", kwargs["allowed_hosts"])

    def test_search_sucesso(self):
        result = threat.malshare_search("evil.exe")
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["files"][0]["sha256"], SHA256)
        self.assertIn("action=search", self.stub.calls[-1][0])

    def test_daily_list_sucesso(self):
        result = threat.malshare_daily_list()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 3)
        self.assertIn(MD5, result["hashes"])
        self.assertIn(SHA256, result["hashes"])
        self.assertIn("action=get_list", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"MALSHARE_API_KEY": ""}):
            result = threat.malshare_details(SHA256)
        self.assertFalse(result["ok"])
        self.assertIn("MALSHARE_API_KEY", result["error"])

    def test_hash_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.malshare_details("xyz")


class TestMalShareNotFound(_ThreatTestCase):
    routes = {"https://malshare.com/api.php": (200, {}, {})}

    def test_details_vazio_vira_found_false(self):
        result = threat.malshare_details(SHA256)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


# --- Malware Traffic Analysis ----------------------------------------------------------

_MTA_DAY_HTML = b"""
<html><body>
<h2>NOTES:</h2>
<p>ASSOCIATED FILES:</p>
<ul>
<li><a href="2026-12-02-notes-from-SmartApeSG-ClickFix-activity.txt.zip">2026-12-02-notes-from-SmartApeSG-ClickFix-activity.txt.zip</a> 1.8 kB (1,798 bytes)</li>
<li><a href="2026-12-02-SmartApeSG-HTTPS-traffic.zip">2026-12-02-SmartApeSG-HTTPS-traffic.zip</a> 353.6 kB (353,572 bytes)</li>
</ul>
</body></html>
"""

_MTA_YEAR_HTML = b"""
<html><body>
<ul>
<li><a href="/2026/12/04/index.html">2026-12-04</a> -- <a href="/2026/12/04/index.html">Seven days of scans and probes</a></li>
<li><a href="/2026/12/02/index.html">2026-12-02</a> -- <a href="/2026/12/02/index.html">SmartApeSG ClickFix activity</a></li>
</ul>
</body></html>
"""


class TestMta(_ThreatTestCase):
    routes = {
        "https://malware-traffic-analysis.net/2026/12/02/index.html": (
            200, _MTA_DAY_HTML, {},
        ),
        "https://malware-traffic-analysis.net/2026/index.html": (
            200, _MTA_YEAR_HTML, {},
        ),
    }

    def test_day_files_sucesso(self):
        result = threat.mta_day_files(DATE)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "mta")
        self.assertTrue(result["found"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(
            result["files"][0]["name"],
            "2026-12-02-notes-from-SmartApeSG-ClickFix-activity.txt.zip",
        )
        self.assertTrue(result["files"][0]["url"].startswith(
            "https://malware-traffic-analysis.net/2026/12/02/"))
        self.assertEqual(result["files"][1]["size"], "353.6 kB")
        _, kwargs = self.stub.calls[-1]
        self.assertIn("malware-traffic-analysis.net", kwargs["allowed_hosts"])

    def test_recent_posts_sucesso(self):
        result = threat.mta_recent_posts(2026)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["posts"][0]["date"], "2026-12-04")
        self.assertEqual(result["posts"][1]["title"], "SmartApeSG ClickFix activity")
        self.assertTrue(result["posts"][1]["url"].startswith(
            "https://malware-traffic-analysis.net/2026/12/02/"))

    def test_data_invalida_levanta(self):
        with self.assertRaises(ValidationError):
            threat.mta_day_files("02-12-2026")

    def test_ano_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.mta_recent_posts(1999)


class TestMtaNotFound(_ThreatTestCase):
    routes = {}

    def test_404_dia_vira_found_false(self):
        result = threat.mta_day_files("2026-01-01")
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])
        self.assertEqual(result["files"], [])

    def test_404_ano_vira_lista_vazia(self):
        result = threat.mta_recent_posts(2026)
        self.assertTrue(result["ok"])
        self.assertEqual(result["posts"], [])


# --- Mnemonic PassiveDNS ------------------------------------------------------------------

_MNEMONIC_DATA = {
    "responseCode": 200,
    "count": 2,
    "data": [
        {"query": DOMAIN, "answer": IP, "rrtype": "A",
         "firstSeenTimestamp": 1700000000000, "lastSeenTimestamp": 1701000000000,
         "count": 42, "ttl": 300},
        {"query": DOMAIN, "answer": "203.0.113.41", "rrtype": "A",
         "firstSeenTimestamp": 1699000000000, "lastSeenTimestamp": 1700500000000,
         "count": 10, "ttl": 300},
    ],
}


class TestMnemonic(_ThreatTestCase):
    routes = {
        "https://api.mnemonic.no/pdns/v3/malicious.example.com/seen": (
            200, {"responseCode": 200, "data": {
                "firstSeenTimestamp": 1699000000000,
                "lastSeenTimestamp": 1701000000000}}, {},
        ),
        "https://api.mnemonic.no/pdns/v3/": (200, _MNEMONIC_DATA, {}),
    }

    def test_pdns_sucesso(self):
        result = threat.mnemonic_pdns(DOMAIN)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "mnemonic")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["records"][0]["answer"], IP)
        self.assertEqual(result["records"][0]["rrtype"], "A")
        self.assertEqual(result["records"][0]["first_seen"], 1700000000000)
        self.assertEqual(result["records"][1]["count"], 10)
        url = self.stub.calls[-1][0]
        self.assertIn("limit=25", url)
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.mnemonic.no", kwargs["allowed_hosts"])

    def test_pdns_por_ip_e_rrtype(self):
        result = threat.mnemonic_pdns(IP, limit=5, rr_type="A")
        self.assertTrue(result["ok"])
        url = self.stub.calls[-1][0]
        self.assertIn(IP, url)
        self.assertIn("rrType=A", url)

    def test_pdns_sem_chave_funciona(self):
        with mock.patch.dict(os.environ, {"MNEMONIC_API_KEY": ""}):
            result = threat.mnemonic_pdns(DOMAIN)
        self.assertTrue(result["ok"])
        self.assertNotIn("Argus-API-Key", self.stub.calls[-1][1]["headers"])

    def test_pdns_com_chave_envia_header(self):
        threat.mnemonic_pdns(DOMAIN)
        self.assertEqual(
            self.stub.calls[-1][1]["headers"]["Argus-API-Key"], "test-mnemonic-key")

    def test_seen_sucesso(self):
        result = threat.mnemonic_pdns_seen(DOMAIN)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["first_seen"], 1699000000000)
        self.assertEqual(result["last_seen"], 1701000000000)

    def test_query_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            threat.mnemonic_pdns("   ")

    def test_rrtype_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.mnemonic_pdns(DOMAIN, rr_type="ZZZ")

    def test_limite_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.mnemonic_pdns(DOMAIN, limit=0)
        with self.assertRaises(ValidationError):
            threat.mnemonic_pdns(DOMAIN, limit=1001)


class TestMnemonicRateLimit(_ThreatTestCase):
    routes = {"https://api.mnemonic.no/pdns/v3/": (
        429, {"responseCode": 429, "message": "rate limited"},
        {"retry-after": "30"},
    )}

    def test_429_nao_levanta_e_registra_retry_after(self):
        result = threat.mnemonic_pdns(DOMAIN)
        self.assertFalse(result["ok"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], "30")
        self.assertEqual(result["status"], 429)


# --- Hybrid Analysis ------------------------------------------------------------------------

_HYBRID_REPORT = {
    "id": "6923a1b2c3d4e5f6a7b8c9d0",
    "sha256": SHA256, "verdict": "malicious", "threat_score": 85,
    "threat_level": 2, "vx_family": "Emotet", "type": "PE32",
    "size": 123456, "environment_description": "Windows 11 64 bit",
    "analysis_start_time": "2024-01-15T10:00:00",
}


class TestHybridAnalysis(_ThreatTestCase):
    routes = {
        "https://www.hybrid-analysis.com/api/v2/search/hash": (
            200, {"sha256s": [SHA256], "reports": [_HYBRID_REPORT]}, {},
        ),
        "https://www.hybrid-analysis.com/api/v2/overview/": (
            200, dict(_HYBRID_REPORT, av_detect=35,
                      tags=["emotet", "trojan"],
                      domains=[DOMAIN], hosts=[IP],
                      compromised_hosts=[]), {},
        ),
        "https://www.hybrid-analysis.com/api/v2/report/": (
            200, dict(_HYBRID_REPORT, domains=[DOMAIN], hosts=[IP],
                      extracted_files=[]), {},
        ),
        "https://www.hybrid-analysis.com/api/v2/search/terms": (
            200, [_HYBRID_REPORT], {},
        ),
    }

    def test_search_hash_sucesso(self):
        result = threat.hybrid_search_hash(SHA256)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "hybrid_analysis")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["sha256s"], [SHA256])
        self.assertEqual(result["reports"][0]["verdict"], "malicious")
        self.assertEqual(result["reports"][0]["vx_family"], "Emotet")
        self.assertEqual(result["reports"][0]["threat_score"], 85)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api/v2/search/hash", url)
        self.assertIn("www.hybrid-analysis.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["api-key"], "test-hybrid-key")

    def test_overview_sucesso(self):
        result = threat.hybrid_overview(SHA256)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual(result["av_detect"], 35)
        self.assertEqual(result["tags"], ["emotet", "trojan"])
        self.assertEqual(result["domains"], [DOMAIN])

    def test_report_summary_sucesso(self):
        result = threat.hybrid_report_summary("6923a1b2c3d4e5f6a7b8c9d0")
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertEqual(result["environment_description"], "Windows 11 64 bit")
        self.assertEqual(result["hosts"], [IP])

    def test_search_domain_sucesso(self):
        result = threat.hybrid_search_domain(DOMAIN)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["domain"], DOMAIN)
        url, kwargs = self.stub.calls[-1]
        self.assertIn("api/v2/search/terms", url)
        self.assertEqual(kwargs["method"], "POST")
        self.assertIn(f"domain={DOMAIN}", kwargs["body"].decode("utf-8"))

    def test_search_url_sucesso(self):
        result = threat.hybrid_search_url(URL)
        self.assertTrue(result["ok"])
        self.assertEqual(result["url"], URL)
        self.assertIn("url=", self.stub.calls[-1][1]["body"].decode("utf-8"))

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"HYBRID_ANALYSIS_API_KEY": ""}):
            result = threat.hybrid_search_hash(SHA256)
        self.assertFalse(result["ok"])
        self.assertIn("HYBRID_ANALYSIS_API_KEY", result["error"])

    def test_hash_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.hybrid_search_hash("xyz")

    def test_sha256_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.hybrid_overview("a" * 63)

    def test_dominio_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.hybrid_search_domain("sem ponto")


class TestHybridAnalysisNotFound(_ThreatTestCase):
    routes = {}

    def test_404_overview_vira_found_false(self):
        result = threat.hybrid_overview(SHA256)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])

    def test_404_search_hash_vira_lista_vazia(self):
        result = threat.hybrid_search_hash(SHA256)
        self.assertTrue(result["ok"])
        self.assertEqual(result["reports"], [])


# --- Koodous ----------------------------------------------------------------------------------

_KOODOUS_APK = {
    "sha256": SHA256, "sha1": SHA1, "md5": MD5,
    "package_name": "com.evil.app", "app": "App Maliciosa",
    "developer": "Desenvolvedor X", "version": "1.0.0", "size": 54321,
    "detected": True, "trusted": False, "rating": -5,
    "tags": ["trojan", "banker"], "created_on": "2024-01-15T10:00:00Z",
    "url": f"https://koodous.com/apks/{SHA256}",
}


class TestKoodous(_ThreatTestCase):
    routes = {
        "https://api.koodous.com/apks/?": (
            200, {"count": 1, "results": [_KOODOUS_APK]}, {},
        ),
        "https://api.koodous.com/apks/": lambda url: (
            (200, {"sha256": SHA256, "detected": True, "analyzed": True,
                   "analysis_date": "2024-01-15T10:00:00Z",
                   "androguard": {"package": "com.evil.app"},
                   "cuckoo": None, "droidbox": None,
                   "tags": ["trojan"]}, {}) if url.endswith("/analysis/") else
            (200, _KOODOUS_APK, {})
        ),
    }

    def test_apk_sucesso(self):
        result = threat.koodous_apk(SHA256)
        self.assertTrue(result["ok"])
        self.assertEqual(result["source"], "koodous")
        self.assertTrue(result["found"])
        self.assertEqual(result["package_name"], "com.evil.app")
        self.assertTrue(result["detected"])
        self.assertFalse(result["trusted"])
        self.assertEqual(result["rating"], -5)
        self.assertEqual(result["tags"], ["trojan", "banker"])
        _, kwargs = self.stub.calls[-1]
        self.assertIn("api.koodous.com", kwargs["allowed_hosts"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Token test-koodous-token")

    def test_search_sucesso(self):
        result = threat.koodous_search("package:com.evil.app")
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["apks"][0]["app"], "App Maliciosa")
        self.assertIn("search=package%3Acom.evil.app", self.stub.calls[-1][0])

    def test_analysis_sucesso(self):
        result = threat.koodous_analysis(SHA256)
        self.assertTrue(result["ok"])
        self.assertTrue(result["found"])
        self.assertTrue(result["analyzed"])
        self.assertEqual(result["androguard"], {"package": "com.evil.app"})
        self.assertIn("/analysis/", self.stub.calls[-1][0])

    def test_sem_chave(self):
        with mock.patch.dict(os.environ, {"KOODOUS_API_KEY": ""}):
            result = threat.koodous_apk(SHA256)
        self.assertFalse(result["ok"])
        self.assertIn("KOODOUS_API_KEY", result["error"])

    def test_sha256_invalido_levanta(self):
        with self.assertRaises(ValidationError):
            threat.koodous_apk("xyz")

    def test_query_vazia_levanta(self):
        with self.assertRaises(ValidationError):
            threat.koodous_search("   ")


class TestKoodousNotFound(_ThreatTestCase):
    routes = {}

    def test_404_vira_found_false(self):
        result = threat.koodous_apk(SHA256)
        self.assertTrue(result["ok"])
        self.assertFalse(result["found"])


class TestKoodousServerError(_ThreatTestCase):
    routes = {"https://api.koodous.com/apks/": (500, {"detail": "boom"}, {})}

    def test_500_nao_levanta(self):
        result = threat.koodous_apk(SHA256)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)


# --- Catálogo de fontes -----------------------------------------------------------------------

class TestSources(unittest.TestCase):
    def test_sources_cobre_todas_as_funcoes_publicas(self):
        listed = [name for source in threat.SOURCES.values()
                  for name in source["functions"]]
        self.assertEqual(sorted(listed), sorted(threat.__all__))
        self.assertEqual(len(threat.SOURCES), 8)

    def test_sources_tem_campos_obrigatorios(self):
        for key, source in threat.SOURCES.items():
            self.assertIn("name", source, key)
            self.assertIn("url", source, key)
            self.assertIsInstance(source["needs_key"], bool, key)
            self.assertIn("free_tier", source, key)
            self.assertTrue(source["functions"], key)
            for name in source["functions"]:
                self.assertTrue(callable(getattr(threat, name)), name)

    def test_fontes_sem_chave_marcadas(self):
        for key in ("ghsa", "phishstats", "mta", "mnemonic"):
            self.assertFalse(threat.SOURCES[key]["needs_key"], key)
        for key in ("maltiverse", "malshare", "hybrid_analysis", "koodous"):
            self.assertTrue(threat.SOURCES[key]["needs_key"], key)

    def test_not_linked_vazio(self):
        self.assertEqual(threat.NOT_LINKED, {})


if __name__ == "__main__":
    unittest.main()
