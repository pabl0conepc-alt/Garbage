"""Testes das fontes OSINT de infra (domínios/DNS/WHOIS e IPs/ASN).

Só fixtures sintéticas em memória, sem rede ao vivo: o ``FETCH`` do
módulo é substituído por stubs que devolvem ``FetchResult`` construído
em memória. Cobre sucesso, erro HTTP, rate limit (429), chave ausente
e entrada inválida, além das consultas locais (Chaos, IP2Location
LITE e GeoLite2) com arquivos temporários.
"""

from __future__ import annotations

import csv
import json
import os
import tempfile
import unittest
from unittest import mock

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_infra as infra
from garbage_intel.net import FetchResult


def _result(
    body: bytes,
    status: int = 200,
    url: str = "https://example.invalid/x",
    headers: dict[str, str] | None = None,
) -> FetchResult:
    """FetchResult sintético com corpo em bytes."""
    return FetchResult(
        url=url,
        final_url=url,
        status=status,
        headers=headers or {},
        body=body,
        sha256="0" * 64,
        address="127.0.0.1",
        elapsed_ms=1,
    )


def _json_result(payload, status: int = 200, url: str = "https://example.invalid/x", headers=None) -> FetchResult:
    """FetchResult sintético com corpo JSON."""
    return _result(json.dumps(payload).encode("utf-8"), status=status, url=url, headers=headers)


def _html_result(html: str, status: int = 200, url: str = "https://example.invalid/x", headers=None) -> FetchResult:
    """FetchResult sintético com corpo HTML."""
    return _result(html.encode("utf-8"), status=status, url=url, headers=headers)


def _fake_fetcher_factory(routes: dict[str, FetchResult]):
    """Fake de FETCH que responde por substring da URL."""

    def fake(url: str, **kwargs):
        for needle, response in routes.items():
            if needle in url:
                return response
        return _json_result({}, status=404, url=url)

    return fake


class _FetchSwapTestCase(unittest.TestCase):
    """Troca o FETCH do módulo por um stub e restaura no fim."""

    def setUp(self):
        self._original_fetch = infra.FETCH

    def tearDown(self):
        infra.FETCH = self._original_fetch

    def use_fake(self, routes: dict[str, FetchResult]):
        infra.FETCH = _fake_fetcher_factory(routes)


class RapidDNSTests(_FetchSwapTestCase):
    def test_subdomains_sucesso(self):
        html = (
            "<table><tr><th>Subdomain</th></tr>"
            "<tr><td>www.example.com</td></tr>"
            "<tr><td>api.example.com</td></tr>"
            "<tr><td>outro.org</td></tr></table>"
        )
        self.use_fake({"rapiddns.io/subdomain": _html_result(html)})
        out = infra.rapiddns_subdomains("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "rapiddns")
        self.assertEqual(out["subdomains"], ["www.example.com", "api.example.com"])

    def test_subdomains_sem_tabela(self):
        self.use_fake({"rapiddns.io/subdomain": _html_result("<html><body>vazio</body></html>")})
        out = infra.rapiddns_subdomains("example.com")
        self.assertFalse(out["ok"])
        self.assertIn("error", out)

    def test_dns_records_sucesso(self):
        html = (
            "<table><tr><td>A</td><td>93.184.216.34</td></tr>"
            "<tr><td>MX</td><td>mail.example.com</td></tr>"
            "<tr><td>lixo</td><td>ignorado</td></tr></table>"
        )
        self.use_fake({"rapiddns.io/s/": _html_result(html)})
        out = infra.rapiddns_dns_records("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(
            out["records"],
            [{"type": "A", "value": "93.184.216.34"}, {"type": "MX", "value": "mail.example.com"}],
        )

    def test_rate_limit_429(self):
        self.use_fake(
            {
                "rapiddns.io": _html_result(
                    "limite", status=429, headers={"retry-after": "120"}
                )
            }
        )
        out = infra.rapiddns_subdomains("example.com")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 120)
        self.assertEqual(out["status"], 429)

    def test_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            infra.rapiddns_subdomains("não-é-domínio")


class DNSDumpsterTests(_FetchSwapTestCase):
    def test_lookup_sucesso(self):
        home = (
            '<form><input type="hidden" name="csrfmiddlewaretoken" value="tok123">'
            "</form>"
        )
        results = (
            "<table><tr><td>www.example.com</td><td>93.184.216.34</td></tr>"
            "<tr><td>mail.example.com</td><td>93.184.216.35</td></tr></table>"
        )
        calls = {"count": 0}

        def fake(url: str, **kwargs):
            calls["count"] += 1
            if kwargs.get("method") == "POST":
                return _html_result(results)
            return _html_result(home, headers={"Set-Cookie": "csrftoken=abc; Path=/"})

        infra.FETCH = fake
        out = infra.dnsdumpster_lookup("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "dnsdumpster")
        self.assertEqual(
            out["records"],
            [
                {"host": "www.example.com", "ip": "93.184.216.34"},
                {"host": "mail.example.com", "ip": "93.184.216.35"},
            ],
        )
        self.assertEqual(calls["count"], 2)

    def test_sem_token_csrf(self):
        self.use_fake({"dnsdumpster.com": _html_result("<html>sem form</html>")})
        out = infra.dnsdumpster_lookup("example.com")
        self.assertFalse(out["ok"])
        self.assertIn("CSRF", out["error"])

    def test_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            infra.dnsdumpster_lookup("")


class ViewDNSTests(_FetchSwapTestCase):
    def test_whois_sucesso(self):
        html = "<html><body><pre>Domain Name: EXAMPLE.COM\nRegistrar: ACME</pre></body></html>"
        self.use_fake({"viewdns.info/whois": _html_result(html)})
        out = infra.viewdns_whois("example.com")
        self.assertTrue(out["ok"])
        self.assertIn("EXAMPLE.COM", out["whois"])

    def test_whois_sem_pre(self):
        self.use_fake({"viewdns.info/whois": _html_result("<html><body>nada</body></html>")})
        out = infra.viewdns_whois("example.com")
        self.assertFalse(out["ok"])

    def test_dns_records_sucesso(self):
        html = (
            "<table><tr><td>A</td><td>93.184.216.34</td></tr>"
            "<tr><td>NS</td><td>ns1.example.com</td></tr></table>"
        )
        self.use_fake({"viewdns.info/dnsrecord": _html_result(html)})
        out = infra.viewdns_dns_records("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["records"][0], {"type": "A", "value": "93.184.216.34"})

    def test_reverse_ip_sucesso(self):
        html = (
            "<table><tr><td>www.example.com</td></tr>"
            "<tr><td>blog.example.com</td></tr></table>"
        )
        self.use_fake({"viewdns.info/reverseip": _html_result(html)})
        out = infra.viewdns_reverse_ip("93.184.216.34")
        self.assertTrue(out["ok"])
        self.assertEqual(out["domains"], ["www.example.com", "blog.example.com"])

    def test_ip_history_sucesso(self):
        html = (
            "<table><tr><td>93.184.216.34</td><td>US</td><td>Edgecast</td>"
            "<td>2026-01-01</td></tr></table>"
        )
        self.use_fake({"viewdns.info/iphistory": _html_result(html)})
        out = infra.viewdns_ip_history("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["history"][0]["ip"], "93.184.216.34")
        self.assertEqual(out["history"][0]["owner"], "Edgecast")

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            infra.viewdns_reverse_ip("999.1.1.1")


class RobtexTests(_FetchSwapTestCase):
    def test_pdns_forward_sucesso(self):
        lines = (
            '{"rrname": "www.example.com", "rrtype": "A", "rrdata": "93.184.216.34", '
            '"time_first": 1700000000, "time_last": 1700000100}\n'
            "linha inválida que deve ser ignorada\n"
            '{"rrname": "mail.example.com", "rrtype": "MX", "rrdata": "10 mail.example.com"}'
        )
        self.use_fake({"freeapi.robtex.com/pdns/forward": _result(lines.encode("utf-8"))})
        out = infra.robtex_pdns_forward("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["records"]), 2)
        self.assertEqual(out["records"][0]["name"], "www.example.com")
        self.assertEqual(out["records"][0]["data"], "93.184.216.34")

    def test_pdns_reverse_sucesso(self):
        lines = '{"rrname": "www.example.com", "rrtype": "A", "rrdata": "93.184.216.34"}'
        self.use_fake({"freeapi.robtex.com/pdns/reverse": _result(lines.encode("utf-8"))})
        out = infra.robtex_pdns_reverse("93.184.216.34")
        self.assertTrue(out["ok"])
        self.assertEqual(out["records"][0]["name"], "www.example.com")

    def test_ip_query_sucesso(self):
        payload = {"as": 15169, "asname": "GOOGLE", "country": "US", "city": "Mountain View"}
        self.use_fake({"freeapi.robtex.com/ipquery": _json_result(payload)})
        out = infra.robtex_ip_query("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["asn"], 15169)
        self.assertEqual(out["as_name"], "GOOGLE")

    def test_erro_http_500(self):
        self.use_fake({"freeapi.robtex.com": _json_result({}, status=500)})
        out = infra.robtex_ip_query("8.8.8.8")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 500)


class SecurityTrailsTests(_FetchSwapTestCase):
    def test_subdomains_sucesso(self):
        payload = {"subdomains": ["www", "api", "mail"]}
        with mock.patch.dict(os.environ, {"SECURITYTRAILS_API_KEY": "chave-teste"}):
            self.use_fake({"api.securitytrails.com": _json_result(payload)})
            out = infra.securitytrails_subdomains("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(
            out["subdomains"],
            ["www.example.com", "api.example.com", "mail.example.com"],
        )

    def test_dns_history_sucesso(self):
        payload = {
            "records": [
                {
                    "type": "a",
                    "values": [{"ip": "93.184.216.34"}],
                    "first_seen": "2020-01-01",
                    "last_seen": "2026-01-01",
                }
            ]
        }
        with mock.patch.dict(os.environ, {"SECURITYTRAILS_API_KEY": "chave-teste"}):
            self.use_fake({"api.securitytrails.com": _json_result(payload)})
            out = infra.securitytrails_dns_history("example.com", "a")
        self.assertTrue(out["ok"])
        self.assertEqual(out["records"][0]["type"], "a")
        self.assertEqual(out["records"][0]["values"], [{"ip": "93.184.216.34"}])

    def test_whois_sucesso(self):
        payload = {"registrarName": "ACME", "createdDate": "1995-08-14", "expiresDate": "2027-08-13"}
        with mock.patch.dict(os.environ, {"SECURITYTRAILS_API_KEY": "chave-teste"}):
            self.use_fake({"api.securitytrails.com": _json_result(payload)})
            out = infra.securitytrails_whois("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["registrar"], "ACME")

    def test_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = infra.securitytrails_subdomains("example.com")
        self.assertFalse(out["ok"])
        self.assertIn("SECURITYTRAILS_API_KEY", out["error"])

    def test_erro_403(self):
        with mock.patch.dict(os.environ, {"SECURITYTRAILS_API_KEY": "chave-teste"}):
            self.use_fake({"api.securitytrails.com": _json_result({}, status=403)})
            out = infra.securitytrails_subdomains("example.com")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 403)

    def test_tipo_registro_invalido(self):
        with self.assertRaises(ValidationError):
            infra.securitytrails_dns_history("example.com", "ZZZ")


class WhoisXMLTests(_FetchSwapTestCase):
    def test_whois_sucesso(self):
        payload = {
            "WhoisRecord": {
                "registrarName": "ACME",
                "createdDate": "1995-08-14",
                "expiresDate": "2027-08-13",
            }
        }
        with mock.patch.dict(os.environ, {"WHOISXML_API_KEY": "chave-teste"}):
            self.use_fake({"whoisxmlapi.com": _json_result(payload)})
            out = infra.whoisxml_whois("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["registrar"], "ACME")

    def test_dns_lookup_sucesso(self):
        payload = {"DNSData": {"dnsRecords": [{"dnsType": "A", "address": "93.184.216.34"}]}}
        with mock.patch.dict(os.environ, {"WHOISXML_API_KEY": "chave-teste"}):
            self.use_fake({"whoisxmlapi.com": _json_result(payload)})
            out = infra.whoisxml_dns_lookup("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["records"][0]["dnsType"], "A")

    def test_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = infra.whoisxml_whois("example.com")
        self.assertFalse(out["ok"])
        self.assertIn("WHOISXML_API_KEY", out["error"])


class DNSlyticsTests(_FetchSwapTestCase):
    def test_whois_sucesso(self):
        payload = {"domain": "example.com", "registrar": "ACME"}
        with mock.patch.dict(os.environ, {"DNSLYTICS_API_KEY": "chave-teste"}):
            self.use_fake({"api.dnslytics.com": _json_result(payload)})
            out = infra.dnslytics_whois("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["data"], payload)

    def test_dns_sucesso(self):
        payload = {"records": [{"type": "A", "value": "93.184.216.34"}]}
        with mock.patch.dict(os.environ, {"DNSLYTICS_API_KEY": "chave-teste"}):
            self.use_fake({"api.dnslytics.com": _json_result(payload)})
            out = infra.dnslytics_dns("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["data"], payload)

    def test_json_invalido(self):
        with mock.patch.dict(os.environ, {"DNSLYTICS_API_KEY": "chave-teste"}):
            self.use_fake({"api.dnslytics.com": _result(b"{json quebrado")})
            out = infra.dnslytics_whois("example.com")
        self.assertFalse(out["ok"])
        self.assertIn("JSON inválido", out["error"])


class AnubisDBTests(_FetchSwapTestCase):
    def test_subdomains_sucesso(self):
        payload = {"subdomains": ["www.example.com", "api.example.com"]}
        self.use_fake({"jonlu.ca/anubisdb": _json_result(payload)})
        out = infra.anubisdb_subdomains("example.com")
        self.assertTrue(out["ok"])
        self.assertEqual(out["subdomains"], ["www.example.com", "api.example.com"])

    def test_rate_limit_com_retry_after(self):
        self.use_fake(
            {"jonlu.ca": _json_result({}, status=429, headers={"Retry-After": "30"})}
        )
        out = infra.anubisdb_subdomains("example.com")
        self.assertFalse(out["ok"])
        self.assertTrue(out["rate_limited"])
        self.assertEqual(out["retry_after"], 30)


class ChaosTests(unittest.TestCase):
    def test_dataset_url_sem_dominio(self):
        out = infra.chaos_dataset_url()
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "chaos")
        self.assertIn("chaos-data.projectdiscovery.io", out["dataset_url"])

    def test_dataset_url_com_dominio(self):
        out = infra.chaos_dataset_url("example.com")
        self.assertTrue(out["ok"])
        self.assertTrue(out["domain_dataset_url"].endswith("/example.com.json"))

    def test_from_file_json_lista(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(["www.example.com", "api.example.com", "outro.org"], handle)
            path = handle.name
        try:
            out = infra.chaos_subdomains_from_file(path, "example.com")
        finally:
            os.unlink(path)
        self.assertTrue(out["ok"])
        self.assertEqual(out["subdomains"], ["www.example.com", "api.example.com"])

    def test_from_file_texto_linhas(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("www.example.com\napi.example.com\n")
            path = handle.name
        try:
            out = infra.chaos_subdomains_from_file(path)
        finally:
            os.unlink(path)
        self.assertTrue(out["ok"])
        self.assertEqual(out["subdomains"], ["www.example.com", "api.example.com"])

    def test_arquivo_inexistente(self):
        with self.assertRaises(ValidationError):
            infra.chaos_subdomains_from_file("/tmp/nao-existe-chaos-12345.json")

    def test_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            infra.chaos_dataset_url("sem-ponto")


class ShodanInternetDBTests(_FetchSwapTestCase):
    def test_sucesso(self):
        payload = {
            "ip": "8.8.8.8",
            "ports": [53, 443],
            "hostnames": ["dns.google"],
            "cpes": ["cpe:/a:google:dns"],
            "tags": ["dns"],
            "vulns": ["CVE-2020-1234"],
        }
        self.use_fake({"internetdb.shodan.io": _json_result(payload)})
        out = infra.shodan_internetdb("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["ports"], [53, 443])
        self.assertEqual(out["vulns"], ["CVE-2020-1234"])

    def test_404_sem_dados(self):
        self.use_fake({"internetdb.shodan.io": _json_result({}, status=404)})
        out = infra.shodan_internetdb("192.0.2.1")
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], 404)

    def test_ip_invalido(self):
        with self.assertRaises(ValidationError):
            infra.shodan_internetdb("não-é-ip")


class GreyNoiseTests(_FetchSwapTestCase):
    def test_ruido_sucesso(self):
        payload = {
            "ip": "192.0.2.10",
            "noise": True,
            "riot": False,
            "classification": "benign",
            "name": "Scanner X",
            "last_seen": "2026-12-01",
            "link": "https://viz.greynoise.io/ip/192.0.2.10",
        }
        self.use_fake({"api.greynoise.io": _json_result(payload)})
        out = infra.greynoise_ip("192.0.2.10")
        self.assertTrue(out["ok"])
        self.assertTrue(out["noise"])
        self.assertEqual(out["classification"], "benign")

    def test_404_nao_observado(self):
        self.use_fake({"api.greynoise.io": _json_result({}, status=404)})
        out = infra.greynoise_ip("192.0.2.99")
        self.assertFalse(out["ok"])
        self.assertIn("não observado", out["error"])


class IPGeoTests(_FetchSwapTestCase):
    def test_ipinfo_lite_sucesso(self):
        payload = {
            "ip": "8.8.8.8",
            "asn": "AS15169",
            "as_name": "Google LLC",
            "as_domain": "google.com",
            "country_code": "US",
            "country": "United States",
            "continent_code": "NA",
            "continent": "North America",
        }
        self.use_fake({"ipinfo.io/lite": _json_result(payload)})
        out = infra.ipinfo_lite("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["country_code"], "US")
        self.assertEqual(out["asn"], "AS15169")

    def test_ipapi_co_sucesso(self):
        payload = {
            "ip": "8.8.8.8",
            "country_name": "United States",
            "country_code": "US",
            "region": "California",
            "city": "Mountain View",
            "latitude": 37.386,
            "longitude": -122.0838,
            "asn": "AS15169",
            "org": "Google LLC",
        }
        self.use_fake({"ipapi.co": _json_result(payload)})
        out = infra.ipapi_co("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["city"], "Mountain View")
        self.assertEqual(out["org"], "Google LLC")

    def test_ipapi_co_erro_no_payload(self):
        payload = {"error": True, "reason": "RateLimited"}
        self.use_fake({"ipapi.co": _json_result(payload)})
        out = infra.ipapi_co("8.8.8.8")
        self.assertFalse(out["ok"])
        self.assertIn("RateLimited", out["error"])

    def test_ip2location_io_sucesso(self):
        payload = {
            "country_code": "US",
            "country_name": "United States",
            "region_name": "California",
            "city_name": "Mountain View",
            "latitude": 37.386,
            "longitude": -122.0838,
            "zip_code": "94035",
            "time_zone": "-07:00",
            "asn": "15169",
            "as": "Google LLC",
            "isp": "Google LLC",
            "is_proxy": False,
        }
        with mock.patch.dict(os.environ, {"IP2LOCATION_API_KEY": "chave-teste"}):
            self.use_fake({"api.ip2location.io": _json_result(payload)})
            out = infra.ip2location_io("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["country_name"], "United States")
        self.assertFalse(out["is_proxy"])

    def test_ip2location_io_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = infra.ip2location_io("8.8.8.8")
        self.assertFalse(out["ok"])
        self.assertIn("IP2LOCATION_API_KEY", out["error"])

    def test_ipgeolocation_io_sucesso(self):
        payload = {
            "ip": "8.8.8.8",
            "country_code2": "US",
            "country_name": "United States",
            "city": "Mountain View",
            "latitude": "37.38600",
            "longitude": "-122.08380",
            "isp": "Google LLC",
            "asn": "AS15169",
            "organization": "Google LLC",
            "time_zone": {"name": "America/Los_Angeles"},
            "currency": {"code": "USD"},
        }
        with mock.patch.dict(os.environ, {"IPGEOLOCATION_API_KEY": "chave-teste"}):
            self.use_fake({"api.ipgeolocation.io": _json_result(payload)})
            out = infra.ipgeolocation_io("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["time_zone"], "America/Los_Angeles")
        self.assertEqual(out["currency"], "USD")

    def test_freeipapi_sucesso(self):
        payload = {
            "ipAddress": "8.8.8.8",
            "countryName": "United States",
            "countryCode": "US",
            "cityName": "Mountain View",
            "latitude": 37.386,
            "longitude": -122.0838,
            "asn": "AS15169",
            "asnOrganization": "Google LLC",
            "isProxy": False,
        }
        self.use_fake({"freeipapi.com": _json_result(payload)})
        out = infra.freeipapi("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["asn_organization"], "Google LLC")

    def test_ipwhois_sucesso(self):
        payload = {
            "success": True,
            "ip": "8.8.8.8",
            "country": "United States",
            "country_code": "US",
            "region": "California",
            "city": "Mountain View",
            "latitude": 37.386,
            "longitude": -122.0838,
            "asn": "AS15169",
            "org": "Google LLC",
            "isp": "Google LLC",
            "timezone": {"id": "America/Los_Angeles"},
        }
        self.use_fake({"ipwhois.io": _json_result(payload)})
        out = infra.ipwhois_io("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["timezone"], "America/Los_Angeles")

    def test_ipwhois_falha_no_payload(self):
        payload = {"success": False, "message": "invalid IP address"}
        self.use_fake({"ipwhois.io": _json_result(payload)})
        out = infra.ipwhois_io("8.8.8.8")
        self.assertFalse(out["ok"])
        self.assertIn("invalid IP", out["error"])

    def test_dbip_sucesso(self):
        payload = {
            "ipAddress": "8.8.8.8",
            "countryCode": "US",
            "countryName": "United States",
            "stateProv": "California",
            "city": "Mountain View",
        }
        self.use_fake({"api.db-ip.com": _json_result(payload)})
        out = infra.dbip_geo("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["country_code"], "US")
        self.assertEqual(out["city"], "Mountain View")

    def test_rate_limit_registrado_no_retorno(self):
        payload = {"countryCode": "US", "countryName": "United States"}
        headers = {"x-ratelimit-remaining": "499", "x-ratelimit-reset": "1700000000"}
        self.use_fake({"api.db-ip.com": _json_result(payload, headers=headers)})
        out = infra.dbip_geo("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["rate_limit"]["remaining"], 499)
        self.assertEqual(out["rate_limit"]["reset"], "1700000000")


class IPQualityScoreTests(_FetchSwapTestCase):
    def test_ip_sucesso(self):
        payload = {
            "success": True,
            "fraud_score": 12,
            "proxy": False,
            "vpn": False,
            "tor": False,
            "active_vpn": False,
            "bot_status": False,
            "is_crawler": False,
            "recent_abuse": False,
            "mobile": False,
            "country_code": "US",
            "region": "California",
            "city": "Mountain View",
            "ISP": "Google LLC",
            "ASN": "AS15169",
            "organization": "Google LLC",
        }
        with mock.patch.dict(os.environ, {"IPQUALITYSCORE_API_KEY": "chave-teste"}):
            self.use_fake({"ipqualityscore.com": _json_result(payload)})
            out = infra.ipqualityscore_ip("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["fraud_score"], 12)
        self.assertFalse(out["proxy"])

    def test_email_sucesso(self):
        payload = {
            "success": True,
            "valid": True,
            "disposable": False,
            "fraud_score": 5,
            "recent_abuse": False,
            "smtp_score": 1,
            "overall_score": 0,
            "dns_valid": True,
        }
        with mock.patch.dict(os.environ, {"IPQUALITYSCORE_API_KEY": "chave-teste"}):
            self.use_fake({"ipqualityscore.com": _json_result(payload)})
            out = infra.ipqualityscore_email("alguem@example.com")
        self.assertTrue(out["ok"])
        self.assertTrue(out["valid"])
        self.assertFalse(out["disposable"])

    def test_email_invalido(self):
        with self.assertRaises(ValidationError):
            infra.ipqualityscore_email("não-é-email")

    def test_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = infra.ipqualityscore_ip("8.8.8.8")
        self.assertFalse(out["ok"])
        self.assertIn("IPQUALITYSCORE_API_KEY", out["error"])


class BGPViewTests(_FetchSwapTestCase):
    def test_ip_sucesso(self):
        payload = {
            "status": "ok",
            "status_message": "Query was successful",
            "data": {
                "prefixes": [{"prefix": "8.8.8.0/24", "ip": "8.8.8.8", "cidr": 24}],
                "rir_allocation": {"rir_name": "ARIN"},
                "ptr_record": "dns.google",
                "rir_name": "ARIN",
            },
        }
        self.use_fake({"api.bgpview.io/ip": _json_result(payload)})
        out = infra.bgpview_ip("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["prefixes"][0]["prefix"], "8.8.8.0/24")
        self.assertEqual(out["ptr_record"], "dns.google")

    def test_asn_sucesso(self):
        payload = {
            "status": "ok",
            "status_message": "Query was successful",
            "data": {
                "asn": 15169,
                "name": "GOOGLE",
                "description": "Google LLC",
                "rir_name": "ARIN",
                "prefixes": [{"prefix": "8.8.8.0/24"}],
                "peers": [],
                "upstreams": [],
                "downstreams": [],
            },
        }
        self.use_fake({"api.bgpview.io/asn": _json_result(payload)})
        out = infra.bgpview_asn("AS15169")
        self.assertTrue(out["ok"])
        self.assertEqual(out["asn"], 15169)
        self.assertEqual(out["name"], "GOOGLE")

    def test_prefix_sucesso(self):
        payload = {
            "status": "ok",
            "status_message": "Query was successful",
            "data": {"prefix": "8.8.8.0/24", "rir_name": "ARIN", "asns": [{"asn": 15169}]},
        }
        self.use_fake({"api.bgpview.io/prefix": _json_result(payload)})
        out = infra.bgpview_prefix("8.8.8.0/24")
        self.assertTrue(out["ok"])
        self.assertEqual(out["asns"], [{"asn": 15169}])

    def test_status_erro(self):
        payload = {"status": "error", "status_message": "Prefix not found"}
        self.use_fake({"api.bgpview.io": _json_result(payload)})
        out = infra.bgpview_ip("192.0.2.1")
        self.assertFalse(out["ok"])
        self.assertIn("Prefix not found", out["error"])

    def test_asn_invalido(self):
        with self.assertRaises(ValidationError):
            infra.bgpview_asn("ASXX")

    def test_prefix_invalido(self):
        with self.assertRaises(ValidationError):
            infra.bgpview_prefix("não-é-prefixo")


class FindIPTests(_FetchSwapTestCase):
    def test_sucesso(self):
        payload = {
            "ip_address": "8.8.8.8",
            "country": "United States",
            "country_code": "US",
            "city": "Mountain View",
            "latitude": 37.386,
            "longitude": -122.0838,
            "postal_code": "94035",
            "time_zone": "America/Los_Angeles",
            "isp": "Google LLC",
            "organization": "Google LLC",
            "asn": "AS15169",
            "connection_type": "Corporate",
        }
        with mock.patch.dict(os.environ, {"FINDIP_API_KEY": "chave-teste"}):
            self.use_fake({"api.findip.net": _json_result(payload)})
            out = infra.findip("8.8.8.8")
        self.assertTrue(out["ok"])
        self.assertEqual(out["connection_type"], "Corporate")
        self.assertEqual(out["asn"], "AS15169")

    def test_chave_ausente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = infra.findip("8.8.8.8")
        self.assertFalse(out["ok"])
        self.assertIn("FINDIP_API_KEY", out["error"])


class LocalDBTests(unittest.TestCase):
    def test_ip2location_lite_sucesso(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["16777216", "16777471", "US", "United States"])
            writer.writerow(["134744064", "134744319", "US", "United States"])
            path = handle.name
        try:
            out = infra.ip2location_lite_lookup("8.8.8.8", path)
        finally:
            os.unlink(path)
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["country_code"], "US")
        self.assertEqual(out["country_name"], "United States")

    def test_ip2location_lite_ip_pontuado(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["8.8.8.0", "8.8.8.255", "US", "United States"])
            path = handle.name
        try:
            out = infra.ip2location_lite_lookup("8.8.8.8", path)
        finally:
            os.unlink(path)
        self.assertTrue(out["found"])
        self.assertEqual(out["country_code"], "US")

    def test_ip2location_lite_nao_encontrado(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["16777216", "16777471", "US", "United States"])
            path = handle.name
        try:
            out = infra.ip2location_lite_lookup("8.8.8.8", path)
        finally:
            os.unlink(path)
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])
        self.assertIsNone(out["country_code"])

    def test_ip2location_lite_arquivo_inexistente(self):
        with self.assertRaises(ValidationError):
            infra.ip2location_lite_lookup("8.8.8.8", "/tmp/nao-existe-lite-12345.csv")

    def test_ip2location_lite_ipv6_rejeitado(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as handle:
            handle.write("16777216,16777471,US,United States\n")
            path = handle.name
        try:
            with self.assertRaises(ValidationError):
                infra.ip2location_lite_lookup("2001:db8::1", path)
        finally:
            os.unlink(path)

    def test_maxmind_geolite2_sucesso(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as blocks:
            writer = csv.writer(blocks)
            writer.writerow(["network", "geoname_id"])
            writer.writerow(["8.8.8.0/24", "6252001"])
            writer.writerow(["8.8.0.0/16", "6252001"])
            blocks_path = blocks.name
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as locs:
            writer = csv.writer(locs)
            writer.writerow(["geoname_id", "locale_code", "continent_code", "country_iso_code", "country_name"])
            writer.writerow(["6252001", "en", "NA", "US", "United States"])
            locs_path = locs.name
        try:
            out = infra.maxmind_geolite2_lookup("8.8.8.8", blocks_path, locs_path)
        finally:
            os.unlink(blocks_path)
            os.unlink(locs_path)
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["network"], "8.8.8.0/24")  # mais específico vence
        self.assertEqual(out["country_code"], "US")
        self.assertEqual(out["country_name"], "United States")

    def test_maxmind_geolite2_sem_localidades(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as blocks:
            writer = csv.writer(blocks)
            writer.writerow(["network", "geoname_id"])
            writer.writerow(["2001:db8::/32", "123"])
            blocks_path = blocks.name
        try:
            out = infra.maxmind_geolite2_lookup("2001:db8::1", blocks_path)
        finally:
            os.unlink(blocks_path)
        self.assertTrue(out["found"])
        self.assertEqual(out["network"], "2001:db8::/32")
        self.assertIsNone(out["country_code"])

    def test_maxmind_geolite2_nao_encontrado(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as blocks:
            writer = csv.writer(blocks)
            writer.writerow(["network", "geoname_id"])
            writer.writerow(["10.0.0.0/8", "1"])
            blocks_path = blocks.name
        try:
            out = infra.maxmind_geolite2_lookup("8.8.8.8", blocks_path)
        finally:
            os.unlink(blocks_path)
        self.assertTrue(out["ok"])
        self.assertFalse(out["found"])

    def test_maxmind_geolite2_arquivo_inexistente(self):
        with self.assertRaises(ValidationError):
            infra.maxmind_geolite2_lookup("8.8.8.8", "/tmp/nao-existe-geolite2-12345.csv")


class SourcesCatalogTests(unittest.TestCase):
    def test_todas_funcoes_publicas_no_catalogo(self):
        catalogadas = set()
        for entry in infra.SOURCES.values():
            self.assertIn("name", entry)
            self.assertIn("url", entry)
            self.assertIn("needs_key", entry)
            self.assertIn("free_tier", entry)
            self.assertIn("functions", entry)
            catalogadas.update(entry["functions"])
        publicas = {name for name in infra.__all__ if name != "FETCH"}
        self.assertEqual(publicas, catalogadas)

    def test_funcoes_do_catalogo_existem(self):
        for entry in infra.SOURCES.values():
            for name in entry["functions"]:
                self.assertTrue(callable(getattr(infra, name, None)), name)


if __name__ == "__main__":
    unittest.main()
