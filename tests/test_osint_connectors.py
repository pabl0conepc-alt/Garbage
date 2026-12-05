"""OSINT Investigation connectors: DNS hygiene, RPKI and institutional pages,
all against stubbed transports (no network)."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from garbage_intel import db, intel
from garbage_intel.intel import ConnectorContext, _run_one, connectors
from garbage_intel.modules import intel_connectors, intel_open_connectors
from garbage_intel.modules import intel_target_connectors as target
from garbage_intel.net import FetchResult, NetworkError

BY_ID = {connector.connector_id: connector for connector in connectors()}
TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "SOA": 6}


def result(url, status, body, headers=None):
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def doh(records, nxdomain=(), wildcard=False):
    def fetch(url, **options):
        query = parse_qs(urlsplit(url).query)
        name, kind = query["name"][0], query["type"][0]
        answers = [{"name": name, "type": TYPES[kind], "data": data} for data in records.get((name, kind), [])]
        if wildcard and name.startswith("gbg-") and kind == "A":
            answers = [{"name": name, "type": 1, "data": "198.51.100.10"}]
        status = 3 if name in nxdomain else 0
        return result(url, 200, json.dumps({"Status": status, "Answer": answers}).encode())

    return fetch


def by_type(findings):
    found = {}
    for item in findings:
        found.setdefault(item.result_type, []).append(item)
    return found


class DnsHygieneTests(unittest.TestCase):
    def run_hygiene(self, fetch, value="example.com", kind="domain"):
        with patch.object(intel_connectors, "FETCH", fetch):
            return _run_one(BY_ID["dns-hygiene"], ConnectorContext("", kind, value, None))

    def test_soa_no_wildcard_and_dangling_cname(self):
        records = {
            ("example.com", "SOA"): ["ns1.example.net. hostmaster.example.com. 2026120301 7200 3600 1209600 300"],
            ("www.example.com", "CNAME"): ["old-site.herokuapp.com."],
        }
        status, findings, error, _ = self.run_hygiene(doh(records, nxdomain={"old-site.herokuapp.com"}))
        self.assertEqual(status, "ok", error)
        found = by_type(findings)
        self.assertEqual(found["dns-soa"][0].data["primary_ns"], "ns1.example.net")
        self.assertEqual(found["dns-soa"][0].data["serial"], "2026120301")
        self.assertEqual(found["dns-wildcard"][0].value, "não")
        dangling = found["dangling-cname"][0]
        self.assertEqual(dangling.value, "www.example.com")
        self.assertEqual(dangling.data["service"], "herokuapp.com")
        self.assertEqual(dangling.data["risk"], "possible")
        self.assertEqual(found["dns-cname"][0].data["target_status"], "NXDOMAIN")

    def test_wildcard_and_healthy_cname(self):
        records = {("www.example.com", "CNAME"): ["cdn.example.net."], ("cdn.example.net", "A"): ["203.0.113.5"]}
        status, findings, error, _ = self.run_hygiene(doh(records, wildcard=True))
        found = by_type(findings)
        self.assertEqual(found["dns-wildcard"][0].value, "sim")
        self.assertNotIn("dangling-cname", found)
        self.assertEqual(found["dns-soa"][0].value, "sem SOA próprio")

    def test_resolver_failure_is_an_error_not_empty(self):
        def fetch(url, **options):
            raise NetworkError("timed out")

        status, findings, error, _ = self.run_hygiene(fetch)
        self.assertIn(status, ("error", "timeout"))
        self.assertEqual(findings, [])


class RpkiTests(unittest.TestCase):
    def ripestat(self, overview, validation, status=200):
        calls = []

        def fetch(url, **options):
            calls.append(url)
            if "prefix-overview" in url:
                return result(url, status, json.dumps({"data": overview}).encode())
            return result(url, status, json.dumps({"data": validation}).encode())

        return fetch, calls

    def test_valid_origin(self):
        fetch, calls = self.ripestat(
            {"resource": "8.8.8.0/24", "asns": [{"asn": 15169, "holder": "GOOGLE"}]},
            {"status": "valid", "validating_roas": [{"origin": "15169", "prefix": "8.8.8.0/24", "max_length": 24, "validity": "valid"}], "validator": "routinator"},
        )
        with patch.object(intel_open_connectors, "FETCH", fetch):
            status, findings, error, _ = _run_one(BY_ID["rpki"], ConnectorContext("", "ipv4", "8.8.8.8", None))
        self.assertEqual(status, "ok", error)
        self.assertEqual(findings[0].data["status"], "valid")
        self.assertEqual(findings[0].data["asn"], "AS15169")
        self.assertIn("prefix=8.8.8.0%2F24", calls[1])

    def test_not_announced_and_rate_limit(self):
        fetch, _ = self.ripestat({"resource": "", "asns": []}, {})
        with patch.object(intel_open_connectors, "FETCH", fetch):
            status, findings, _, _ = _run_one(BY_ID["rpki"], ConnectorContext("", "ipv4", "192.0.2.1", None))
        self.assertEqual(findings[0].value, "sem anúncio")
        fetch, _ = self.ripestat({}, {}, status=429)
        with patch.object(intel_open_connectors, "FETCH", fetch):
            status, findings, error, _ = _run_one(BY_ID["rpki"], ConnectorContext("", "ipv4", "8.8.8.8", None))
        self.assertIn(status, ("error", "rate-limited"))
        self.assertIn("429", error)

    def test_invalid_json(self):
        def fetch(url, **options):
            return result(url, 200, b"<html>busy</html>")

        with patch.object(intel_open_connectors, "FETCH", fetch):
            status, findings, error, _ = _run_one(BY_ID["rpki"], ConnectorContext("", "ipv4", "8.8.8.8", None))
        self.assertEqual(status, "error")
        self.assertEqual(findings, [])


HOME = """<html><body>
<a href="/fale-conosco">Fale conosco</a> <a href="/sobre">Sobre nós</a> <a href="/privacidade">Política de privacidade</a>
<a href="https://www.linkedin.com/company/empresa-exemplo/">LinkedIn</a>
<a href="https://www.linkedin.com/in/fulano-de-tal">CEO</a>
<a href="https://www.instagram.com/empresaexemplo/">Instagram</a>
<a href="https://www.facebook.com/sharer/sharer.php?u=x">compartilhar</a>
<a href="mailto:contato@empresa.example">contato@empresa.example</a>
<a href="tel:+551134567890">(11) 3456-7890</a>
<p>SAC 0800 123 4567 · <script>var x = "segredo@empresa.example";</script></p>
<a href="https://other.example/contato">parceiro</a>
</body></html>""".encode()
CONTACT = b"""<html><body><p>Escreva para privacidade@empresa.example ou joao@gmail.com.</p>
<a href="/fale-conosco#form">aqui</a></body></html>"""


class OrgPagesTests(unittest.TestCase):
    def test_contacts_target_flag(self):
        connector = BY_ID["org-pages"]
        self.assertTrue(connector.network and connector.contacts_target)

    def test_pages_profiles_and_contacts(self):
        routes = {
            "https://empresa.example/": (200, HOME),
            "https://empresa.example/fale-conosco": (200, CONTACT),
            "https://empresa.example/privacidade": (200, b"<html><body>LGPD</body></html>"),
        }
        calls = []

        def fetch(url, **options):
            calls.append(url)
            status, body = routes.get(url, (404, b""))
            return result(url, status, body, {"content-type": "text/html; charset=utf-8"})

        with patch.object(target, "FETCH", fetch):
            status, findings, error, _ = _run_one(BY_ID["org-pages"], ConnectorContext("", "domain", "empresa.example", None))
        self.assertEqual(status, "ok", error)
        found = by_type(findings)
        pages = {item.data["kind"]: item.value for item in found["institutional-page"]}
        self.assertEqual(pages["contact"], "https://empresa.example/fale-conosco")
        self.assertEqual(pages["about"], "https://empresa.example/sobre")
        self.assertEqual(pages["privacy"], "https://empresa.example/privacidade")
        profiles = {item.data["platform"]: item.value for item in found["official-profile"]}
        self.assertEqual(profiles, {
            "linkedin": "https://www.linkedin.com/company/empresa-exemplo",
            "instagram": "https://www.instagram.com/empresaexemplo",
        })
        self.assertEqual(found["official-profile"][0].data["verification"], "confirmado por link no site oficial")
        emails = {item.value for item in found["published-email"]}
        self.assertIn("contato@empresa.example", emails)
        self.assertIn("privacidade@empresa.example", emails)
        self.assertNotIn("segredo@empresa.example", emails, "script contents are not page text")
        phones = {item.value for item in found["published-phone"]}
        self.assertIn("+551134567890", phones)
        self.assertIn("08001234567", phones)
        # Home + two linked pages on the same host; never a guessed path or another host.
        self.assertEqual(calls, ["https://empresa.example/", "https://empresa.example/fale-conosco", "https://empresa.example/privacidade"])
        self.assertEqual(found["org-pages-summary"][0].value, "3 página(s) lidas")

    def test_home_page_failure_is_an_error(self):
        def fetch(url, **options):
            return result(url, 503, b"", {"content-type": "text/html"})

        with patch.object(target, "FETCH", fetch):
            status, findings, error, _ = _run_one(BY_ID["org-pages"], ConnectorContext("", "domain", "empresa.example", None))
        self.assertEqual(status, "error")
        self.assertEqual(findings, [])


class AlphanumericCnpjRuntimeTests(unittest.TestCase):
    def test_numeric_sources_answer_unsupported(self):
        with tempfile.TemporaryDirectory() as folder:
            database = str(Path(folder) / "case.sqlite3")
            db.initialize(database)
            run = intel.run_query(database, value="12.ABC.345/01DE-35", wait=True)
            by_source = {item["connector_id"]: item for item in run["sources"]}
            self.assertEqual(by_source["brasilapi-cnpj"]["status"], "unsupported")
            self.assertIn("alphanumeric", by_source["brasilapi-cnpj"]["error"])
            self.assertEqual(by_source["br-documents"]["status"], "ok")
            values = {item["value"] for item in run["results"] if item["connector_id"] == "br-documents"}
            self.assertIn("alfanumérico", values)
            self.assertIn("12.ABC.345/01DE-35", values)


if __name__ == "__main__":
    unittest.main()


class EmailAndIpConnectorTests(unittest.TestCase):
    """Gravatar, HIBP (name and date only), reverse DNS and approximate geolocation."""

    def test_gravatar_existence_only(self):
        from garbage_intel.modules import osint_connectors

        seen = []

        def fetch(url, **options):
            seen.append(url)
            return result(url, 404, b"")

        with patch.object(osint_connectors, "GRAVATAR_FETCH", fetch):
            status, findings, error, _ = _run_one(BY_ID["gravatar"], ConnectorContext("", "email", "Test@Example.com", None))
        self.assertEqual(status, "ok", error)
        self.assertEqual([(item.result_type, item.value) for item in findings], [("gravatar", "não")])
        # The hash is of the normalised address; the address itself never leaves.
        self.assertIn(hashlib.sha256(b"test@example.com").hexdigest(), seen[0])
        self.assertNotIn("example.com", seen[0].split("/avatar/")[1])
        with patch.object(osint_connectors, "GRAVATAR_FETCH", lambda url, **options: result(url, 200, b"\x89PNG")):
            status, findings, _, _ = _run_one(BY_ID["gravatar"], ConnectorContext("", "email", "test@example.com", None))
        self.assertEqual(findings[0].value, "sim")
        with patch.object(osint_connectors, "GRAVATAR_FETCH", lambda url, **options: result(url, 429, b"")):
            status, _, _, _ = _run_one(BY_ID["gravatar"], ConnectorContext("", "email", "test@example.com", None))
        self.assertIn(status, {"rate-limited", "error"})

    def test_hibp_keeps_only_breach_name_and_date(self):
        body = json.dumps([{"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Passwords"],
                            "Description": "<a href='x'>leak</a>", "PwnCount": 152445165}]).encode()
        headers = []

        def fetch(url, **options):
            headers.append(options.get("headers") or {})
            return result(url, 200, body)

        with patch.object(intel_open_connectors, "FETCH", fetch):
            status, findings, error, _ = _run_one(BY_ID["hibp-breaches"], ConnectorContext("", "email", "test@example.com", None, api_key="k" * 32))
        self.assertEqual(status, "ok", error)
        self.assertEqual(findings[0].value, "Adobe")
        self.assertEqual(set(findings[0].data), {"breach_date", "meaning"})
        self.assertEqual(findings[0].data["breach_date"], "2013-10-04")
        self.assertEqual(headers[0].get("hibp-api-key"), "k" * 32)

    def test_hibp_without_key_reports_key_missing(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict("os.environ", {}, clear=False):
            import os

            for name in ("SNIPER_HIBP_API_KEY", "GARBAGE_HIBP_API_KEY"):
                os.environ.pop(name, None)
            database = str(Path(folder) / "c.sqlite3")
            db.initialize(database)
            run = intel.run_query(database, value="test@example.com", query_type="email", connector_ids=["hibp-breaches"], wait=True)
        self.assertEqual(run["sources"][0]["status"], "key-missing")

    def test_reverse_dns_and_geolocation_with_uncertainty(self):
        def ptr(url, **options):
            query = parse_qs(urlsplit(url).query)
            self.assertEqual(query["name"][0], "8.8.8.8.in-addr.arpa")
            return result(url, 200, json.dumps({"Status": 0, "Answer": [{"type": 12, "data": "dns.google."}]}).encode())

        with patch.object(intel_connectors, "FETCH", ptr):
            status, findings, error, _ = _run_one(BY_ID["reverse-dns"], ConnectorContext("", "ipv4", "8.8.8.8", None))
        self.assertEqual(status, "ok", error)
        self.assertEqual(findings[0].value, "dns.google")

        geo = {"data": {"located_resources": [{"locations": [{"country": "US", "city": "", "latitude": 37.751, "longitude": -97.822, "covered_percentage": 100}]}]}}
        with patch.object(intel_open_connectors, "FETCH", lambda url, **options: result(url, 200, json.dumps(geo).encode())):
            status, findings, error, _ = _run_one(BY_ID["ip-geo"], ConnectorContext("", "ipv4", "192.0.2.1", None))
        self.assertEqual(status, "ok", error)
        self.assertEqual(findings[0].data["accuracy"], "país")
        self.assertEqual(findings[0].data["radius_km"], 1000)
        self.assertIn("Não é o endereço", findings[0].data["meaning"])


class UnknownGeolocationTests(unittest.TestCase):
    def test_unknown_country_at_zero_is_not_a_location(self):
        geo = {"data": {"located_resources": [{"locations": [{"country": "?", "latitude": 0, "longitude": 0}]}]}}
        with patch.object(intel_open_connectors, "FETCH", lambda url, **options: result(url, 200, json.dumps(geo).encode())):
            status, findings, _, _ = _run_one(BY_ID["ip-geo"], ConnectorContext("", "ipv4", "192.0.2.1", None))
        self.assertEqual((status, findings), ("empty", []))
