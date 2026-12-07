"""Testes do grupo G4 (Domínios e DNS) — fixtures sintéticas, sem rede."""

import hashlib
import json
import unittest
from datetime import date
from urllib.parse import parse_qs, urlsplit

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_dns
from garbage_intel.net import FetchResult, NetworkError

TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "SOA": 6, "NS": 2, "MX": 15, "TXT": 16, "DS": 43, "DNSKEY": 48, "CAA": 257}


def result(url, status, body, headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def make_fetch(records=None, rdap=None, wayback=None, wildcard=False, nxdomain=(), rdap_status=200):
    """Fake FETCH: DoH por (nome, tipo), RDAP por domínio e CDX da Wayback."""
    records = records or {}
    rdap = rdap or {}

    def fetch(url, **options):
        host = urlsplit(url).hostname or ""
        if host == "cloudflare-dns.com":
            query = parse_qs(urlsplit(url).query)
            name, kind = query["name"][0], query["type"][0]
            answers = [
                {"name": name, "type": TYPES[kind], "TTL": 300, "data": data}
                for data in records.get((name, kind), [])
            ]
            if wildcard and name.startswith("gbg-") and kind in ("A", "AAAA"):
                answers = [{"name": name, "type": TYPES[kind], "TTL": 300, "data": "198.51.100.10"}]
            status = 3 if name in nxdomain else 0
            return result(url, 200, {"Status": status, "Answer": answers})
        if host == "rdap.org":
            domain = urlsplit(url).path.rsplit("/domain/", 1)[-1]
            if domain in rdap:
                return result(url, rdap_status, rdap[domain])
            return result(url, 404, b"{}")
        if host == "web.archive.org":
            if wayback is None:
                return result(url, 200, [])
            return result(url, 200, wayback)
        raise AssertionError(f"host inesperado no fake FETCH: {host}")

    return fetch


RDAP_EXAMPLE = {
    "objectClassName": "domain",
    "handle": "123-EXAMPLE",
    "ldhName": "example.com",
    "status": ["active"],
    "events": [
        {"eventAction": "registration", "eventDate": "2020-01-15T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2025-06-01T10:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-01-15T00:00:00Z"},
        {"eventAction": "last update of RDAP database", "eventDate": "2026-01-01T00:00:00Z"},
    ],
    "entities": [
        {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar, Inc."]]]},
        {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Team"], ["email", {}, "text", "abuse@example-registrar.test"]]]},
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Fulano de Tal"], ["email", {}, "text", "fulano@exemplo.test"]]]},
        {"roles": ["technical"], "vcardArray": ["vcard", [["fn", {}, "text", "Técnico Tal"]]]},
    ],
    "nameservers": [{"ldhName": "ns1.example.net"}, {"ldhName": "ns2.example.net"}],
}


class ParseSoaTests(unittest.TestCase):
    def test_string_com_serial_de_data(self):
        parsed = osint_dns.parse_soa("ns1.example.net. hostmaster.example.com. 2026120301 7200 3600 1209600 300")
        self.assertEqual(parsed["mname"], "ns1.example.net")
        self.assertEqual(parsed["rname"], "hostmaster.example.com")
        self.assertEqual(parsed["serial"], 2026120301)
        self.assertEqual(parsed["serial_date"], "2026-12-03")
        self.assertEqual(parsed["serial_format"], "date")
        self.assertEqual((parsed["refresh"], parsed["retry"], parsed["expire"], parsed["minimum"]), (7200, 3600, 1209600, 300))

    def test_serial_sequencial_sem_data(self):
        parsed = osint_dns.parse_soa("ns1.example.net. hostmaster.example.com. 42 7200 3600 1209600 300")
        self.assertEqual(parsed["serial_format"], "sequential")
        self.assertIsNone(parsed["serial_date"])

    def test_dict_com_chaves_alternativas(self):
        parsed = osint_dns.parse_soa({
            "primary_ns": "ns1.example.net", "responsible": "hostmaster.example.com",
            "serial": "2026010101", "refresh": 7200, "retry": 3600, "expire": 1209600, "minimum": 300,
        })
        self.assertEqual(parsed["serial_date"], "2026-01-01")

    def test_invalido_levanta_validation_error(self):
        for bad in ("", "ns1.example.net. hostmaster.example.com. 1 2", "ns1 x y z w v u", 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    osint_dns.parse_soa(bad)


class DnssecTests(unittest.TestCase):
    def test_cadeia_presente(self):
        fetch = make_fetch({
            ("example.com", "DS"): ["12345 8 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899"],
            ("example.com", "DNSKEY"): ["257 3 8 AwEAAaGVsbG8=", "256 3 8 AwEAAbXVuZG8="],
        })
        status = osint_dns.dnssec_chain_status("example.com", fetcher=fetch)
        self.assertTrue(status["chain_present"])
        self.assertEqual(status["ds"][0]["key_tag"], 12345)
        self.assertEqual(status["ds"][0]["digest_type"], 2)
        self.assertEqual([key["role"] for key in status["dnskey"]], ["KSK", "ZSK"])

    def test_sem_ds_cadeia_ausente(self):
        fetch = make_fetch({("example.com", "DNSKEY"): ["256 3 8 AwEAAbXVuZG8="]})
        status = osint_dns.dnssec_chain_status("example.com", fetcher=fetch)
        self.assertEqual(status["ds"], [])
        self.assertFalse(status["chain_present"])

    def test_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            osint_dns.dnssec_chain_status("não é domínio", fetcher=make_fetch())


class CnameTests(unittest.TestCase):
    def test_cadeia_completa(self):
        fetch = make_fetch({
            ("www.example.com", "CNAME"): ["cdn.example.net."],
            ("cdn.example.net", "CNAME"): ["edge.example.org."],
        })
        self.assertEqual(osint_dns.cname_chain("www.example.com", fetcher=fetch),
                         ["cdn.example.net", "edge.example.org"])

    def test_sem_cname(self):
        self.assertEqual(osint_dns.cname_chain("example.com", fetcher=make_fetch()), [])

    def test_laco_interrompe(self):
        fetch = make_fetch({
            ("a.example.com", "CNAME"): ["b.example.com."],
            ("b.example.com", "CNAME"): ["a.example.com."],
        })
        self.assertEqual(osint_dns.cname_chain("a.example.com", fetcher=fetch),
                         ["b.example.com", "a.example.com"])


class TxtClassifyTests(unittest.TestCase):
    def test_classificacoes(self):
        kinds = [item["kind"] for item in osint_dns.txt_classify([
            '"v=spf1 include:_spf.example.com ~all"',
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
            "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQK",
            "google-site-verification=abc123",
            "MS=ms12345678",
            "facebook-domain-verification=xyz",
            "algum texto livre",
        ])]
        self.assertEqual(kinds, ["spf", "dmarc", "dkim", "verification-google",
                                 "verification-microsoft", "verification-facebook", "other"])

    def test_lista_vazia_e_entrada_invalida(self):
        self.assertEqual(osint_dns.txt_classify([]), [])
        with self.assertRaises(ValidationError):
            osint_dns.txt_classify("v=spf1")
        with self.assertRaises(ValidationError):
            osint_dns.txt_classify([123])


class WildcardTests(unittest.TestCase):
    def test_wildcard_detectado(self):
        found = osint_dns.dns_wildcard_detect("example.com", fetcher=make_fetch(wildcard=True))
        self.assertTrue(found["wildcard"])
        self.assertEqual(found["addresses"], ["198.51.100.10"])
        self.assertTrue(found["probe"].startswith("gbg-"))
        self.assertTrue(found["probe"].endswith(".example.com"))
        self.assertEqual(found["evidence"]["addresses"], ["198.51.100.10"])

    def test_sem_wildcard(self):
        found = osint_dns.dns_wildcard_detect("example.com", fetcher=make_fetch())
        self.assertFalse(found["wildcard"])
        self.assertEqual(found["addresses"], [])


class NsGlueTests(unittest.TestCase):
    def test_glue_e_redes(self):
        fetch = make_fetch({
            ("example.com", "NS"): ["ns1.example.net.", "ns2.example.net.", "ns3.other.net."],
            ("ns1.example.net", "A"): ["192.0.2.10"],
            ("ns2.example.net", "A"): ["192.0.2.20"],
            ("ns2.example.net", "AAAA"): ["2001:db8::20"],
            ("ns3.other.net", "A"): ["198.51.100.30"],
        })
        analysis = osint_dns.ns_glue_analysis("example.com", fetcher=fetch)
        self.assertEqual(analysis["nameservers"], ["ns1.example.net", "ns2.example.net", "ns3.other.net"])
        self.assertEqual(analysis["glue"]["ns2.example.net"], ["192.0.2.20", "2001:db8::20"])
        self.assertEqual(analysis["networks"], ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/48"])
        self.assertEqual(analysis["glue_missing"], [])
        self.assertEqual(analysis["out_of_bailiwick"], ["ns1.example.net", "ns2.example.net", "ns3.other.net"])

    def test_ns_sem_glue(self):
        fetch = make_fetch({("example.com", "NS"): ["ns1.example.com."]})
        analysis = osint_dns.ns_glue_analysis("example.com", fetcher=fetch)
        self.assertEqual(analysis["glue_missing"], ["ns1.example.com"])
        self.assertEqual(analysis["in_bailiwick"], ["ns1.example.com"])
        self.assertEqual(analysis["networks"], [])


class RdapTests(unittest.TestCase):
    def test_idade_do_dominio(self):
        fetch = make_fetch(rdap={"example.com": RDAP_EXAMPLE})
        age = osint_dns.domain_age_from_rdap("example.com", fetcher=fetch)
        self.assertEqual(age["created"], "2020-01-15")
        self.assertEqual(age["updated"], "2025-06-01")
        self.assertEqual(age["expires"], "2027-01-15")
        self.assertEqual(age["age_days"], (date.today() - date(2020, 1, 15)).days)
        self.assertEqual(age["status"], ["active"])

    def test_dominio_sem_rdap(self):
        with self.assertRaises(ValidationError):
            osint_dns.domain_age_from_rdap("inexistente.example", fetcher=make_fetch())

    def test_registrar_descarta_dados_pessoais(self):
        fetch = make_fetch(rdap={"example.com": RDAP_EXAMPLE})
        profile = osint_dns.registrar_profile("example.com", fetcher=fetch)
        self.assertEqual(profile["registrar"], "Example Registrar, Inc.")
        self.assertEqual(profile["abuse_email"], "abuse@example-registrar.test")
        self.assertEqual(profile["handle"], "123-EXAMPLE")
        roles = [role for entity in profile["entities"] for role in entity["roles"]]
        self.assertNotIn("registrant", roles)
        self.assertNotIn("technical", roles)
        blob = json.dumps(profile)
        self.assertNotIn("Fulano de Tal", blob)
        self.assertNotIn("fulano@exemplo.test", blob)

    def test_erro_http_vira_network_error(self):
        def fetch(url, **options):
            raise NetworkError("timed out")

        with self.assertRaises(NetworkError):
            osint_dns.domain_age_from_rdap("example.com", fetcher=fetch)


class Ipv6Tests(unittest.TestCase):
    def test_aaaa_global_e_privado(self):
        fetch = make_fetch({
            ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946", "fd00::1", "não é ip"],
        })
        found = osint_dns.ipv6_analysis("example.com", fetcher=fetch)
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0]["address"], "2606:2800:220:1:248:1893:25c8:1946")
        self.assertEqual(found[0]["prefix"], "2606:2800:220:1::/64")
        self.assertEqual(found[0]["scope"], "global")
        self.assertTrue(found[0]["global"])
        self.assertEqual(found[1]["scope"], "private")
        self.assertEqual(found[1]["expanded"], "fd00:0000:0000:0000:0000:0000:0000:0001")

    def test_sem_aaaa(self):
        self.assertEqual(osint_dns.ipv6_analysis("example.com", fetcher=make_fetch()), [])


class WaybackTests(unittest.TestCase):
    def test_capturas_ordenadas(self):
        wayback = [
            ["timestamp", "original", "statuscode"],
            ["20240102000000", "http://example.com/b", "200"],
            ["20200101000000", "http://example.com/a", "404"],
        ]
        found = osint_dns.dns_history_wayback("example.com", fetcher=make_fetch(wayback=wayback))
        self.assertEqual(found, [
            {"url": "http://example.com/a", "timestamp": "20200101000000", "status": 404},
            {"url": "http://example.com/b", "timestamp": "20240102000000", "status": 200},
        ])

    def test_sem_capturas(self):
        self.assertEqual(osint_dns.dns_history_wayback("example.com", fetcher=make_fetch(wayback=[])), [])

    def test_limit_invalido(self):
        with self.assertRaises(ValidationError):
            osint_dns.dns_history_wayback("example.com", fetcher=make_fetch(), limit=0)


class ZoneApexTests(unittest.TestCase):
    def test_apice_consolidado(self):
        fetch = make_fetch({
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
            ("example.com", "NS"): ["ns1.example.net.", "ns2.example.net."],
            ("example.com", "SOA"): ["ns1.example.net. hostmaster.example.com. 2026010101 7200 3600 1209600 300"],
            ("example.com", "MX"): ["10 mail.example.com."],
            ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
        })
        apex = osint_dns.zone_apex_checks("example.com", fetcher=fetch)
        self.assertEqual(set(apex), {"A", "AAAA", "NS", "SOA", "MX", "CAA"})
        self.assertEqual(apex["A"], ["93.184.216.34"])
        self.assertEqual(apex["MX"], ["10 mail.example.com"])
        self.assertEqual(apex["CAA"], ['0 issue "letsencrypt.org"'])

    def test_apice_vazio(self):
        apex = osint_dns.zone_apex_checks("example.com", fetcher=make_fetch())
        self.assertEqual(apex, {"A": [], "AAAA": [], "NS": [], "SOA": [], "MX": [], "CAA": []})


class DomainValidationTests(unittest.TestCase):
    def test_rejeita_ip_e_vazio(self):
        for bad in ("", "  ", "192.0.2.1", "sem-ponto", "exa_mple.com"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    osint_dns.zone_apex_checks(bad, fetcher=make_fetch())

    def test_normaliza_maiusculas_e_ponto_final(self):
        apex = osint_dns.zone_apex_checks("EXAMPLE.COM.", fetcher=make_fetch({
            ("example.com", "A"): ["93.184.216.34"],
        }))
        self.assertEqual(apex["A"], ["93.184.216.34"])


if __name__ == "__main__":
    unittest.main()
