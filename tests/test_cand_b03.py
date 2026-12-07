"""Testes do lote B03 (DNS passivo e infra compartilhada) — fixtures sintéticas, sem rede."""

import hashlib
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_passive
from garbage_intel.net import FetchResult

TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "SOA": 6, "NS": 2, "MX": 15, "TXT": 16, "DS": 43, "DNSKEY": 48, "CAA": 257}


def result(url, status, body, headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def rec(domain, rtype, value, first, last, ttl=None, count=1):
    item = {"domain": domain, "type": rtype, "value": value, "first_seen": first, "last_seen": last}
    if ttl is not None:
        item["ttl"] = ttl
    if count != 1:
        item["count"] = count
    return item


RECORDS = [
    rec("example.com", "A", "93.184.216.34", "2024-01-01", "2024-06-01", ttl=300),
    rec("example.com", "A", "93.184.216.35", "2024-03-01", "2024-06-01", ttl=300),
    rec("example.com", "AAAA", "2606:2800:220:1:248:1893:25c8:1946", "2024-01-01", "2024-06-01", ttl=300),
    rec("www.example.com", "A", "93.184.216.34", "2024-01-01", "2024-06-01", ttl=300),
    rec("other.com", "A", "93.184.216.34", "2024-02-01", "2024-05-01", ttl=300),
    rec("example.com", "MX", "10 aspmx.l.google.com", "2024-01-01", "2024-06-01"),
    rec("example.com", "MX", "10 alt1.aspmx.l.google.com", "2024-02-01", "2024-06-01"),
    rec("example.com", "NS", "a.iana-servers.net", "2024-01-01", "2024-06-01"),
    rec("example.com", "NS", "b.iana-servers.net", "2024-01-01", "2024-06-01"),
    rec("example.com", "SOA", "ns.example.com hostmaster.example.com 2024010101 7200 3600 1209600 3600", "2024-01-01", "2024-06-01"),
    rec("alias.example.com", "CNAME", "example.com", "2024-02-01", "2024-06-01"),
    rec("*.example.com", "A", "93.184.216.34", "2024-05-01", "2024-06-01", ttl=300),
    rec("old.example.com", "A", "93.184.216.99", "2024-01-01", "2024-01-31", ttl=300),
    rec("dormant.example.org", "A", "192.0.2.10", "2024-01-01", "2024-01-31", ttl=300),
    rec("dormant.example.org", "A", "192.0.2.10", "2024-06-01", "2024-06-30", ttl=300),
    rec("old.example.com", "A", "93.184.216.100", "2024-02-01", "2024-05-01", ttl=300),
]

DGA_LABELS = [
    "xkqzwj9vbmtd", "zqplm7xkbnvc", "qwrtzplkjhgf", "bvcxzlkjhgfq",
    "mnbvcxzlkjhg", "plkjhgfdsaqw", "zxcvbnm12345", "qazwsxedcrfv",
    "tgbnhyujmiko", "rfvtgbyhnujm",
]

DGA_RECORDS = [
    rec(f"{label}.dga.test", "A", f"192.0.2.{index + 1}", "2024-05-01" if index < 5 else "2024-05-03", "2024-05-10", ttl=300)
    for index, label in enumerate(DGA_LABELS)
]

FLUX_RECORDS = [
    rec("flux.example.net", "A", f"198.51.100.{index + 1}", "2024-05-01", "2024-05-03", ttl=60)
    for index in range(20)
]

DOH = {
    ("example.com", "A"): [("93.184.216.34", 300)],
    ("example.com", "AAAA"): [("2606:2800:220:1:248:1893:25c8:1946", 300)],
    ("example.com", "NS"): [("a.iana-servers.net", 300), ("b.iana-servers.net", 300)],
    ("example.com", "MX"): [("10 aspmx.l.google.com", 300)],
    ("example.com", "SOA"): [("ns.example.com hostmaster.example.com 2024010101 7200 3600 1209600 3600", 300)],
    ("sibling.com", "A"): [("93.184.216.50", 300)],
    ("sibling.com", "AAAA"): [("2606:2800:220:1:248:1893:25c8:1946", 300)],
    ("sibling.com", "NS"): [("a.iana-servers.net", 300), ("b.iana-servers.net", 300)],
    ("sibling.com", "MX"): [("10 aspmx.l.google.com", 300)],
    ("sibling.com", "SOA"): [("ns.example.com hostmaster.example.com 2024010101 7200 3600 1209600 3600", 300)],
    ("other.com", "A"): [("192.0.2.55", 300)],
    ("other.com", "NS"): [("ns1.other.net", 300)],
    ("other.com", "MX"): [("10 mail.other.net", 300)],
    ("other.com", "SOA"): [("ns1.other.net hostmaster.other.net 2020010101 7200 3600 1209600 3600", 300)],
}

CRTSH = {
    "example.com": [
        {"id": 100, "name_value": "example.com\nwww.example.com", "not_before": "2024-02-01T00:00:00"},
        {"id": 101, "name_value": "example.com", "not_before": "2024-03-01T00:00:00"},
    ],
    "sharedcert.com": [
        {"id": 100, "name_value": "example.com\nsharedcert.com", "not_before": "2024-02-01T00:00:00"},
    ],
    "other.com": [
        {"id": 200, "name_value": "other.com", "not_before": "2021-01-01T00:00:00"},
    ],
}

RDAP = {
    "example.com": {
        "ldhName": "example.com",
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar, Inc."]]]}],
        "events": [{"eventAction": "registration", "eventDate": "2020-01-15T00:00:00Z"}],
    },
    "twin.com": {
        "ldhName": "twin.com",
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar, Inc."]]]}],
        "events": [{"eventAction": "registration", "eventDate": "2020-01-15T00:00:00Z"}],
    },
    "other.com": {
        "ldhName": "other.com",
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Other Registrar LLC"]]]}],
        "events": [{"eventAction": "registration", "eventDate": "2021-01-01T00:00:00Z"}],
    },
}


def make_fetch():
    """Fake FETCH: DoH, crt.sh, RDAP e RIPEstat com fixtures sintéticas."""

    def fetch(url, **options):
        host = urlsplit(url).hostname or ""
        if host == "cloudflare-dns.com":
            query = parse_qs(urlsplit(url).query)
            name, kind = query["name"][0], query["type"][0]
            answers = [
                {"name": name, "type": TYPES[kind], "TTL": ttl, "data": data}
                for data, ttl in DOH.get((name, kind), [])
            ]
            return result(url, 200, {
                "Status": 0, "TC": False, "RD": True, "RA": True,
                "AD": False, "CD": False, "Answer": answers,
            })
        if host == "crt.sh":
            domain = parse_qs(urlsplit(url).query)["q"][0]
            return result(url, 200, CRTSH.get(domain, []))
        if host == "rdap.org":
            domain = urlsplit(url).path.rsplit("/domain/", 1)[-1]
            if domain in RDAP:
                return result(url, 200, RDAP[domain])
            return result(url, 404, b"{}")
        if host == "stat.ripe.net":
            return result(url, 200, {"data": {"resource": "AS1234", "holder": "Example Holdings Ltd."}})
        raise AssertionError(f"host inesperado no fake FETCH: {host}")

    return fetch


FINGERPRINT_ENTRIES = [
    {"domain": "a.com", "ns": ["ns1.x"], "mx": ["mx1.y"], "asn": 100, "cert_sans": ["s1"]},
    {"domain": "b.com", "ns": ["ns1.x"], "mx": ["mx1.y"], "asn": 100, "cert_sans": ["s1"]},
    {"domain": "c.com", "ns": ["ns2.z"], "mx": ["mx1.y"], "asn": 100, "cert_sans": []},
]


class TestPassiveDns(unittest.TestCase):
    def test_timeline_ordena_e_filtra(self):
        events = osint_passive.passive_dns_timeline(RECORDS, domain="example.com")
        self.assertEqual(events[0]["date"], "2024-01-01")
        self.assertTrue(all(e["domain"].endswith("example.com") for e in events))
        only_a = osint_passive.passive_dns_timeline(RECORDS, domain="example.com", record_type="A")
        self.assertTrue(all(e["type"] == "A" for e in only_a))
        self.assertEqual(len(only_a), 6)  # 2 do ápice + www + wildcard + old x2
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_timeline(RECORDS, record_type="BOGUS")

    def test_first_last_seen_dominio_e_ip(self):
        self.assertEqual(osint_passive.passive_dns_first_seen(RECORDS, "example.com"), "2024-01-01")
        self.assertEqual(osint_passive.passive_dns_last_seen(RECORDS, "example.com"), "2024-06-01")
        self.assertEqual(osint_passive.passive_dns_first_seen(RECORDS, "93.184.216.34"), "2024-01-01")
        self.assertEqual(osint_passive.passive_dns_last_seen(RECORDS, "93.184.216.34"), "2024-06-01")
        self.assertIsNone(osint_passive.passive_dns_first_seen(RECORDS, "ausente.test"))
        self.assertIsNone(osint_passive.passive_dns_last_seen(RECORDS, "203.0.113.99"))
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_first_seen(RECORDS, "")

    def test_ip_history(self):
        history = osint_passive.passive_dns_ip_history(RECORDS, "example.com")
        self.assertEqual([item["ip"] for item in history],
                         ["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34", "93.184.216.35"])
        self.assertEqual(history[0]["first_seen"], "2024-01-01")
        self.assertEqual(osint_passive.passive_dns_ip_history(RECORDS, "other.com")[0]["ip"], "93.184.216.34")
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_ip_history(RECORDS, "invalido")

    def test_domain_history(self):
        history = osint_passive.passive_dns_domain_history(RECORDS, "93.184.216.34")
        self.assertEqual([item["domain"] for item in history],
                         ["example.com", "www.example.com", "other.com", "*.example.com"])
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_domain_history(RECORDS, "999.1.1.1")

    def test_record_count(self):
        counts = osint_passive.passive_dns_record_count(RECORDS, period="month")
        self.assertEqual(counts["2024-01"], {"A": 4, "AAAA": 1, "MX": 1, "NS": 2, "SOA": 1})
        self.assertEqual(counts["2024-03"], {"A": 1})
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_record_count(RECORDS, period="year")

    def test_churn_rate(self):
        churn = osint_passive.passive_dns_churn_rate(RECORDS, "example.com", period="month")
        self.assertEqual(len(churn), 6)
        self.assertEqual(churn[0]["period"], "2024-01")
        self.assertEqual(churn[0]["churn_rate"], 1.0)
        self.assertEqual(churn[2]["churn_rate"], 0.3333)  # março: 1 novo de 3 ativos
        self.assertEqual(osint_passive.passive_dns_churn_rate(RECORDS, "ausente.test"), [])

    def test_fast_flux_score(self):
        flux = osint_passive.passive_dns_fast_flux_score(FLUX_RECORDS, "flux.example.net")
        self.assertEqual(flux["score"], 82)
        self.assertEqual(flux["level"], "alto")
        self.assertEqual(flux["ip_count"], 20)
        calm = osint_passive.passive_dns_fast_flux_score(RECORDS, "example.com")
        self.assertEqual(calm["score"], 25)
        self.assertEqual(calm["level"], "baixo")
        empty = osint_passive.passive_dns_fast_flux_score(RECORDS, "ausente.test")
        self.assertEqual(empty["score"], 0)

    def test_dga_hint(self):
        hint = osint_passive.passive_dns_dga_hint(DGA_RECORDS, "dga.test")
        self.assertEqual(hint["score"], 70)
        self.assertEqual(hint["level"], "alto")
        self.assertEqual(hint["subdomain_count"], 10)
        self.assertGreaterEqual(hint["avg_entropy"], 3.5)
        calm = osint_passive.passive_dns_dga_hint(RECORDS, "example.com")
        self.assertEqual(calm["level"], "baixo")

    def test_subdomain_burst(self):
        bursts = osint_passive.passive_dns_subdomain_burst(DGA_RECORDS, "dga.test", window_days=7, threshold=5)
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0]["count"], 10)
        self.assertEqual(bursts[0]["window_start"], "2024-05-01")
        self.assertEqual(
            osint_passive.passive_dns_subdomain_burst(DGA_RECORDS, "dga.test", threshold=50), []
        )
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_subdomain_burst(DGA_RECORDS, "dga.test", threshold=0)

    def test_cohosted_domains(self):
        self.assertEqual(
            osint_passive.passive_dns_cohosted_domains(RECORDS, "example.com"), ["other.com"]
        )
        self.assertEqual(osint_passive.passive_dns_cohosted_domains(RECORDS, "ausente.test"), [])

    def test_shared_ip_graph(self):
        graph = osint_passive.passive_dns_shared_ip_graph(RECORDS)
        kinds = {node["kind"] for node in graph["nodes"]}
        self.assertEqual(kinds, {"ip", "domain"})
        self.assertTrue(any(
            edge["source"] == "domain:example.com" and edge["target"] == "ip:93.184.216.34"
            for edge in graph["edges"]
        ))
        self.assertEqual(osint_passive.passive_dns_shared_ip_graph([]), {"nodes": [], "edges": []})

    def test_orphan_ip_detect(self):
        orphans = osint_passive.passive_dns_orphan_ip_detect(RECORDS)
        self.assertEqual(len(orphans), 1)
        self.assertEqual(orphans[0]["ip"], "93.184.216.99")
        self.assertEqual(orphans[0]["former_domains"], ["old.example.com"])
        self.assertEqual(orphans[0]["last_seen"], "2024-01-31")

    def test_ttl_history(self):
        history = osint_passive.passive_dns_ttl_history(RECORDS, "example.com")
        self.assertEqual(len(history), 3)
        self.assertTrue(all(item["ttl"] == 300 for item in history))
        self.assertEqual(len(osint_passive.passive_dns_ttl_history(RECORDS, "example.com", "A")), 2)
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_ttl_history(RECORDS, "example.com", "BOGUS")

    def test_ns_mx_cname_history(self):
        ns = osint_passive.passive_dns_ns_history(RECORDS, "example.com")
        self.assertEqual([item["nameserver"] for item in ns], ["a.iana-servers.net", "b.iana-servers.net"])
        mx = osint_passive.passive_dns_mx_history(RECORDS, "example.com")
        self.assertEqual(len(mx), 2)
        self.assertEqual(mx[0]["mx"], "10 aspmx.l.google.com")
        cname = osint_passive.passive_dns_cname_history(RECORDS, "alias.example.com")
        self.assertEqual(cname[0]["cname"], "example.com")
        self.assertEqual(osint_passive.passive_dns_ns_history(RECORDS, "other.com"), [])

    def test_wildcard_history(self):
        found = osint_passive.passive_dns_wildcard_history(RECORDS, "example.com")
        self.assertTrue(found["wildcard"])
        self.assertEqual(found["first_seen"], "2024-05-01")
        missing = osint_passive.passive_dns_wildcard_history(RECORDS, "other.com")
        self.assertFalse(missing["wildcard"])
        self.assertIsNone(missing["first_seen"])

    def test_resurrection_and_dormancy(self):
        resurrections = osint_passive.passive_dns_resurrection_detect(RECORDS, "dormant.example.org", gap_days=90)
        self.assertEqual(len(resurrections), 1)
        self.assertEqual(resurrections[0]["gap_days"], 121)
        self.assertEqual(resurrections[0]["inactive_from"], "2024-02-01")
        self.assertEqual(resurrections[0]["resumed_on"], "2024-06-01")
        self.assertEqual(
            osint_passive.passive_dns_resurrection_detect(RECORDS, "dormant.example.org", gap_days=200), []
        )
        dormancy = osint_passive.passive_dns_dormancy_period(RECORDS, "dormant.example.org")
        self.assertEqual(len(dormancy), 1)
        self.assertEqual(dormancy[0]["gap_days"], 121)
        self.assertEqual(osint_passive.passive_dns_dormancy_period(RECORDS, "example.com"), [])
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_resurrection_detect(RECORDS, "dormant.example.org", gap_days=0)

    def test_age_at_first_cert(self):
        result = osint_passive.passive_dns_age_at_first_cert("example.com", RECORDS, fetcher=make_fetch())
        self.assertEqual(result["first_seen"], "2024-01-01")
        self.assertEqual(result["first_cert"], "2024-02-01")
        self.assertEqual(result["age_days"], 31)
        self.assertEqual(result["cert_count"], 2)
        missing = osint_passive.passive_dns_age_at_first_cert("ausente.test", RECORDS, fetcher=make_fetch())
        self.assertIsNone(missing["first_seen"])
        self.assertIsNone(missing["age_days"])

    def test_source_agreement(self):
        agreement = osint_passive.passive_dns_source_agreement(RECORDS[:8], RECORDS[4:12])
        self.assertEqual(agreement["common"], 4)
        self.assertEqual(agreement["total_a"], 8)
        self.assertEqual(agreement["total_b"], 8)
        self.assertAlmostEqual(agreement["agreement"], 0.3333)
        self.assertEqual(osint_passive.passive_dns_source_agreement([], [])["agreement"], 1.0)

    def test_volume_profile(self):
        profile = osint_passive.passive_dns_volume_profile(RECORDS, period="month")
        self.assertEqual(profile["2024-01"], 9)
        self.assertEqual(profile["2024-02"], 4)
        self.assertEqual(profile["2024-03"], 1)
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_volume_profile(RECORDS, period="year")

    def test_anomaly_window(self):
        records = []
        for month in range(1, 6):
            for index in range(2):
                records.append(rec(f"d{index}.test", "A", f"192.0.2.{month}{index}", f"2024-0{month}-01", f"2024-0{month}-02"))
        for index in range(30):
            records.append(rec(f"burst{index}.test", "A", f"198.51.100.{index + 1}", "2024-06-01", "2024-06-02"))
        anomalies = osint_passive.passive_dns_anomaly_window(records, period="month", sigma=2.0)
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0]["period"], "2024-06")
        self.assertEqual(anomalies[0]["direction"], "pico")
        self.assertEqual(osint_passive.passive_dns_anomaly_window(RECORDS[:2]), [])
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_anomaly_window(records, sigma=0)

    def test_export_timeline(self):
        exported = osint_passive.passive_dns_export_timeline(RECORDS, domain="example.com", fmt="json")
        parsed = json.loads(exported)
        self.assertEqual(len(parsed), len(osint_passive.passive_dns_timeline(RECORDS, domain="example.com")))
        csv_text = osint_passive.passive_dns_export_timeline(RECORDS, domain="example.com", fmt="csv")
        lines = csv_text.strip().splitlines()
        self.assertEqual(lines[0], "date,domain,type,value,ttl,last_seen,count")
        self.assertEqual(len(lines) - 1, len(parsed))
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_export_timeline(RECORDS, fmt="xml")

    def test_mx_provider_history(self):
        history = osint_passive.passive_dns_mx_provider_history(RECORDS, "example.com")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["provider"], "Google Workspace")
        self.assertEqual(history[0]["exchanges"], ["alt1.aspmx.l.google.com", "aspmx.l.google.com"])
        self.assertEqual(history[0]["first_seen"], "2024-01-01")
        self.assertEqual(osint_passive.passive_dns_mx_provider_history(RECORDS, "other.com"), [])

    def test_soa_history(self):
        history = osint_passive.passive_dns_soa_history(RECORDS, "example.com")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["mname"], "ns.example.com")
        self.assertEqual(history[0]["serial"], 2024010101)
        self.assertEqual(osint_passive.passive_dns_soa_history(RECORDS, "other.com"), [])

    def test_normalize_rejects_bad_records(self):
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_timeline("não é lista")
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_timeline([{"type": "A", "value": "1.2.3.4", "first_seen": "2024-01-01"}])
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_timeline([rec("example.com", "ZZZ", "x", "2024-01-01", "2024-01-02")])
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_timeline([rec("example.com", "A", "1.2.3.4", "2024-01-02", "2024-01-01")])
        with self.assertRaises(ValidationError):
            osint_passive.passive_dns_timeline([rec("example.com", "A", "1.2.3.4", "não-data", "2024-01-01")])


class TestInfra(unittest.TestCase):
    def test_shared_ip_domains(self):
        self.assertEqual(
            osint_passive.infra_shared_ip_domains(RECORDS, "93.184.216.34"),
            ["*.example.com", "example.com", "other.com", "www.example.com"],
        )
        self.assertEqual(osint_passive.infra_shared_ip_domains(RECORDS, "93.184.216.35"), ["example.com"])
        with self.assertRaises(ValidationError):
            osint_passive.infra_shared_ip_domains(RECORDS, "invalido")

    def test_shared_asn_domains(self):
        records = [
            {"domain": "a.com", "asn": 1234},
            {"domain": "b.com", "asn": "AS1234"},
            {"domain": "c.com", "asn": 5678},
            {"domain": "d.com"},
        ]
        result = osint_passive.infra_shared_asn_domains(records, "AS1234", fetcher=make_fetch())
        self.assertEqual(result["domains"], ["a.com", "b.com"])
        self.assertEqual(result["holder"], "Example Holdings Ltd.")
        self.assertEqual(result["count"], 2)
        with self.assertRaises(ValidationError):
            osint_passive.infra_shared_asn_domains(records, "XX")
        with self.assertRaises(ValidationError):
            osint_passive.infra_shared_asn_domains("não é lista", 1234)

    def test_shared_ns_domains(self):
        fetch = make_fetch()
        self.assertEqual(
            osint_passive.infra_shared_ns_domains("example.com", ["sibling.com", "other.com"], fetcher=fetch),
            ["sibling.com"],
        )
        self.assertEqual(
            osint_passive.infra_shared_ns_domains("other.com", ["example.com"], fetcher=fetch), []
        )
        with self.assertRaises(ValidationError):
            osint_passive.infra_shared_ns_domains("example.com", "não é lista", fetcher=fetch)

    def test_shared_mx_domains(self):
        fetch = make_fetch()
        self.assertEqual(
            osint_passive.infra_shared_mx_domains("example.com", ["sibling.com", "other.com"], fetcher=fetch),
            ["sibling.com"],
        )

    def test_shared_cert_domains(self):
        fetch = make_fetch()
        self.assertEqual(
            osint_passive.infra_shared_cert_domains("example.com", fetcher=fetch),
            ["www.example.com"],
        )
        self.assertEqual(osint_passive.infra_shared_cert_domains("ausente.test", fetcher=fetch), [])

    def test_shared_registrar_domains(self):
        fetch = make_fetch()
        self.assertEqual(
            osint_passive.infra_shared_registrar_domains("example.com", ["twin.com", "other.com"], fetcher=fetch),
            ["twin.com"],
        )
        self.assertEqual(
            osint_passive.infra_shared_registrar_domains("ausente.test", ["twin.com"], fetcher=fetch), []
        )

    def test_shared_soa_domains(self):
        fetch = make_fetch()
        self.assertEqual(
            osint_passive.infra_shared_soa_domains("example.com", ["sibling.com", "other.com"], fetcher=fetch),
            ["sibling.com"],
        )

    def test_fingerprint_cluster(self):
        clusters = osint_passive.infra_fingerprint_cluster(FINGERPRINT_ENTRIES)
        self.assertEqual(len(clusters), 2)
        self.assertEqual(clusters[0]["size"], 2)
        self.assertEqual(clusters[0]["domains"], ["a.com", "b.com"])
        self.assertEqual(clusters[0]["fingerprint"]["asn"], 100)
        with self.assertRaises(ValidationError):
            osint_passive.infra_fingerprint_cluster([{"ns": []}])

    def test_cluster_score(self):
        result = osint_passive.infra_cluster_score("a.com", FINGERPRINT_ENTRIES)
        self.assertEqual(result["score"], 0.75)
        self.assertEqual(result["level"], "alto")
        self.assertEqual(result["shared"], ["ns", "mx", "asn"])
        with self.assertRaises(ValidationError):
            osint_passive.infra_cluster_score("ausente.test", FINGERPRINT_ENTRIES)
        with self.assertRaises(ValidationError):
            osint_passive.infra_cluster_score("a.com", [])

    def test_cluster_timeline(self):
        timeline = osint_passive.infra_cluster_timeline(RECORDS, ["example.com", "other.com"], period="month")
        self.assertEqual([item["period"] for item in timeline], ["2024-01", "2024-02", "2024-03"])
        self.assertEqual(timeline[1]["domains"], ["example.com", "other.com"])
        with self.assertRaises(ValidationError):
            osint_passive.infra_cluster_timeline(RECORDS, [])

    def test_related_domain_graph(self):
        graph = osint_passive.infra_related_domain_graph(FINGERPRINT_ENTRIES)
        self.assertEqual(len(graph["nodes"]), 3)
        self.assertEqual(len(graph["edges"]), 3)
        edge_ab = next(e for e in graph["edges"] if e["source"] == "a.com" and e["target"] == "b.com")
        self.assertEqual(edge_ab["weight"], 4)
        self.assertEqual(edge_ab["signals"], ["ns", "mx", "asn", "cert"])

    def test_organisation_cluster(self):
        entries = [
            {"domain": "a.com", "org": "Acme"},
            {"domain": "b.com", "org": "Acme"},
            {"domain": "c.com", "org": "Beta"},
            {"domain": "d.com", "org": ""},
        ]
        groups = osint_passive.infra_organisation_cluster(entries)
        self.assertEqual(groups[0]["organisation"], "acme")
        self.assertEqual(groups[0]["size"], 2)
        self.assertEqual(groups[-1]["organisation"], "desconhecida")
        with self.assertRaises(ValidationError):
            osint_passive.infra_organisation_cluster([{"org": "Acme"}])

    def test_bulletproof_hint(self):
        fetch = make_fetch()
        hint = osint_passive.infra_bulletproof_hint(
            1234, fetcher=fetch,
            signals={"domain_count": 1500, "fast_flux_score": 80, "abuse_reports": 12, "short_lived_share": 0.6},
        )
        self.assertEqual(hint["score"], 90)
        self.assertEqual(hint["level"], "alto")
        self.assertEqual(hint["holder"], "Example Holdings Ltd.")
        self.assertEqual(len(hint["reasons"]), 4)
        calm = osint_passive.infra_bulletproof_hint(1234, fetcher=fetch)
        self.assertEqual(calm["score"], 0)
        self.assertEqual(calm["level"], "baixo")
        with self.assertRaises(ValidationError):
            osint_passive.infra_bulletproof_hint("XX", fetcher=fetch)

    def test_fast_flux_network(self):
        network = osint_passive.infra_fast_flux_network(RECORDS + FLUX_RECORDS)
        self.assertEqual(network["high_flux_count"], 1)
        self.assertFalse(network["network_flux"])
        flux = next(item for item in network["domains"] if item["domain"] == "flux.example.net")
        self.assertEqual(flux["score"], 82)
        pair = osint_passive.infra_fast_flux_network(RECORDS + FLUX_RECORDS, ["flux.example.net", "example.com"])
        self.assertEqual(pair["avg_score"], 53.5)

    def test_dga_domain_cluster(self):
        domains = [f"{label}.dga.test" for label in DGA_LABELS] + ["normal-site.com", "blog.example.com"]
        clusters = osint_passive.infra_dga_domain_cluster(domains)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["size"], 10)
        self.assertEqual(clusters[0]["hint"], "dga")
        self.assertEqual(osint_passive.infra_dga_domain_cluster(["normal-site.com"]), [])
        with self.assertRaises(ValidationError):
            osint_passive.infra_dga_domain_cluster("não é lista")

    def test_cdn_shared_front(self):
        records = [
            {"ip": "203.0.113.1", "sni": "a.com"},
            {"ip": "203.0.113.1", "sni": "b.com"},
            {"ip": "203.0.113.2", "sni": "c.com"},
        ]
        fronts = osint_passive.infra_cdn_shared_front(records)
        self.assertEqual(len(fronts), 1)
        self.assertEqual(fronts[0]["ip"], "203.0.113.1")
        self.assertEqual(fronts[0]["sni"], ["a.com", "b.com"])
        with self.assertRaises(ValidationError):
            osint_passive.infra_cdn_shared_front([{"ip": "invalido", "sni": "a.com"}])

    def test_reverse_ip_history_and_reuse(self):
        history = osint_passive.infra_reverse_ip_history(RECORDS, "93.184.216.34")
        self.assertEqual(len(history), 4)
        reuse = osint_passive.infra_ip_reuse_detect(RECORDS, "93.184.216.34")
        self.assertTrue(reuse["reuse"])
        self.assertEqual(reuse["domain_count"], 4)
        single = osint_passive.infra_ip_reuse_detect(RECORDS, "93.184.216.35")
        self.assertFalse(single["reuse"])
        with self.assertRaises(ValidationError):
            osint_passive.infra_ip_reuse_detect(RECORDS, "invalido")

    def test_nameserver_reuse(self):
        fetch = make_fetch()
        reuse = osint_passive.infra_nameserver_reuse("example.com", ["sibling.com", "other.com"], fetcher=fetch)
        self.assertEqual(len(reuse), 1)
        self.assertEqual(reuse[0]["domain"], "sibling.com")
        self.assertEqual(reuse[0]["shared_ns"], ["a.iana-servers.net", "b.iana-servers.net"])

    def test_mx_reuse(self):
        fetch = make_fetch()
        reuse = osint_passive.infra_mx_reuse("example.com", ["sibling.com", "other.com"], fetcher=fetch)
        self.assertEqual(len(reuse), 1)
        self.assertEqual(reuse[0]["shared_mx"], ["aspmx.l.google.com"])

    def test_cert_reuse(self):
        fetch = make_fetch()
        reuse = osint_passive.infra_cert_reuse("example.com", ["sharedcert.com", "other.com"], fetcher=fetch)
        self.assertEqual(len(reuse), 1)
        self.assertEqual(reuse[0]["domain"], "sharedcert.com")
        self.assertEqual(reuse[0]["shared_cert_ids"], [100])
        self.assertEqual(osint_passive.infra_cert_reuse("ausente.test", ["other.com"], fetcher=fetch), [])

    def test_soa_serial_sync(self):
        fetch = make_fetch()
        groups = osint_passive.infra_soa_serial_sync(["example.com", "sibling.com", "other.com"], fetcher=fetch)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["serial"], 2024010101)
        self.assertEqual(groups[0]["domains"], ["example.com", "sibling.com"])
        self.assertEqual(groups[0]["size"], 2)

    def test_ttl_fingerprint(self):
        fetch = make_fetch()
        first = osint_passive.infra_ttl_fingerprint("example.com", fetcher=fetch)
        second = osint_passive.infra_ttl_fingerprint("example.com", fetcher=fetch)
        self.assertEqual(first["fingerprint"], second["fingerprint"])
        self.assertEqual(len(first["fingerprint"]), 16)
        self.assertEqual(first["ttls"]["A"], [300])
        self.assertEqual(first["ttls"]["NS"], [300, 300])

    def test_dns_response_fingerprint(self):
        fetch = make_fetch()
        result = osint_passive.infra_dns_response_fingerprint("example.com", fetcher=fetch)
        self.assertEqual(result["status"], 0)
        self.assertTrue(result["flags"]["RA"])
        self.assertEqual(result["answers"], ["93.184.216.34"])
        self.assertEqual(len(result["fingerprint"]), 16)

    def test_operator_guess(self):
        guess = osint_passive.infra_operator_guess({
            "ns": ["ns1.cloudflare.com"],
            "mx": ["10 aspmx.l.google.com"],
            "asn_holder": "Cloudflare, Inc.",
        })
        self.assertEqual(guess["operator"], "Cloudflare")
        self.assertEqual(guess["confidence"], "média")
        self.assertEqual(guess["votes"]["Cloudflare"], 2)
        self.assertEqual(osint_passive.infra_operator_guess({})["operator"], None)
        self.assertEqual(osint_passive.infra_operator_guess({"ns": ["ns1.desconhecido.net"]})["operator"], None)
        with self.assertRaises(ValidationError):
            osint_passive.infra_operator_guess("não é dict")
        with self.assertRaises(ValidationError):
            osint_passive.infra_operator_guess({"ns": "não é lista"})

    def test_dns_operator_cluster(self):
        fetch = make_fetch()
        clusters = osint_passive.infra_dns_operator_cluster(
            ["example.com", "sibling.com", "other.com"], fetcher=fetch
        )
        self.assertEqual(len(clusters), 2)
        self.assertEqual(clusters[0]["size"], 2)
        self.assertEqual(clusters[0]["domains"], ["example.com", "sibling.com"])
        self.assertEqual(clusters[0]["operator"], None)

    def test_email_provider_cluster(self):
        fetch = make_fetch()
        clusters = osint_passive.infra_email_provider_cluster(
            ["example.com", "sibling.com", "other.com"], fetcher=fetch
        )
        self.assertEqual(len(clusters), 2)
        google = next(item for item in clusters if item["provider"] == "Google Workspace")
        self.assertEqual(google["domains"], ["example.com", "sibling.com"])
        unknown = next(item for item in clusters if item["provider"] == "desconhecido")
        self.assertEqual(unknown["domains"], ["other.com"])


if __name__ == "__main__":
    unittest.main()
