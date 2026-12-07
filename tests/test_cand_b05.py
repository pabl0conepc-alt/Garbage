"""Testes do lote B05 (OSINT DNS e subdomínios) — fixtures sintéticas, sem rede.

O FETCH falso responde DoH (Cloudflare e Google), crt.sh e MTA-STS com
payloads fixos. Nenhum teste usa rede ao vivo.
"""

import base64
import hashlib
import ipaddress
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_dns_cand_b1 as dns_mod
from garbage_intel.modules import osint_subdomains_cand_b1 as sub_mod
from garbage_intel.net import FetchResult


def result(url, status, body, headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return FetchResult(url, url, status, headers or {}, body,
                       hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def _doh_answer(name, kind, data, ttl):
    return {"name": name, "type": dns_mod.DNS_TYPES[kind], "TTL": ttl, "data": data}


# Chave DNSKEY sintética (KSK) e o DS correspondente, calculados aqui.
_KSK_PUB = base64.b64encode(b"chave-publica-ksk-sintetica-0123456789").decode()
_ZSK_PUB = base64.b64encode(b"chave-publica-zsk-sintetica-0123456789").decode()


def _key_tag_and_digest(domain, flags, protocol, algorithm, pub_b64):
    rdata = (flags.to_bytes(2, "big") + bytes([protocol, algorithm])
             + base64.b64decode(pub_b64))
    wire = b"".join(bytes([len(part)]) + part.encode()
                    for part in domain.split(".")) + b"\x00"
    tag = 0
    for index, byte in enumerate(rdata):
        tag += (byte << 8) if index % 2 == 0 else byte
    tag += (tag >> 16) & 0xFFFF
    tag &= 0xFFFF
    return tag, hashlib.sha256(wire + rdata).hexdigest()


_KSK_TAG, _KSK_DIGEST = _key_tag_and_digest("example.com", 257, 3, 8, _KSK_PUB)
_DKIM_KEY_B64 = base64.b64encode(bytes(range(128))).decode()  # 1024 bits
_DKIM_WEAK_B64 = base64.b64encode(bytes(range(64))).decode()  # 512 bits

DOH = {
    ("example.com", "A"): (0, [("93.184.216.34", 300)]),
    ("example.com", "AAAA"): (0, [("2606:2800:220:1:248:1893:25c8:1946", 300)]),
    ("example.com", "NS"): (0, [("a.iana-servers.net", 3600), ("b.iana-servers.net", 3600)]),
    ("example.com", "MX"): (0, [("10 mail.example.com", 300), ("20 mail2.example.com", 300)]),
    ("example.com", "TXT"): (0, [('"v=spf1 include:_spf.google.com -all"', 3600),
                                  ('"google-site-verification=abc123"', 3600)]),
    ("example.com", "SOA"): (0, [("a.iana-servers.net hostmaster.example.com 2026120601 7200 3600 1209600 3600", 3600)]),
    ("example.com", "CAA"): (0, [('0 issue "letsencrypt.org"', 3600)]),
    ("example.com", "DNSKEY"): (0, [(f"257 3 8 {_KSK_PUB}", 3600), (f"256 3 8 {_ZSK_PUB}", 3600)]),
    ("example.com", "DS"): (0, [(f"{_KSK_TAG} 8 2 {_KSK_DIGEST}", 3600)]),
    ("example.com", "NSEC"): (0, []),
    ("example.com", "NSEC3"): (0, [("1 0 10 ABCDEF1234567890 A RRSIG", 3600)]),
    ("example.com", "CNAME"): (0, []),
    ("_dmarc.example.com", "TXT"): (0, [('"v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100"', 3600)]),
    ("_smtp._tls.example.com", "TXT"): (0, [('"v=TLSRPTv1; rua=mailto:tls@example.com"', 3600)]),
    ("_mta-sts.example.com", "TXT"): (0, [('"v=STSv1; id=20261206"', 3600)]),
    ("_spf.google.com", "TXT"): (0, [('"v=spf1 include:_spf2.google.com ~all"', 300)]),
    ("_spf2.google.com", "TXT"): (0, [('"v=spf1 ip4:1.2.3.4 -all"', 300)]),
    ("default._domainkey.example.com", "TXT"): (0, [(f'"v=DKIM1; k=rsa; p={_DKIM_KEY_B64}"', 3600)]),
    ("www.example.com", "A"): (0, [("93.184.216.34", 300)]),
    ("www.example.com", "AAAA"): (0, [("2606:2800:220:1:248:1893:25c8:1947", 300)]),
    ("www.example.com", "CNAME"): (0, []),
    ("api.example.com", "A"): (0, [("93.184.216.34", 300)]),
    ("api.example.com", "CNAME"): (0, []),
    ("mail.example.com", "A"): (0, [("93.184.216.35", 300)]),
    ("mail.example.com", "AAAA"): (0, [("2606:2800:220:1:248:1893:25c8:1948", 300)]),
    ("mail2.example.com", "A"): (0, [("93.184.216.36", 300)]),
    ("mail2.example.com", "AAAA"): (0, []),
    ("old.example.com", "CNAME"): (0, [("old-app.herokuapp.com", 300)]),
    ("old.example.com", "A"): (0, []),
    ("dead.example.com", "CNAME"): (0, [("dead.s3.amazonaws.com", 300)]),
    ("dead.example.com", "A"): (0, []),
    ("old-app.herokuapp.com", "A"): (3, []),
    ("old-app.herokuapp.com", "CNAME"): (3, []),
    ("dead.s3.amazonaws.com", "A"): (3, []),
    ("dead.s3.amazonaws.com", "CNAME"): (3, []),
    ("nope.example.com", "A"): (3, []),
    ("alsono.example.com", "A"): (3, []),
    ("a.loop.test", "CNAME"): (0, [("b.loop.test", 300)]),
    ("b.loop.test", "CNAME"): (0, [("a.loop.test", 300)]),
    ("34.216.184.93.in-addr.arpa", "PTR"): (0, [("example.com", 3600)]),
    ("a.iana-servers.net", "AAAA"): (0, []),
    ("b.iana-servers.net", "AAAA"): (0, []),
}

# PTR reverso do AAAA do ápice.
_V6_PTR = ipaddress.IPv6Address("2606:2800:220:1:248:1893:25c8:1946").reverse_pointer
DOH[(_V6_PTR, "PTR")] = (0, [("example.com", 3600)])

# O Google devolve só um MX (divergência proposital) e o mesmo A.
GOOGLE_DOH = {
    ("example.com", "MX"): (0, [("10 mail.example.com", 300)]),
}

CRTSH = [
    {"name_value": "example.com\nwww.example.com\napi.example.com\n*.example.com"},
    {"name_value": "mail.example.com"},
]

MTA_STS_TEXT = "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 86400\n"


def make_fetch(doh=None, google_doh=None, crtsh=None, mta_sts=None):
    doh = doh if doh is not None else DOH
    google_doh = google_doh if google_doh is not None else GOOGLE_DOH

    def fetch(url, **options):
        host = urlsplit(url).hostname or ""
        if host in ("cloudflare-dns.com", "dns.google"):
            query = parse_qs(urlsplit(url).query)
            name, kind = query["name"][0], query["type"][0]
            table = google_doh if host == "dns.google" else doh
            if (name, kind) in table:
                status, answers = table[(name, kind)]
            elif host == "dns.google" and (name, kind) in doh:
                status, answers = doh[(name, kind)]
            else:
                status, answers = 0, []
            body = {"Status": status,
                    "Answer": [_doh_answer(name, kind, data, ttl) for data, ttl in answers]}
            return result(url, 200, body)
        if host == "crt.sh":
            return result(url, 200, crtsh if crtsh is not None else CRTSH)
        if host.startswith("mta-sts."):
            if mta_sts == "404" or host != "mta-sts.example.com":
                return result(url, 404, b"")
            return result(url, 200, MTA_STS_TEXT)
        raise AssertionError(f"host inesperado no fake FETCH: {host}")

    return fetch


FETCH = make_fetch()


class DnsInventoryTtlTests(unittest.TestCase):
    def test_inventory(self):
        out = dns_mod.dns_record_inventory("example.com", FETCH)
        self.assertEqual(out["domain"], "example.com")
        self.assertIn("A", out["present"])
        self.assertIn("CNAME", out["missing"])
        self.assertEqual(out["records"]["A"], ["93.184.216.34"])
        self.assertEqual(out["records"]["MX"], ["10 mail.example.com", "20 mail2.example.com"])

    def test_inventory_invalid_domain(self):
        with self.assertRaises(ValidationError):
            dns_mod.dns_record_inventory("nao-e-dominio", FETCH)

    def test_ttl_profile(self):
        out = dns_mod.dns_ttl_profile("example.com", FETCH)
        self.assertEqual(out["profile"]["A"]["min"], 300)
        self.assertEqual(out["profile"]["A"]["max"], 300)
        self.assertTrue(out["profile"]["A"]["uniform"])
        self.assertEqual(out["profile"]["NS"]["min"], 3600)

    def test_ttl_anomaly_detect(self):
        out = dns_mod.dns_ttl_anomaly_detect(
            "example.com", {"A": {"min": 60, "max": 600}, "TXT": {"min": 60, "max": 360}},
            FETCH)
        self.assertFalse(out["clean"])
        self.assertEqual(out["anomalies"][0]["type"], "TXT")
        self.assertEqual(out["anomalies"][0]["ttl"], 3600)

    def test_ttl_anomaly_clean(self):
        out = dns_mod.dns_ttl_anomaly_detect("example.com", {"A": 300}, FETCH)
        self.assertTrue(out["clean"])

    def test_ttl_anomaly_empty_baseline(self):
        with self.assertRaises(ValidationError):
            dns_mod.dns_ttl_anomaly_detect("example.com", {}, FETCH)


class DnsMxTests(unittest.TestCase):
    def test_mx_priority_analysis(self):
        out = dns_mod.dns_mx_priority_analysis("example.com", FETCH)
        self.assertEqual(out["mx_count"], 2)
        self.assertEqual(out["primary"], {"priority": 10, "host": "mail.example.com"})
        self.assertFalse(out["single_point_of_failure"])
        self.assertEqual(out["priority_spread"], 10)

    def test_mx_priority_single(self):
        fetch = make_fetch(doh={**DOH, ("example.com", "MX"): (0, [("10 mail.example.com", 300)])})
        out = dns_mod.dns_mx_priority_analysis("example.com", fetch)
        self.assertTrue(out["single_point_of_failure"])

    def test_mx_provider_identify(self):
        fetch = make_fetch(doh={**DOH, ("example.com", "MX"): (0, [("1 aspmx.l.google.com", 300)])})
        out = dns_mod.dns_mx_provider_identify("example.com", fetch)
        self.assertIn("Google Workspace / Gmail", out["providers"])
        self.assertTrue(out["identified"])

    def test_mx_provider_unknown(self):
        out = dns_mod.dns_mx_provider_identify("example.com", FETCH)
        self.assertEqual(out["providers"], ["próprio/desconhecido"])
        self.assertFalse(out["identified"])


class DnsSpfTests(unittest.TestCase):
    def test_spf_parse_record(self):
        out = dns_mod.dns_spf_policy_parse("v=spf1 include:_spf.google.com -all", FETCH)
        self.assertEqual(out["includes"], ["_spf.google.com"])
        self.assertEqual(out["all_qualifier"], "-")
        self.assertEqual(out["strictness"], "restritiva")

    def test_spf_parse_domain(self):
        out = dns_mod.dns_spf_policy_parse("example.com", FETCH)
        self.assertEqual(out["includes"], ["_spf.google.com"])

    def test_spf_parse_invalid(self):
        with self.assertRaises(ValidationError):
            dns_mod.dns_spf_policy_parse("não é spf nem domínio", FETCH)

    def test_spf_include_chain(self):
        out = dns_mod.dns_spf_include_chain("example.com", FETCH)
        self.assertEqual(out["domains"], ["example.com", "_spf.google.com", "_spf2.google.com"])
        self.assertEqual(out["depth_reached"], 2)
        self.assertFalse(out["truncated"])

    def test_spf_include_chain_max_depth(self):
        out = dns_mod.dns_spf_include_chain("example.com", FETCH, max_depth=1)
        self.assertTrue(out["truncated"])
        with self.assertRaises(ValidationError):
            dns_mod.dns_spf_include_chain("example.com", FETCH, max_depth=0)

    def test_spf_lookup_count_domain(self):
        out = dns_mod.dns_spf_lookup_count("example.com", FETCH)
        self.assertEqual(out["lookups"], 2)
        self.assertEqual(out["breakdown"], {"include": 2})
        self.assertFalse(out["over_limit"])

    def test_spf_lookup_count_record_over_limit(self):
        record = "v=spf1 " + " ".join(f"include:inc{i}.example.com" for i in range(11)) + " -all"
        out = dns_mod.dns_spf_lookup_count(record, FETCH)
        self.assertEqual(out["lookups"], 11)
        self.assertTrue(out["over_limit"])


class DnsDmarcDkimTests(unittest.TestCase):
    def test_dmarc_parse_record(self):
        out = dns_mod.dns_dmarc_policy_parse("v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100", FETCH)
        self.assertEqual(out["policy"], "reject")
        self.assertEqual(out["pct"], 100)
        self.assertTrue(out["enforcing"])

    def test_dmarc_parse_domain(self):
        out = dns_mod.dns_dmarc_policy_parse("example.com", FETCH)
        self.assertEqual(out["policy"], "reject")
        self.assertEqual(out["rua"], "mailto:dmarc@example.com")

    def test_dmarc_parse_missing(self):
        with self.assertRaises(ValidationError):
            dns_mod.dns_dmarc_policy_parse("bare.example.com", FETCH)

    def test_dmarc_alignment_pass_spf(self):
        out = dns_mod.dns_dmarc_alignment_check(
            "example.com",
            spf_result={"domain": "example.com", "result": "pass", "alignment": "r"},
            dkim_result={"domain": "other.example.com", "result": "fail"},
            dmarc_policy="v=DMARC1; p=reject")
        self.assertTrue(out["dmarc_pass"])
        self.assertEqual(out["disposition"], "pass")

    def test_dmarc_alignment_strict_fail(self):
        out = dns_mod.dns_dmarc_alignment_check(
            "example.com",
            spf_result={"domain": "mail.example.com", "result": "pass", "alignment": "s"},
            dmarc_policy={"policy": "quarantine"})
        self.assertFalse(out["dmarc_pass"])
        self.assertEqual(out["disposition"], "quarantine")

    def test_dkim_selector_discover(self):
        out = dns_mod.dns_dkim_selector_discover("example.com", None, FETCH)
        self.assertEqual(out["selectors"], ["default"])
        self.assertTrue(out["has_dkim"])

    def test_dkim_selector_none(self):
        out = dns_mod.dns_dkim_selector_discover("example.com", ["google"], FETCH)
        self.assertEqual(out["selectors"], [])
        self.assertFalse(out["has_dkim"])

    def test_dkim_key_analysis_record(self):
        out = dns_mod.dns_dkim_key_analysis(f"v=DKIM1; k=rsa; p={_DKIM_KEY_B64}", FETCH)
        self.assertEqual(out["keys"][0]["key_bits"], 1024)
        self.assertEqual(out["keys"][0]["strength"], "adequada")
        self.assertFalse(out["keys"][0]["weak"])

    def test_dkim_key_analysis_weak(self):
        out = dns_mod.dns_dkim_key_analysis(f"v=DKIM1; k=rsa; p={_DKIM_WEAK_B64}", FETCH)
        self.assertTrue(out["keys"][0]["weak"])
        self.assertEqual(out["keys"][0]["strength"], "fraca")

    def test_dkim_key_analysis_domain(self):
        out = dns_mod.dns_dkim_key_analysis("example.com", None, FETCH)
        self.assertEqual(out["key_count"], 1)
        self.assertFalse(out["rotation_apparent"])


class DnsCaaSrvGapTests(unittest.TestCase):
    def test_caa_parse_record(self):
        out = dns_mod.dns_caa_policy_parse('0 issue "letsencrypt.org"', FETCH)
        self.assertEqual(out["issue"], ["letsencrypt.org"])
        self.assertTrue(out["has_caa"])

    def test_caa_parse_domain_and_forbidden(self):
        out = dns_mod.dns_caa_policy_parse("example.com", FETCH)
        self.assertEqual(out["issue"], ["letsencrypt.org"])
        forbidden = dns_mod.dns_caa_policy_parse(['0 issue ";"'], FETCH)
        self.assertTrue(forbidden["issuance_forbidden"])

    def test_caa_issuer_match(self):
        out = dns_mod.dns_caa_issuer_match("example.com", "C=US, O=Let's Encrypt, CN=R3", FETCH)
        self.assertTrue(out["allowed"])
        self.assertEqual(out["matched"], ["letsencrypt.org"])

    def test_caa_issuer_mismatch(self):
        out = dns_mod.dns_caa_issuer_match("example.com", "C=US, O=DigiCert Inc, CN=DigiCert", FETCH)
        self.assertFalse(out["allowed"])

    def test_srv_parse(self):
        out = dns_mod.dns_srv_record_parse("_sip._tcp.example.com 10 60 5060 sip.example.com.")
        self.assertEqual(out[0]["port"], 5060)
        self.assertEqual(out[0]["target"], "sip.example.com")
        self.assertEqual(out[0]["service"], "_sip._tcp.example.com")

    def test_srv_parse_invalid(self):
        with self.assertRaises(ValidationError):
            dns_mod.dns_srv_record_parse("10 60 sip.example.com")

    def test_txt_gap_complete(self):
        out = dns_mod.dns_txt_spf_dmarc_gap("example.com", FETCH)
        self.assertEqual(out["gap_count"], 0)
        self.assertEqual(out["exposure"], "baixa")

    def test_txt_gap_bare(self):
        out = dns_mod.dns_txt_spf_dmarc_gap("bare.example.com", FETCH)
        self.assertEqual(out["gap_count"], 3)
        self.assertEqual(out["exposure"], "alta")


class DnsDnssecTests(unittest.TestCase):
    def test_dnskey_audit_domain(self):
        out = dns_mod.dns_dnskey_algorithm_audit("example.com", FETCH)
        self.assertEqual(out["key_count"], 2)
        self.assertTrue(out["has_ksk"])
        self.assertTrue(out["has_zsk"])
        self.assertTrue(out["clean"])

    def test_dnskey_audit_weak(self):
        out = dns_mod.dns_dnskey_algorithm_audit(["257 3 5 AAAA", "256 3 8 BBBB"], FETCH)
        self.assertEqual(len(out["weak"]), 1)
        self.assertEqual(out["weak"][0]["algorithm_name"], "RSASHA1")
        self.assertFalse(out["clean"])

    def test_ds_digest_match(self):
        out = dns_mod.dns_ds_digest_match("example.com", FETCH)
        self.assertEqual(out["match_count"], 1)
        self.assertEqual(out["unmatched_ds"], [])
        self.assertTrue(out["chain_consistent"])

    def test_ds_digest_mismatch(self):
        fetch = make_fetch(doh={**DOH, ("example.com", "DS"): (0, [(f"{_KSK_TAG} 8 2 {'00' * 32}", 3600)])})
        out = dns_mod.dns_ds_digest_match("example.com", fetch)
        self.assertEqual(out["match_count"], 0)
        self.assertFalse(out["chain_consistent"])

    def test_nsec_nsec3_detect(self):
        out = dns_mod.dns_nsec_nsec3_detect("example.com", FETCH)
        self.assertFalse(out["has_nsec"])
        self.assertTrue(out["has_nsec3"])
        self.assertEqual(out["zone_enumeration_risk"], "médio")

    def test_nsec_nsec3_none(self):
        out = dns_mod.dns_nsec_nsec3_detect("bare.example.com", FETCH)
        self.assertEqual(out["denial_mechanism"], "nenhum detectado")
        self.assertEqual(out["zone_enumeration_risk"], "baixo")


class DnsResolverCnameTests(unittest.TestCase):
    def test_resolver_consistency_ok(self):
        out = dns_mod.dns_resolver_consistency("example.com", "A", FETCH)
        self.assertTrue(out["consistent"])

    def test_resolver_consistency_diverge(self):
        out = dns_mod.dns_resolver_consistency("example.com", "MX", FETCH)
        self.assertFalse(out["consistent"])
        self.assertEqual(out["only_cloudflare"], ["20 mail2.example.com"])

    def test_resolver_disagreement_report(self):
        out = dns_mod.dns_resolver_disagreement_report("example.com", ["A", "MX"], FETCH)
        self.assertEqual(out["disagreement_count"], 1)
        self.assertEqual(out["disagreements"][0]["record_type"], "MX")
        self.assertFalse(out["consistent"])

    def test_resolver_disagreement_empty_types(self):
        with self.assertRaises(ValidationError):
            dns_mod.dns_resolver_disagreement_report("example.com", [], FETCH)

    def test_cname_target_reputation_known(self):
        out = dns_mod.dns_cname_target_reputation("old-app.herokuapp.com", FETCH)
        self.assertEqual(out["provider"], "Heroku")
        self.assertTrue(out["dangling"])

    def test_cname_target_reputation_unknown_alive(self):
        out = dns_mod.dns_cname_target_reputation("example.com", FETCH)
        self.assertEqual(out["reputation"], "não identificado")
        self.assertTrue(out["resolves"])

    def test_cname_external_dependency(self):
        out = dns_mod.dns_cname_external_dependency("old.example.com", FETCH)
        self.assertEqual(out["external_dependencies"], ["old-app.herokuapp.com"])
        self.assertTrue(out["has_external_dependency"])

    def test_cname_external_dependency_internal(self):
        fetch = make_fetch(doh={**DOH, ("www.example.com", "CNAME"): (0, [("example.com", 300)])})
        out = dns_mod.dns_cname_external_dependency("www.example.com", fetch)
        self.assertFalse(out["has_external_dependency"])


class DnsPtrSoaTests(unittest.TestCase):
    def test_ptr_consistency_ip(self):
        out = dns_mod.dns_ptr_consistency_check("93.184.216.34", FETCH)
        self.assertTrue(out["all_confirmed"])
        self.assertEqual(out["checks"][0]["ptr"], "example.com")

    def test_ptr_consistency_domain(self):
        out = dns_mod.dns_ptr_consistency_check("example.com", FETCH)
        self.assertEqual(out["checked"], 2)
        self.assertTrue(out["all_confirmed"])

    def test_ptr_no_ptr(self):
        out = dns_mod.dns_ptr_consistency_check("192.0.2.10", FETCH)
        self.assertFalse(out["all_confirmed"])
        self.assertIsNone(out["checks"][0]["ptr"])

    def test_soa_serial_monitor_increase(self):
        out = dns_mod.dns_soa_serial_monitor("example.com", 2026120600, FETCH)
        self.assertEqual(out["change"], "aumento")
        self.assertEqual(out["delta"], 1)
        self.assertTrue(out["changed"])

    def test_soa_serial_monitor_first(self):
        out = dns_mod.dns_soa_serial_monitor("example.com", None, FETCH)
        self.assertEqual(out["change"], "primeira observação")
        self.assertIsNone(out["previous_serial"])

    def test_soa_serial_monitor_decrease(self):
        out = dns_mod.dns_soa_serial_monitor("example.com", {"serial": 2026120602}, FETCH)
        self.assertEqual(out["change"], "diminuição")

    def test_soa_timer_healthy(self):
        out = dns_mod.dns_soa_timer_analysis(
            "ns.example.com host.example.com 2026120601 7200 3600 1209600 300", FETCH)
        self.assertTrue(out["healthy"])

    def test_soa_timer_issues(self):
        out = dns_mod.dns_soa_timer_analysis(
            "ns.example.com host.example.com 1 3600 7200 1800 60", FETCH)
        self.assertEqual(out["issue_count"], 3)
        self.assertFalse(out["healthy"])

    def test_soa_timer_invalid(self):
        with self.assertRaises(ValidationError):
            dns_mod.dns_soa_timer_analysis("registro curto", FETCH)


class DnsScoreTests(unittest.TestCase):
    def test_ipv6_readiness(self):
        out = dns_mod.dns_ipv6_readiness_score("example.com", FETCH)
        self.assertEqual(out["score"], 65)
        self.assertEqual(out["grade"], "parcial")
        self.assertTrue(out["apex_aaaa"])
        self.assertEqual(out["mx_aaaa"]["with"], 1)

    def test_mail_security_score(self):
        out = dns_mod.dns_mail_security_score("example.com", FETCH)
        self.assertEqual(out["score"], 85)
        self.assertEqual(out["grade"], "bom")
        self.assertEqual(out["breakdown"]["spf"], 20)
        self.assertEqual(out["breakdown"]["dmarc"], 25)

    def test_mail_security_score_bare(self):
        fetch = make_fetch(mta_sts="404")
        out = dns_mod.dns_mail_security_score("bare.example.com", fetch)
        self.assertEqual(out["score"], 0)
        self.assertEqual(out["grade"], "fraco")

    def test_mta_sts_fetch(self):
        out = dns_mod.dns_mta_sts_policy_fetch("example.com", FETCH)
        self.assertTrue(out["present"])
        self.assertEqual(out["mode"], "enforce")
        self.assertEqual(out["mx"], ["mail.example.com"])
        self.assertEqual(out["max_age"], 86400)

    def test_mta_sts_missing(self):
        out = dns_mod.dns_mta_sts_policy_fetch("bare.example.com", make_fetch(mta_sts="404"))
        self.assertFalse(out["present"])
        self.assertIsNone(out["mode"])

    def test_tls_rpt_parse_record(self):
        out = dns_mod.dns_tls_rpt_parse("v=TLSRPTv1; rua=mailto:tls@example.com", FETCH)
        self.assertEqual(out["rua"], ["mailto:tls@example.com"])
        self.assertTrue(out["has_rua"])

    def test_tls_rpt_parse_domain(self):
        out = dns_mod.dns_tls_rpt_parse("example.com", FETCH)
        self.assertEqual(out["rua"], ["mailto:tls@example.com"])

    def test_tls_rpt_missing(self):
        with self.assertRaises(ValidationError):
            dns_mod.dns_tls_rpt_parse("bare.example.com", FETCH)

    def test_cname_loop_detect(self):
        out = dns_mod.dns_cname_loop_detect("a.loop.test", FETCH)
        self.assertTrue(out["has_loop"])
        self.assertEqual(out["loop_at"], "a.loop.test")
        self.assertEqual(out["loop"], ["a.loop.test", "b.loop.test"])
        self.assertEqual(out["chain"], ["b.loop.test", "a.loop.test"])

    def test_cname_loop_none(self):
        out = dns_mod.dns_cname_loop_detect("old.example.com", FETCH)
        self.assertFalse(out["has_loop"])
        self.assertEqual(out["chain"], ["old-app.herokuapp.com"])


# ---------------------------------------------------------------------------
# Subdomínios


class SubdomainCorrelateTests(unittest.TestCase):
    def test_ct_correlate(self):
        out = sub_mod.subdomain_ct_correlate(
            "example.com",
            ["www.example.com", "api.example.com", "old.example.com"],
            ["www.example.com", "mail.example.com"])
        self.assertEqual(out["both"], ["www.example.com"])
        self.assertEqual(out["ct_only"], ["api.example.com", "old.example.com"])
        self.assertEqual(out["passive_only"], ["mail.example.com"])
        self.assertEqual(out["provenance"]["www.example.com"], ["ct", "passive"])
        self.assertEqual(out["overlap_ratio"], 0.25)

    def test_ct_correlate_dict_entries(self):
        out = sub_mod.subdomain_ct_correlate(
            "example.com",
            [{"name": "www.example.com"}, {"subdomain": "api.example.com"}],
            [{"hostname": "www.example.com"}, "other.org"])
        self.assertEqual(out["ct_count"], 2)
        self.assertEqual(out["passive_count"], 1)

    def test_dns_passive_enumerate(self):
        records = [
            {"name": "www.example.com", "type": "A"},
            {"name": "www.example.com", "type": "AAAA"},
            {"name": "api.example.com", "type": "A"},
            {"name": "other.org", "type": "A"},
        ]
        out = sub_mod.subdomain_dns_passive_enumerate(records, "example.com")
        self.assertEqual(out["subdomains"], ["api.example.com", "www.example.com"])
        self.assertEqual(out["observations"]["www.example.com"], 2)
        self.assertEqual(out["by_type"]["A"], ["api.example.com", "www.example.com"])

    def test_dns_passive_enumerate_invalid(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_dns_passive_enumerate(["não é dict"], "example.com")


class SubdomainLabelTests(unittest.TestCase):
    def test_label_mutation(self):
        out = sub_mod.subdomain_label_mutation("web", "example.com")
        self.assertIn("web-dev.example.com", out)
        self.assertIn("web2.example.com", out)
        self.assertIn("dev-web.example.com", out)
        self.assertNotIn("web.example.com", out)

    def test_label_mutation_no_domain(self):
        out = sub_mod.subdomain_label_mutation("web")
        self.assertIn("web01", out)
        self.assertIn("staging-web", out)

    def test_label_mutation_invalid(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_label_mutation("rótulo inválido!")

    def test_environment_guess(self):
        self.assertEqual(sub_mod.subdomain_environment_guess("dev-api.example.com")["environment"], "development")
        self.assertEqual(sub_mod.subdomain_environment_guess("staging.example.com")["environment"], "staging")
        self.assertEqual(sub_mod.subdomain_environment_guess("prod-db.example.com")["environment"], "production")
        self.assertEqual(sub_mod.subdomain_environment_guess("api.example.com")["environment"], "unknown")

    def test_service_guess(self):
        self.assertEqual(sub_mod.subdomain_service_guess("mail.example.com")["service"], "email")
        self.assertEqual(sub_mod.subdomain_service_guess("vpn.example.com")["service"], "vpn")
        self.assertEqual(sub_mod.subdomain_service_guess("api.example.com")["service"], "api")
        self.assertEqual(sub_mod.subdomain_service_guess("zzq.example.com")["service"], "unknown")


class SubdomainResolveTests(unittest.TestCase):
    def test_ip_cluster(self):
        out = sub_mod.subdomain_ip_cluster(
            ["www.example.com", "api.example.com", "mail.example.com"], FETCH)
        self.assertEqual(out["clusters"]["93.184.216.34"], ["api.example.com", "www.example.com"])
        self.assertEqual(out["shared_ip_count"], 1)
        self.assertEqual(out["unresolved"], [])

    def test_cname_cluster(self):
        out = sub_mod.subdomain_cname_cluster(
            ["old.example.com", "dead.example.com", "www.example.com"], FETCH)
        self.assertEqual(out["clusters"]["old-app.herokuapp.com"], ["old.example.com"])
        self.assertEqual(out["without_cname"], ["www.example.com"])

    def test_takeover_risk_high(self):
        out = sub_mod.subdomain_takeover_risk_score("old.example.com", FETCH)
        self.assertEqual(out["score"], 90)
        self.assertEqual(out["level"], "alto")
        self.assertEqual(out["service"], "Heroku")
        self.assertTrue(out["nxdomain"])

    def test_takeover_risk_none(self):
        out = sub_mod.subdomain_takeover_risk_score("www.example.com", FETCH)
        self.assertEqual(out["score"], 0)
        self.assertEqual(out["level"], "baixo")
        self.assertIsNone(out["cname_target"])

    def test_cname_target_alive_dead(self):
        out = sub_mod.subdomain_cname_target_alive("old-app.herokuapp.com", FETCH)
        self.assertFalse(out["alive"])
        self.assertEqual(out["state"], "morto (NXDOMAIN)")

    def test_cname_target_alive_live(self):
        out = sub_mod.subdomain_cname_target_alive("example.com", FETCH)
        self.assertTrue(out["alive"])
        self.assertEqual(out["state"], "vivo")

    def test_nxdomain_rate(self):
        out = sub_mod.subdomain_nxdomain_rate(
            ["www.example.com", "nope.example.com", "alsono.example.com"], FETCH)
        self.assertEqual(out["nxdomain_count"], 2)
        self.assertAlmostEqual(out["nxdomain_rate"], 0.667, places=3)

    def test_nxdomain_rate_empty(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_nxdomain_rate([], FETCH)

    def test_wildcard_scope_none(self):
        out = sub_mod.subdomain_wildcard_scope("example.com", FETCH, probes=2)
        self.assertFalse(out["wildcard"])
        self.assertEqual(out["scope"], "sem wildcard")
        self.assertTrue(out["scopes"]["depth_1"]["probes"][0]["probe"].startswith("gbg-"))


class SubdomainSnapshotTests(unittest.TestCase):
    def test_depth_distribution(self):
        out = sub_mod.subdomain_depth_distribution(
            ["a.example.com", "a.b.example.com", "x.y.z.example.com"], "example.com")
        self.assertEqual(out["distribution"], {"1": 1, "2": 1, "3": 1})
        self.assertEqual(out["max_depth"], 3)

    def test_new_detect(self):
        out = sub_mod.subdomain_new_detect(
            ["www.example.com", "api.example.com"],
            ["www.example.com", "api.example.com", "mail.example.com"])
        self.assertEqual(out["new"], ["mail.example.com"])
        self.assertEqual(out["new_count"], 1)

    def test_removed_detect(self):
        out = sub_mod.subdomain_removed_detect(
            ["www.example.com", "api.example.com", "old.example.com"],
            ["www.example.com"])
        self.assertEqual(out["removed"], ["api.example.com", "old.example.com"])
        self.assertEqual(out["removed_count"], 2)

    def test_snapshot_summary(self):
        out = sub_mod.subdomain_snapshot_summary(
            ["www.example.com", "dev.api.example.com", "mail.example.com"], "example.com")
        self.assertEqual(out["total"], 3)
        self.assertEqual(out["depth"]["max"], 2)
        self.assertEqual(out["environments"]["development"], 1)
        self.assertEqual(out["services"]["email"], 1)
        self.assertEqual({item["label"] for item in out["top_labels"]}, {"www", "dev", "api", "mail"})


class SubdomainCertCloudTests(unittest.TestCase):
    def test_cert_coverage(self):
        out = sub_mod.subdomain_cert_coverage(
            ["www.example.com", "mail.example.com", "a.b.c.example.com"],
            "example.com", FETCH)
        self.assertEqual(out["covered"], ["mail.example.com", "www.example.com"])
        self.assertEqual(out["uncovered"], ["a.b.c.example.com"])
        self.assertAlmostEqual(out["coverage"], 0.667, places=3)

    def test_cloud_service_detect_heroku(self):
        out = sub_mod.subdomain_cloud_service_detect("old.example.com", FETCH)
        self.assertTrue(out["cloud"])
        self.assertEqual(out["provider"], "Heroku")
        self.assertEqual(out["kind"], "paas")

    def test_cloud_service_detect_explicit_cname(self):
        out = sub_mod.subdomain_cloud_service_detect(
            "files.example.com", FETCH, cname="bucket.s3.amazonaws.com")
        self.assertEqual(out["provider"], "Amazon AWS")
        self.assertEqual(out["kind"], "cloud")

    def test_cloud_service_detect_none(self):
        out = sub_mod.subdomain_cloud_service_detect("www.example.com", FETCH)
        self.assertFalse(out["cloud"])
        self.assertIsNone(out["provider"])

    def test_saas_fingerprint(self):
        out = sub_mod.subdomain_saas_fingerprint("help.zendesk.com")
        self.assertEqual(out["saas"], "Zendesk")
        self.assertTrue(out["identified"])

    def test_saas_fingerprint_unknown(self):
        out = sub_mod.subdomain_saas_fingerprint("x.example.com")
        self.assertIsNone(out["saas"])
        self.assertFalse(out["identified"])

    def test_dns_record_profile_direct(self):
        out = sub_mod.subdomain_dns_record_profile("www.example.com", FETCH)
        self.assertEqual(out["profile"], "direct")
        self.assertTrue(out["has_a"])
        self.assertTrue(out["has_aaaa"])

    def test_dns_record_profile_cname(self):
        out = sub_mod.subdomain_dns_record_profile("old.example.com", FETCH)
        self.assertEqual(out["profile"], "cname")
        self.assertTrue(out["has_cname"])


class SubdomainWordlistTests(unittest.TestCase):
    def test_wordlist_rank(self):
        ranked = sub_mod.subdomain_wordlist_rank(
            ["www", "api", "mail", "zzz"],
            ["www.example.com", "api.example.com", "www.example.com"])
        self.assertEqual(ranked[0]["word"], "www")
        self.assertEqual(ranked[0]["count"], 2)
        self.assertEqual(ranked[-1]["word"], "zzz")
        self.assertEqual(ranked[-1]["count"], 0)

    def test_wordlist_rank_empty(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_wordlist_rank([], ["www.example.com"])

    def test_common_labels(self):
        out = sub_mod.subdomain_common_labels(
            ["www.example.com", "www.example.com", "api.example.com"], top_n=2, domain="example.com")
        self.assertEqual(out[0], {"label": "www", "count": 2})
        self.assertEqual(len(out), 2)

    def test_common_labels_invalid_top_n(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_common_labels(["www.example.com"], top_n=0)


class SubdomainLexicalTests(unittest.TestCase):
    def test_label_entropy_low(self):
        out = sub_mod.subdomain_label_entropy("www")
        self.assertEqual(out["entropy"], 0.0)
        self.assertFalse(out["suspicious"])

    def test_label_entropy_high(self):
        out = sub_mod.subdomain_label_entropy("xk9q2z7m4p1w8r5t6y3u0a")
        self.assertTrue(out["suspicious"])
        self.assertGreater(out["entropy"], 4.0)

    def test_label_entropy_empty(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_label_entropy("")

    def test_numeric_pattern(self):
        out = sub_mod.subdomain_numeric_pattern("srv01.example.com", "example.com")
        self.assertTrue(out["has_numeric"])
        self.assertEqual(out["patterns"][0]["number"], 1)
        self.assertEqual(out["patterns"][0]["kind"], "numbered")
        self.assertTrue(out["sequential_hint"])

    def test_numeric_pattern_none(self):
        out = sub_mod.subdomain_numeric_pattern("api.example.com", "example.com")
        self.assertFalse(out["has_numeric"])
        self.assertIsNone(out["max_number"])

    def test_geo_hint(self):
        out = sub_mod.subdomain_geo_hint("sao-api.example.com", "example.com")
        self.assertTrue(out["has_geo_hint"])
        self.assertIn("São Paulo, Brasil", out["regions"])
        self.assertIn("br", out["codes"])

    def test_geo_hint_none(self):
        out = sub_mod.subdomain_geo_hint("api.example.com", "example.com")
        self.assertFalse(out["has_geo_hint"])

    def test_language_detect_pt(self):
        out = sub_mod.subdomain_language_detect("suporte.example.com", "example.com")
        self.assertEqual(out["language"], "pt")

    def test_language_detect_en(self):
        out = sub_mod.subdomain_language_detect("support.example.com", "example.com")
        self.assertEqual(out["language"], "en")

    def test_language_detect_unknown(self):
        out = sub_mod.subdomain_language_detect("zzq.example.com", "example.com")
        self.assertEqual(out["language"], "unknown")


class SubdomainMiscTests(unittest.TestCase):
    def test_typosquat_variants(self):
        out = sub_mod.subdomain_typosquat_variants("api.example.com", "example.com")
        self.assertIn("apii", out["variants"])  # duplicação
        self.assertIn("aip", out["variants"])  # transposição
        self.assertIn("ap", out["variants"])  # omissão
        self.assertNotIn("api", out["variants"])
        self.assertTrue(all(item.endswith(".example.com") for item in out["full_variants"]))
        self.assertEqual(out["variant_count"], len(out["variants"]))

    def test_http_redirect_map_chain(self):
        out = sub_mod.subdomain_http_redirect_map([
            {"source": "www.example.com", "target": "example.com", "status": 301},
            {"source": "example.com", "target": "www.example.com", "status": 302},
        ])
        self.assertEqual(out["loop_count"], 2)
        self.assertEqual(out["map"]["www.example.com"]["target"], "example.com")

    def test_http_redirect_map_invalid_status(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_http_redirect_map(
                [{"source": "a.example.com", "target": "b.example.com", "status": 200}])

    def test_takeover_evidence_bundle(self):
        out = sub_mod.subdomain_takeover_evidence_bundle("old.example.com", FETCH)
        self.assertEqual(out["verdict"], "takeover provável")
        self.assertEqual(out["risk"]["level"], "alto")
        self.assertFalse(out["target_alive"]["alive"])
        self.assertEqual(out["profile"]["profile"], "cname")

    def test_enum_source_merge(self):
        out = sub_mod.subdomain_enum_source_merge({
            "ct": ["www.example.com", "api.example.com"],
            "passive": ["www.example.com", "mail.example.com"],
        })
        self.assertEqual(out["count"], 3)
        self.assertEqual(out["provenance"]["www.example.com"], ["ct", "passive"])
        self.assertEqual(out["multi_source"], ["www.example.com"])

    def test_enum_source_merge_empty(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_enum_source_merge({})

    def test_enum_coverage_score(self):
        out = sub_mod.subdomain_enum_coverage_score({
            "ct": ["www.example.com", "api.example.com"],
            "passive": ["www.example.com", "mail.example.com", "a.b.example.com",
                        "cdn.example.com"],
        }, expected_depth=2)
        self.assertEqual(out["score"], 54)
        self.assertEqual(out["grade"], "média")
        self.assertEqual(out["max_depth"], 2)

    def test_enum_wordlist_coverage(self):
        out = sub_mod.subdomain_enum_wordlist_coverage(
            ["www", "api", "mail", "zzz"],
            ["www.example.com", "api.example.com"], "example.com")
        self.assertEqual(out["hit"], ["api", "www"])
        self.assertEqual(out["missed"], ["mail", "zzz"])
        self.assertEqual(out["coverage"], 0.5)

    def test_enum_wordlist_coverage_empty(self):
        with self.assertRaises(ValidationError):
            sub_mod.subdomain_enum_wordlist_coverage([], ["www.example.com"])


if __name__ == "__main__":
    unittest.main()
