"""Testes do lote B01 (OSINT domínio) — fixtures sintéticas, sem rede."""

import base64
import hashlib
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_domain
from garbage_intel.net import FetchResult


def result(url, status, body, headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return FetchResult(url, url, status, headers or {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def rdap_fixture(domain="example.com", registrar="Example Registrar, Inc.", created="2020-01-15T00:00:00Z",
                 expires="2027-01-15T00:00:00Z", statuses=("active", "clientTransferProhibited"),
                 nameservers=("ns1.example.net", "ns2.example.net")):
    return {
        "objectClassName": "domain",
        "handle": "123-EXAMPLE",
        "ldhName": domain,
        "status": list(statuses),
        "events": [
            {"eventAction": "registration", "eventDate": created},
            {"eventAction": "last changed", "eventDate": "2025-06-01T10:00:00Z"},
            {"eventAction": "expiration", "eventDate": expires},
        ],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", registrar]]]},
            {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Team"],
             ["email", {}, "text", "abuse@example-registrar.test"],
             ["url", {}, "text", "https://example-registrar.test/abuse"]]]},
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Fulano de Tal"],
             ["email", {}, "text", "fulano@exemplo.test"]]]},
            {"roles": ["technical"], "vcardArray": ["vcard", [["fn", {}, "text", "Tecnico Tal"]]]},
        ],
        "nameservers": [{"ldhName": name} for name in nameservers],
    }


RDAP = rdap_fixture()
RDAP_NEW = rdap_fixture(domain="novo.test", created="2026-11-20T00:00:00Z",
                        expires="2027-11-20T00:00:00Z", statuses=("active",))
RDAP_PRIVACY = rdap_fixture(registrar="Domains By Proxy, LLC")
RDAP_BR = rdap_fixture(domain="example.br", registrar="Registro.br")
REF = "2026-12-06"

DOH_TYPES = {"A": 1, "AAAA": 28, "NS": 2, "MX": 15, "TXT": 16}

CRTSH = [
    {"issuer_name": "C=US, O=Let's Encrypt", "common_name": "example.com",
     "not_before": "2020-01-20T00:00:00Z", "not_after": "2020-04-19T00:00:00Z",
     "name_value": "example.com\nwww.example.com"},
    {"issuer_name": "C=US, O=Let's Encrypt", "common_name": "example.com",
     "not_before": "2026-11-01T00:00:00Z", "not_after": "2027-01-30T00:00:00Z",
     "name_value": "example.com"},
]

WAYBACK = [["timestamp", "original", "statuscode"],
           ["20200201000000", "http://example.com/", "200"],
           ["20210101000000", "http://example.com/", "200"]]


def make_fetch(rdap=None, doh=None, crtsh=None, wayback=None):
    rdap = rdap if rdap is not None else {"example.com": RDAP}
    doh = doh or {}

    def fetch(url, **options):
        host = urlsplit(url).hostname or ""
        if host == "rdap.org":
            domain = urlsplit(url).path.rsplit("/domain/", 1)[-1]
            if domain in rdap:
                return result(url, 200, rdap[domain])
            return result(url, 404, b"{}")
        if host == "crt.sh":
            return result(url, 200, crtsh if crtsh is not None else CRTSH)
        if host == "web.archive.org":
            return result(url, 200, wayback if wayback is not None else WAYBACK)
        if host == "cloudflare-dns.com":
            query = parse_qs(urlsplit(url).query)
            name, kind = query["name"][0], query["type"][0]
            answers = [{"name": name, "type": DOH_TYPES[kind], "TTL": 300, "data": data}
                       for data in doh.get((name, kind), [])]
            if name.startswith("gbg-") and kind == "A":
                answers = [{"name": name, "type": 1, "TTL": 300, "data": "198.51.100.10"}]
            return result(url, 200, {"Status": 0, "Answer": answers})
        raise AssertionError(f"host inesperado no fake FETCH: {host}")

    return fetch


class RdapTests(unittest.TestCase):
    def test_entity_roles_sem_dados_pessoais(self):
        out = osint_domain.rdap_entity_roles(RDAP)
        self.assertIn("registrant", out["roles"])
        self.assertIn("abuse", out["roles"])
        self.assertEqual(out["role_count"]["registrar"], 1)
        self.assertNotIn("Fulano", json.dumps(out))
        self.assertNotIn("fulano@", json.dumps(out))

    def test_entity_roles_via_fetch(self):
        out = osint_domain.rdap_entity_roles("example.com", fetcher=make_fetch())
        self.assertEqual(out["domain"], "example.com")
        self.assertEqual(out["total_entities"], 4)

    def test_entity_roles_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.rdap_entity_roles("")

    def test_status_codes_interpretados(self):
        out = osint_domain.rdap_status_codes(RDAP)
        by_code = {item["code"]: item for item in out["interpreted"]}
        self.assertEqual(by_code["clienttransferprohibited"]["category"], "locked")
        self.assertIn("trava", by_code["clienttransferprohibited"]["description"].lower())
        self.assertEqual(by_code["active"]["category"], "active")

    def test_status_codes_desconhecido(self):
        out = osint_domain.rdap_status_codes({"ldhName": "example.com", "status": ["weirdstatus"]})
        self.assertEqual(out["interpreted"][0]["category"], "unknown")

    def test_lock_status(self):
        out = osint_domain.domain_lock_status(RDAP)
        self.assertTrue(out["transfer_locked"])
        self.assertTrue(out["locked"])
        self.assertFalse(out["update_locked"])

    def test_expiry_window(self):
        out = osint_domain.domain_expiry_window(RDAP, reference_date=REF)
        self.assertEqual(out["days_to_expiry"], 40)
        self.assertEqual(out["expires"], "2027-01-15")
        self.assertEqual(out["windows"]["grace"]["end"], "2027-02-14")
        self.assertEqual(out["windows"]["redemption"]["end"], "2027-03-16")

    def test_expiry_window_sem_expiracao(self):
        data = dict(RDAP)
        data["events"] = [{"eventAction": "registration", "eventDate": "2020-01-15T00:00:00Z"}]
        out = osint_domain.domain_expiry_window(data, reference_date=REF)
        self.assertIsNone(out["days_to_expiry"])
        self.assertEqual(out["stage"], "unknown")

    def test_abuse_contact_extract(self):
        out = osint_domain.domain_abuse_contact_extract(RDAP)
        self.assertEqual(out["abuse_email"], "abuse@example-registrar.test")
        self.assertEqual(out["abuse_url"], "https://example-registrar.test/abuse")
        self.assertTrue(out["has_abuse_contact"])

    def test_abuse_contact_sem_abuse(self):
        data = dict(RDAP)
        data["entities"] = [data["entities"][0]]
        out = osint_domain.domain_abuse_contact_extract(data)
        self.assertFalse(out["has_abuse_contact"])
        self.assertIsNone(out["abuse_email"])

    def test_contact_role_summary(self):
        out = osint_domain.domain_contact_role_summary(RDAP)
        self.assertEqual(out["roles"], {"abuse": 1, "registrar": 1, "registrant": 1, "technical": 1})
        self.assertTrue(out["has_abuse"])
        self.assertNotIn("Fulano", json.dumps(out))

    def test_contact_role_summary_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_contact_role_summary("example.com")

    def test_lifecycle_stage_redemption(self):
        data = rdap_fixture(statuses=("redemptionPeriod",))
        out = osint_domain.domain_lifecycle_stage(data, reference_date=REF)
        self.assertEqual(out["stage"], "redemption")

    def test_lifecycle_stage_expired(self):
        data = rdap_fixture(expires="2026-01-01T00:00:00Z", statuses=("active",))
        out = osint_domain.domain_lifecycle_stage(data, reference_date=REF)
        self.assertEqual(out["stage"], "expired")
        self.assertEqual(out["days_to_expiry"], -339)

    def test_renewal_risk_medium(self):
        out = osint_domain.domain_renewal_risk(RDAP, reference_date=REF)
        self.assertEqual(out["risk"], "medium")
        self.assertEqual(out["risk_score"], 45)
        self.assertIn("renovação automática desconhecida", " ".join(out["reasons"]))

    def test_renewal_risk_critical_expirado(self):
        data = rdap_fixture(expires="2026-01-01T00:00:00Z")
        out = osint_domain.domain_renewal_risk(data, reference_date=REF)
        self.assertEqual(out["risk"], "critical")

    def test_transfer_lock_60_dias(self):
        out = osint_domain.domain_transfer_lock_check(RDAP_NEW, reference_date=REF)
        self.assertTrue(out["locked_60_days"])
        self.assertFalse(out["transfer_allowed"])
        self.assertEqual(out["days_since_creation"], 16)

    def test_transfer_lock_livre(self):
        out = osint_domain.domain_transfer_lock_check(RDAP, reference_date=REF)
        self.assertFalse(out["locked_60_days"])
        self.assertFalse(out["transfer_allowed"])  # trava de status permanece

    def test_age_score(self):
        out = osint_domain.domain_age_score(RDAP, reference_date=REF)
        self.assertEqual(out["score"], 90)
        self.assertEqual(out["band"], "5+ anos")
        self.assertGreater(out["age_days"], 2000)

    def test_age_score_sem_criacao(self):
        out = osint_domain.domain_age_score({"ldhName": "example.com", "events": []})
        self.assertIsNone(out["score"])
        self.assertEqual(out["band"], "unknown")

    def test_whois_privacy_detect(self):
        out = osint_domain.domain_whois_privacy_detect(RDAP_PRIVACY)
        self.assertTrue(out["privacy_detected"])
        self.assertIn("domains by proxy", out["markers"])

    def test_whois_privacy_nao_detectado(self):
        out = osint_domain.domain_whois_privacy_detect(RDAP)
        self.assertFalse(out["privacy_detected"])

    def test_registration_pattern_score(self):
        out = osint_domain.domain_registration_pattern_score(RDAP, reference_date=REF)
        self.assertEqual(out["score"], 15)  # só registrador desconhecido
        self.assertEqual(out["registrar"], "Example Registrar, Inc.")

    def test_registration_country_hint(self):
        out = osint_domain.domain_registration_country_hint(RDAP_BR)
        self.assertEqual(out["country"], "BR")
        self.assertEqual(out["confidence"], "alta")

    def test_registration_country_hint_desconhecido(self):
        out = osint_domain.domain_registration_country_hint(RDAP)
        self.assertIsNone(out["country"])

    def test_expiry_calendar(self):
        out = osint_domain.domain_expiry_calendar([RDAP_NEW, RDAP], reference_date=REF)
        self.assertEqual(out["entries"][0]["domain"], "example.com")
        self.assertEqual(out["expiring_in_30_days_count"], 0)
        self.assertEqual(out["total"], 2)

    def test_expiry_calendar_via_fetch(self):
        fetch = make_fetch(rdap={"example.com": RDAP})
        out = osint_domain.domain_expiry_calendar(["example.com"], fetcher=fetch, reference_date=REF)
        self.assertEqual(out["entries"][0]["days_to_expiry"], 40)

    def test_date_consistency_offline(self):
        out = osint_domain.domain_registration_date_consistency(
            RDAP, ct_first_seen="2020-01-20", wayback_first_seen="2020-02-01")
        self.assertTrue(out["consistent"])
        self.assertEqual(out["spread_days"], 17)
        self.assertEqual(out["sources_seen"], 3)

    def test_date_consistency_via_fetch(self):
        out = osint_domain.domain_registration_date_consistency("example.com", fetcher=make_fetch())
        self.assertTrue(out["consistent"])
        self.assertEqual(out["dates"]["ct_first_seen"], "2020-01-20")
        self.assertEqual(out["dates"]["wayback_first_seen"], "2020-02-01")

    def test_date_consistency_inconsistente(self):
        out = osint_domain.domain_registration_date_consistency(
            RDAP, ct_first_seen="2019-01-01", wayback_first_seen="2020-02-01")
        self.assertFalse(out["consistent"])
        self.assertIn("anterior", " ".join(out["notes"]))


class TldLabelIdnTests(unittest.TestCase):
    def test_tld_profile_com(self):
        out = osint_domain.domain_tld_profile("example.com")
        self.assertEqual(out["type"], "gTLD")
        self.assertEqual(out["registry"], "Verisign")

    def test_tld_profile_br(self):
        out = osint_domain.domain_tld_profile("br")
        self.assertEqual(out["type"], "ccTLD")
        self.assertIn("CPF", out["rules"])

    def test_tld_profile_generico(self):
        out = osint_domain.domain_tld_profile("example.zzz")
        self.assertFalse(out["curated"])
        self.assertEqual(out["type"], "gTLD")

    def test_tld_profile_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_tld_profile("123")

    def test_label_analysis(self):
        out = osint_domain.domain_label_analysis("test-123.example.com")
        self.assertEqual(out["label_count"], 3)
        self.assertEqual(out["digit_count"], 3)
        self.assertEqual(out["hyphen_count"], 1)
        self.assertGreater(out["entropy"], 0)
        self.assertEqual(out["sld"], "example")

    def test_label_analysis_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_label_analysis("")

    def test_unicode_confusables(self):
        out = osint_domain.domain_unicode_confusables("exаmple.com")  # 'а' cirílico
        self.assertTrue(out["has_confusables"])
        self.assertEqual(out["confusable_count"], 1)
        self.assertEqual(out["confusables"][0]["ascii_lookalike"], "a")
        self.assertEqual(out["ascii_lookalike"], "example.com")

    def test_unicode_confusables_limpo(self):
        out = osint_domain.domain_unicode_confusables("example.com")
        self.assertFalse(out["has_confusables"])

    def test_punycode_decode(self):
        out = osint_domain.domain_punycode_decode("xn--bcher-kva.example")
        self.assertEqual(out["decoded"], "bücher.example")
        self.assertTrue(out["was_punycode"])

    def test_punycode_decode_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_punycode_decode("xn--.example")

    def test_punycode_encode(self):
        out = osint_domain.domain_punycode_encode("bücher.example")
        self.assertEqual(out["encoded"], "xn--bcher-kva.example")
        self.assertTrue(out["was_unicode"])

    def test_punycode_encode_ascii(self):
        out = osint_domain.domain_punycode_encode("example.com")
        self.assertFalse(out["was_unicode"])
        self.assertEqual(out["encoded"], "example.com")

    def test_sld_extract(self):
        out = osint_domain.domain_sld_extract("www.example.co.uk")
        self.assertEqual(out["registrable"], "example.co.uk")
        self.assertEqual(out["subdomain"], "www")
        self.assertEqual(out["public_suffix"], "co.uk")

    def test_public_suffix_lookup(self):
        out = osint_domain.domain_public_suffix_lookup("example.com.br")
        self.assertEqual(out["public_suffix"], "com.br")
        self.assertEqual(out["registrable"], "example.com.br")
        self.assertFalse(out["is_public_suffix"])

    def test_public_suffix_e_o_proprio_sufixo(self):
        out = osint_domain.domain_public_suffix_lookup("com.br")
        self.assertTrue(out["is_public_suffix"])

    def test_subdomain_depth(self):
        out = osint_domain.domain_subdomain_depth("a.b.example.com")
        self.assertEqual(out["depth"], 2)
        self.assertEqual(out["subdomain_labels"], ["a", "b"])
        self.assertFalse(out["is_apex"])

    def test_subdomain_depth_apex(self):
        out = osint_domain.domain_subdomain_depth("example.com")
        self.assertEqual(out["depth"], 0)
        self.assertTrue(out["is_apex"])

    def test_parse_fqdn(self):
        out = osint_domain.domain_parse_fqdn("www.example.com")
        self.assertTrue(out["valid"])
        self.assertEqual(out["tld"], "com")
        self.assertEqual(out["registrable"], "example.com")

    def test_parse_fqdn_erros(self):
        for bad in ["", "example", "exa mple.com", "-bad.example.com", "example.1",
                    "a" * 64 + ".example.com"]:
            with self.assertRaises(ValidationError, msg=bad):
                osint_domain.domain_parse_fqdn(bad)

    def test_ds_digest_verify_ok(self):
        pubkey = base64.b64encode(b"testkey123").decode()
        dnskey = {"flags": 257, "protocol": 3, "algorithm": 8, "public_key": pubkey}
        rdata = (257).to_bytes(2, "big") + bytes([3, 8]) + b"testkey123"
        tag = 0
        for index, byte in enumerate(rdata):
            tag += byte << 8 if index % 2 == 0 else byte
        tag += (tag >> 16) & 0xFFFF
        tag &= 0xFFFF
        ds = {"key_tag": tag, "algorithm": 8, "digest_type": 2,
              "digest": hashlib.sha256(rdata).hexdigest()}
        out = osint_domain.domain_ds_digest_verify(ds, dnskey)
        self.assertTrue(out["match"])
        self.assertTrue(out["key_tag_match"])
        self.assertEqual(out["computed_key_tag"], tag)

    def test_ds_digest_verify_mismatch(self):
        dnskey = {"flags": 257, "protocol": 3, "algorithm": 8,
                  "public_key": base64.b64encode(b"testkey123").decode()}
        ds = {"key_tag": 0, "algorithm": 8, "digest_type": 2, "digest": "00" * 32}
        out = osint_domain.domain_ds_digest_verify(ds, dnskey)
        self.assertFalse(out["match"])

    def test_ds_digest_verify_tipo_invalido(self):
        dnskey = {"flags": 257, "protocol": 3, "algorithm": 8,
                  "public_key": base64.b64encode(b"x").decode()}
        with self.assertRaises(ValidationError):
            osint_domain.domain_ds_digest_verify({"digest_type": 3, "digest": "aa"}, dnskey)

    def test_org_normalize(self):
        out = osint_domain.domain_registrant_org_normalize("Exemplo Comércio Ltda.")
        self.assertEqual(out["normalized"], "exemplo comercio")
        self.assertIn("ltda", out["removed_suffixes"])

    def test_org_normalize_vazio(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_registrant_org_normalize("  ")

    def test_registrar_reputation(self):
        out = osint_domain.domain_registrar_reputation_hint("GoDaddy.com, LLC")
        self.assertEqual(out["hint"], "estabelecido")
        out2 = osint_domain.domain_registrar_reputation_hint("Registrador Desconhecido XYZ")
        self.assertEqual(out2["hint"], "desconhecido")

    def test_suspicious_tld_score(self):
        self.assertEqual(osint_domain.domain_suspicious_tld_score("bad.xyz")["score"], 85)
        self.assertEqual(osint_domain.domain_suspicious_tld_score("bad.xyz")["level"], "alto")
        self.assertEqual(osint_domain.domain_suspicious_tld_score("example.com")["score"], 30)


class OfflineDiffTests(unittest.TestCase):
    RECORDS = [
        {"domain": "a1.test", "registrar": "Reg X", "created": "2026-12-01"},
        {"domain": "a2.test", "registrar": "Reg X", "created": "2026-12-01"},
        {"domain": "a3.test", "registrar": "Reg X", "created": "2026-12-01"},
        {"domain": "b1.test", "registrar": "Reg Y", "created": "2026-12-02"},
    ]

    def test_registration_burst(self):
        out = osint_domain.domain_registration_burst(self.RECORDS, threshold=3)
        self.assertEqual(out["burst_count"], 1)
        self.assertEqual(out["bursts"][0]["count"], 3)
        self.assertEqual(out["bursts"][0]["registrar"], "Reg X")

    def test_registration_burst_sem_rajada(self):
        out = osint_domain.domain_registration_burst(self.RECORDS, threshold=4)
        self.assertEqual(out["burst_count"], 0)

    def test_registration_burst_threshold_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_registration_burst(self.RECORDS, threshold=1)

    def test_creation_burst_cluster(self):
        out = osint_domain.domain_creation_burst_cluster(self.RECORDS)
        self.assertEqual(out["cluster_count"], 1)
        self.assertEqual(out["largest_cluster"]["count"], 3)

    def test_nameserver_churn(self):
        out = osint_domain.domain_nameserver_churn(["ns1.test", "ns2.test"], ["ns2.test", "ns3.test"])
        self.assertEqual(out["added"], ["ns3.test"])
        self.assertEqual(out["removed"], ["ns1.test"])
        self.assertEqual(out["churn_rate"], 0.667)
        self.assertTrue(out["changed"])

    def test_nameserver_churn_rdap(self):
        out = osint_domain.domain_nameserver_churn(RDAP, rdap_fixture(nameservers=("ns1.example.net",)))
        self.assertEqual(out["removed"], ["ns2.example.net"])

    def test_nameserver_churn_sem_mudanca(self):
        out = osint_domain.domain_nameserver_churn(["ns1.test"], ["ns1.test"])
        self.assertEqual(out["churn_rate"], 0.0)

    def test_registrar_migration(self):
        out = osint_domain.domain_registrar_migration(RDAP, rdap_fixture(registrar="Other Registrar"))
        self.assertTrue(out["changed"])
        self.assertEqual(out["migration"], "Example Registrar, Inc. -> Other Registrar")

    def test_registrar_migration_mesmo(self):
        out = osint_domain.domain_registrar_migration("Reg X", "Reg X")
        self.assertFalse(out["changed"])

    def test_whois_history_summary(self):
        out = osint_domain.domain_whois_history_summary(
            [RDAP, rdap_fixture(registrar="Other Registrar", nameservers=("ns9.example.net",))])
        self.assertFalse(out["stable"])
        fields = {change["field"] for pair in out["changes"] for change in pair["changes"]}
        self.assertIn("registrar", fields)
        self.assertIn("nameservers", fields)

    def test_whois_history_summary_poucos_snapshots(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_whois_history_summary([RDAP])

    def test_portfolio_overlap(self):
        records = [
            {"domain": "a.com", "registrant_org": "Exemplo Ltda"},
            {"domain": "b.com", "registrant_org": "Exemplo S.A."},
            {"domain": "c.com", "registrant_org": "Outra Empresa"},
        ]
        out = osint_domain.domain_portfolio_overlap(records)
        self.assertEqual(out["portfolio_count"], 1)
        self.assertEqual(out["portfolios"][0]["domains"], ["a.com", "b.com"])

    def test_portfolio_overlap_sem_org(self):
        out = osint_domain.domain_portfolio_overlap([{"domain": "a.com"}])
        self.assertEqual(out["portfolio_count"], 0)


if __name__ == "__main__":
    unittest.main()


class HomographTyposquatTests(unittest.TestCase):
    def test_idn_homograph_score(self):
        out = osint_domain.domain_idn_homograph_score("аpple.com", "apple")  # 'а' cirílico
        self.assertTrue(out["is_homograph"])
        self.assertEqual(out["confusable_count"], 1)
        self.assertEqual(out["similarity"], 1.0)

    def test_idn_homograph_score_limpo(self):
        out = osint_domain.domain_idn_homograph_score("apple.com", "apple")
        self.assertFalse(out["is_homograph"])
        self.assertEqual(out["confusable_count"], 0)

    def test_idn_homograph_score_brand_vazia(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_idn_homograph_score("example.com", "")

    def test_homoglyph_score(self):
        out = osint_domain.domain_homoglyph_score("аpple.com", "apple")
        self.assertTrue(out["is_homoglyph"])
        self.assertEqual(out["confusable_matches"], 1)
        self.assertEqual(out["score"], 38)  # 70*0.2 + 30*0.8

    def test_phishing_similarity(self):
        out = osint_domain.domain_phishing_similarity("goog1e.com")
        self.assertEqual(out["best_match"]["brand"], "google")
        self.assertGreaterEqual(out["best_match"]["similarity"], 0.8)
        self.assertTrue(out["suspicious"])

    def test_phishing_similarity_benigno(self):
        out = osint_domain.domain_phishing_similarity("example.com")
        self.assertFalse(out["suspicious"])

    def test_brand_impersonation_typosquat(self):
        out = osint_domain.domain_brand_impersonation("g00gle.com")
        self.assertEqual(out["impersonates"], "google")
        self.assertIn("typosquat", out["techniques"])
        self.assertEqual(out["verdict"], "impersonation")

    def test_brand_impersonation_homograph(self):
        out = osint_domain.domain_brand_impersonation("аpple.com")
        self.assertEqual(out["impersonates"], "apple")
        self.assertIn("homograph", out["techniques"])

    def test_brand_impersonation_sem_match(self):
        out = osint_domain.domain_brand_impersonation("example.com")
        self.assertIsNone(out["impersonates"])
        self.assertEqual(out["verdict"], "no_match")

    def test_lookalike_monitor_list(self):
        out = osint_domain.domain_lookalike_monitor_list(
            "google", ["g00gle.com", "example.com", "googIe.com", "google.com"])
        domains = [item["domain"] for item in out["watchlist"]]
        self.assertIn("g00gle.com", domains)
        self.assertNotIn("example.com", domains)
        self.assertEqual(out["count"], len(domains))

    def test_typosquat_keyboard(self):
        out = osint_domain.domain_typosquat_keyboard("abc.com")
        self.assertIn("sbc.com", out["variants"])  # 'a' vizinho de 's'
        self.assertTrue(all(item.endswith(".com") for item in out["variants"]))

    def test_typosquat_omission(self):
        out = osint_domain.domain_typosquat_omission("abc.com")
        self.assertEqual(set(out["variants"]), {"bc.com", "ac.com", "ab.com"})

    def test_typosquat_transposition(self):
        out = osint_domain.domain_typosquat_transposition("abc.com")
        self.assertEqual(set(out["variants"]), {"bac.com", "acb.com"})

    def test_typosquat_tld_swap(self):
        out = osint_domain.domain_typosquat_tld_swap("example.com")
        self.assertIn("example.net", out["variants"])
        self.assertNotIn("example.com", out["variants"])

    def test_typosquat_hyphen(self):
        out = osint_domain.domain_typosquat_hyphen("ab.com")
        self.assertIn("a-b.com", out["variants"])
        out2 = osint_domain.domain_typosquat_hyphen("a-b.com")
        self.assertIn("ab.com", out2["variants"])

    def test_bitsquat_variants(self):
        out = osint_domain.domain_bitsquat_variants("a.com")
        for expected in ("c.com", "e.com", "i.com", "q.com"):
            self.assertIn(expected, out["variants"])

    def test_sounds_like(self):
        out = osint_domain.domain_sounds_like("phone.com")
        self.assertIn("fone.com", out["variants"])
        self.assertEqual(out["soundex"], "P500")

    def test_typosquat_dominio_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_typosquat_omission("")


class ScoreTests(unittest.TestCase):
    def test_risk_score_alto(self):
        out = osint_domain.domain_risk_score({
            "age_days": 5, "has_dnssec": False, "has_dmarc": False, "has_mx": False,
            "wildcard": True, "ct_count": 0, "asn_suspicious": True,
            "registrar_reputation": "desconhecido", "tld_score": 85,
            "burst_size": 5, "blocklisted": True,
        })
        self.assertGreaterEqual(out["score"], 70)
        self.assertEqual(out["level"], "alto")

    def test_risk_score_baixo(self):
        out = osint_domain.domain_risk_score({
            "age_days": 4000, "has_dnssec": True, "has_dmarc": True, "has_mx": True,
            "ct_count": 3, "registrar_reputation": "estabelecido", "tld_score": 20,
        })
        self.assertLess(out["score"], 15)
        self.assertEqual(out["level"], "muito baixo")

    def test_risk_score_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_risk_score("nao-dict")

    def test_trust_signals(self):
        out = osint_domain.domain_trust_signals({
            "age_days": 1000, "has_dnssec": True, "has_dmarc": True,
            "has_valid_cert": True, "has_mx": True, "registrar_reputation": "estabelecido",
        })
        self.assertEqual(out["trust_count"], 6)
        self.assertEqual(out["trust_score"], 100)

    def test_trust_signals_vazio(self):
        out = osint_domain.domain_trust_signals({})
        self.assertEqual(out["trust_count"], 0)

    def test_newly_registered_score(self):
        out = osint_domain.domain_newly_registered_score(
            RDAP_NEW, ct_first_seen="2026-12-02",
            dns_data={"a_records": ["93.184.216.34"]}, reference_date=REF)
        self.assertEqual(out["age_days"], 16)
        self.assertEqual(out["score"], 50)
        self.assertTrue(out["has_dns"])

    def test_newly_registered_score_via_fetch(self):
        fetch = make_fetch(rdap={"example.com": RDAP})
        out = osint_domain.domain_newly_registered_score(
            "example.com", fetcher=fetch, dns_data={"a_records": []}, reference_date=REF)
        self.assertEqual(out["age_days"], 2517)
        self.assertEqual(out["score"], 15)  # certificado emitido 5 dias após o registro

    def test_dns_anomaly_score_injetado(self):
        out = osint_domain.domain_dns_anomaly_score("example.com", dns_data={
            "a_records": ["93.184.216.34"], "mx_records": [], "ns_records": ["ns1.test"],
            "ttl": 30, "wildcard": True})
        self.assertEqual(out["score"], 65)
        self.assertEqual(len(out["anomalies"]), 4)

    def test_dns_anomaly_score_via_doh(self):
        doh = {("example.com", "A"): ["93.184.216.34"],
               ("example.com", "MX"): ["10 mail.example.com."],
               ("example.com", "NS"): ["ns1.test", "ns2.test"]}
        out = osint_domain.domain_dns_anomaly_score("example.com", fetcher=make_fetch(doh=doh))
        self.assertTrue(out["wildcard"])  # fake devolve A para o probe gbg-
        self.assertEqual(out["mx_count"], 1)

    def test_cert_anomaly_score_injetado(self):
        certs = [
            {"issuer": "CA Test", "subject": "example.com", "not_before": "2026-12-01",
             "not_after": "2027-03-01", "san_count": 60},
            {"issuer": "example.com", "subject": "example.com", "not_before": "2026-12-01",
             "not_after": "2026-12-10", "san_count": 1},
        ]
        out = osint_domain.domain_cert_anomaly_score("example.com", certs=certs, reference_date=REF)
        self.assertGreaterEqual(out["score"], 50)
        names = {item["name"] for item in out["anomalies"]}
        self.assertIn("sans_em_excesso", names)
        self.assertIn("autoassinado", names)

    def test_cert_anomaly_score_via_fetch(self):
        out = osint_domain.domain_cert_anomaly_score("example.com", fetcher=make_fetch(), reference_date=REF)
        self.assertEqual(out["cert_count"], 2)
        self.assertEqual(out["recent_30d"], 0)

    def test_infra_anomaly_score_injetado(self):
        out = osint_domain.domain_infra_anomaly_score("example.com", infra={
            "ips": ["10.0.0.1"], "asn": 12345, "asn_suspicious": True, "countries": ["BR"]})
        self.assertGreaterEqual(out["score"], 45)
        self.assertEqual(out["asn"], 12345)

    def test_infra_anomaly_score_via_doh(self):
        doh = {("example.com", "A"): ["93.184.216.34"]}
        out = osint_domain.domain_infra_anomaly_score("example.com", fetcher=make_fetch(doh=doh))
        self.assertEqual(out["score"], 0)
        self.assertEqual(out["ips"], ["93.184.216.34"])

    def test_burst_score(self):
        records = OfflineDiffTests.RECORDS
        out = osint_domain.domain_burst_score(records, domain="a1.test")
        self.assertEqual(out["score"], 50)
        self.assertTrue(out["domain_in_largest_cluster"])

    def test_burst_score_sem_cluster(self):
        out = osint_domain.domain_burst_score([{"domain": "x.test", "registrar": "R", "created": "2026-01-01"}])
        self.assertEqual(out["score"], 0)


class FeedsVerdictTests(unittest.TestCase):
    def test_takedown_history(self):
        records = [
            {"domain": "example.com", "date": "2026-01-10", "source": "Lista A", "action": "suspenso"},
            {"domain": "other.com", "date": "2026-01-11", "source": "Lista A", "action": "suspenso"},
            {"domain": "example.com", "date": "2026-03-01", "source": "Lista B", "action": "removido"},
        ]
        out = osint_domain.domain_takedown_history("example.com", records)
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["first"], "2026-01-10")
        self.assertEqual(out["last"], "2026-03-01")

    def test_takedown_history_vazio(self):
        out = osint_domain.domain_takedown_history("example.com")
        self.assertEqual(out["count"], 0)

    def test_blocklist_history(self):
        entries = [
            {"domain": "example.com", "date": "2026-01-01", "list": "BL1", "listed": True},
            {"domain": "example.com", "date": "2026-02-01", "list": "BL1", "listed": False},
        ]
        out = osint_domain.domain_blocklist_history("example.com", entries)
        self.assertEqual(out["entries"], 2)
        self.assertFalse(out["currently_listed"])
        self.assertEqual(out["lists_seen"], ["BL1"])

    def test_threat_feed_match(self):
        feeds = [
            {"value": "bad.example.com", "feed": "Feed1", "type": "malware"},
            {"value": "*.example.com", "feed": "Feed2", "type": "phishing"},
            {"value": "other.test", "feed": "Feed3", "type": "spam"},
        ]
        out = osint_domain.domain_threat_feed_match("sub.example.com", feeds)
        self.assertTrue(out["matched"])
        self.assertEqual(out["match_count"], 1)
        self.assertEqual(out["matches"][0]["match"], "wildcard")
        out2 = osint_domain.domain_threat_feed_match("bad.example.com", feeds)
        self.assertEqual(out2["match_count"], 2)

    def test_threat_feed_sem_match(self):
        out = osint_domain.domain_threat_feed_match("clean.example.com", [])
        self.assertFalse(out["matched"])

    def test_reputation_timeline(self):
        entries = [
            {"date": "2026-01-01", "score": 80, "source": "Fonte A"},
            {"date": "2026-06-01", "score": 40, "source": "Fonte A"},
        ]
        out = osint_domain.domain_reputation_timeline("example.com", entries)
        self.assertEqual(out["trend"], "improving")
        self.assertEqual(out["first_score"], 80)
        self.assertEqual(out["last_score"], 40)

    def test_reputation_timeline_score_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_reputation_timeline("example.com", [{"date": "2026-01-01", "score": "alto"}])

    def test_verdict_summary(self):
        self.assertEqual(osint_domain.domain_verdict_summary({"domain": "x.test", "risk_score": 80})["verdict"], "malicious")
        self.assertEqual(osint_domain.domain_verdict_summary({"domain": "x.test", "risk_score": 50})["verdict"], "suspicious")
        self.assertEqual(osint_domain.domain_verdict_summary({"domain": "x.test", "risk_score": 10})["verdict"], "benign")

    def test_verdict_summary_com_componentes(self):
        out = osint_domain.domain_verdict_summary({
            "domain": "x.test", "risk_score": 80,
            "components": [{"name": "blocklist", "points": 30, "detail": "em blocklist"}]})
        self.assertIn("em blocklist", out["reasons"])

    def test_verdict_summary_sem_score(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_verdict_summary({"domain": "x.test"})

    def test_evidence_bundle(self):
        out = osint_domain.domain_evidence_bundle("example.com", {
            "rdap": {"registrar": "Reg X"}, "scores": {"risk_score": 42}})
        self.assertEqual(out["section_count"], 2)
        self.assertEqual(out["summary"]["risk_score"], 42)
        self.assertIn("generated_at", out)

    def test_evidence_bundle_vazio(self):
        out = osint_domain.domain_evidence_bundle("example.com")
        self.assertEqual(out["section_count"], 0)

    def test_score_explain_dict(self):
        out = osint_domain.domain_score_explain({"idade": 25, "tld": 20, "dns": 5})
        self.assertEqual(out["total"], 50)
        self.assertEqual(out["top_contributor"]["name"], "idade")
        self.assertIn("50", out["explanation"])

    def test_score_explain_lista(self):
        out = osint_domain.domain_score_explain([
            {"name": "a", "points": 10}, {"name": "b", "points": 30}])
        self.assertEqual(out["total"], 40)
        self.assertEqual(out["top_contributor"]["name"], "b")

    def test_score_explain_invalido(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_score_explain("invalido")

    def test_priority_rank(self):
        out = osint_domain.domain_priority_rank([
            {"domain": "low.test", "risk_score": 10},
            {"domain": "high.test", "risk_score": 90},
            {"domain": "mid.test", "risk_score": 50},
        ])
        self.assertEqual([item["domain"] for item in out["ranked"]],
                         ["high.test", "mid.test", "low.test"])
        self.assertEqual(out["ranked"][0]["rank"], 1)
        self.assertEqual(out["highest_priority"]["domain"], "high.test")

    def test_priority_rank_sem_score(self):
        with self.assertRaises(ValidationError):
            osint_domain.domain_priority_rank([{"domain": "x.test"}])
