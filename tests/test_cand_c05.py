"""Testes do lote C05 (OSINT corporativo): fixtures sintéticas em memória.

Nenhum teste usa rede ao vivo: as funções de rede recebem FETCH falsos
que devolvem payloads fixos do crt.sh, do Yahoo Finance, do SEC EDGAR,
da GLEIF, do VIES e de um site fictício.
"""

import json
import unittest
from datetime import date

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_corporate_cand_c1 as corp
from garbage_intel.net import FetchResult, NetworkError


def _result(url, body, status=200, headers=None):
    if isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(url, url, status, headers or {}, body, "0" * 64, "203.0.113.1", 5)


CRTSH_ROWS = [
    {
        "id": 1,
        "issuer_name": "C=US, O=Let's Encrypt",
        "common_name": "example.com",
        "name_value": "example.com\nwww.example.com",
        "not_before": "2026-01-01T00:00:00",
        "not_after": "2026-04-01T00:00:00",
    },
    {
        "id": 2,
        "issuer_name": "C=US, O=DigiCert Inc",
        "common_name": "api.example.com",
        "name_value": "api.example.com\n*.example.com",
        "not_before": "2025-06-01T00:00:00",
        "not_after": "2026-06-01T00:00:00",
    },
]

SITE_HTML = """<html><head>
<meta name="generator" content="WordPress 6.5">
<link rel="alternate" type="application/rss+xml" href="/feed.xml">
<script src="/wp-content/themes/acme/app.js"></script>
<script src="https://www.googletagmanager.com/gtag/js?id=GA-1"></script>
</head><body>
<a href="https://www.linkedin.com/company/acme">LinkedIn</a>
<a href="https://www.instagram.com/acme">Instagram</a>
<a href="https://example.com/sobre">Sobre</a>
</body></html>"""

PLAIN_HTML = "<html><head><title>Empresa</title></head><body>Olá</body></html>"


def fake_fetch(url, **options):
    if "crt.sh" in url:
        return _result(url, json.dumps(CRTSH_ROWS))
    if "query1.finance.yahoo.com" in url:
        return _result(url, json.dumps({
            "chart": {"result": [{
                "meta": {
                    "regularMarketPrice": 42.5,
                    "currency": "BRL",
                    "exchangeName": "São Paulo",
                    "previousClose": 41.0,
                    "regularMarketTime": 1700000000,
                }
            }]}
        }))
    if "data.sec.gov" in url:
        return _result(url, json.dumps({
            "name": "Apple Inc.",
            "filings": {"recent": {
                "form": ["10-K", "10-Q"],
                "filingDate": ["2025-11-01", "2025-08-01"],
                "accessionNumber": ["0000320193-25-000108", "0000320193-25-000077"],
                "primaryDocument": ["aapl-20250927.htm", "aapl-20250628.htm"],
            }},
        }))
    if "api.gleif.org" in url:
        return _result(url, json.dumps({
            "data": [{
                "attributes": {
                    "lei": "529900T8BM49AUR5FOT42",
                    "entity": {
                        "legalName": {"name": "Acme GmbH"},
                        "legalAddress": {"city": "Berlin"},
                        "status": "ACTIVE",
                    },
                    "registration": {"status": "ISSUED"},
                }
            }]
        }))
    if "ec.europa.eu" in url:
        return _result(url, json.dumps({
            "valid": True, "name": "Acme GmbH", "address": "Berlin, DE",
        }))
    if "sec.gov/files/company_tickers.json" in url:
        return _result(url, json.dumps({
            "0": {"cik_str": 320193, "ticker": "AAPL", "title": "Apple Inc."},
            "1": {"cik_str": 789019, "ticker": "MSFT", "title": "MICROSOFT CORP"},
        }))
    if "example.com" in url:
        return _result(url, SITE_HTML, headers={"Server": "nginx"})
    if "plain.test" in url:
        return _result(url, PLAIN_HTML)
    if "gone.test" in url:
        return _result(url, "não encontrado", status=404)
    raise AssertionError(f"URL inesperada no fake_fetch: {url}")


def fake_fetch_bad_json(url, **options):
    return _result(url, "{não json")


def fake_fetch_429(url, **options):
    return _result(url, "{}", status=429)


class RegistryUrlsTest(unittest.TestCase):
    def test_registry_br(self):
        out = corp.corp_company_registry_search_url("Acme Ltda", cnpj="12.345.678/0001-95")
        self.assertEqual(out["jurisdiction"], "BR")
        self.assertEqual(out["cnpj"], "12345678000195")
        self.assertIn("Acme", out["search_url"])
        self.assertIn("receita.fazenda.gov.br", out["registry_url"])

    def test_registry_uk(self):
        out = corp.corp_company_registry_search_url("Acme Ltd", jurisdiction="UK")
        self.assertIn("find-and-update.company-information.service.gov.uk/search?q=Acme", out["search_url"])

    def test_registry_unknown_jurisdiction_falls_back(self):
        out = corp.corp_company_registry_search_url("Acme", jurisdiction="ZZ")
        self.assertIn("google.com/search", out["search_url"])

    def test_registry_errors(self):
        with self.assertRaises(ValidationError):
            corp.corp_company_registry_search_url("")
        with self.assertRaises(ValidationError):
            corp.corp_company_registry_search_url("Acme", cnpj="123")
        with self.assertRaises(ValidationError):
            corp.corp_company_registry_search_url("Acme", jurisdiction="B2")

    def test_job_listing(self):
        out = corp.corp_company_job_listing_search_url("Acme", site="indeed")
        self.assertIn("indeed.com/jobs?q=Acme", out["search_url"])
        with self.assertRaises(ValidationError):
            corp.corp_company_job_listing_search_url("Acme", site="orkut")

    def test_review(self):
        out = corp.corp_company_review_search_url("Acme", site="reclameaqui")
        self.assertIn("reclameaqui.com.br/busca/?q=Acme", out["search_url"])

    def test_news(self):
        out = corp.corp_company_news_search_url("Acme")
        self.assertIn("news.google.com/search?q=Acme", out["search_url"])
        out = corp.corp_company_news_search_url("Acme", site="bing_news")
        self.assertIn("bing.com/news/search", out["search_url"])

    def test_legal_process(self):
        out = corp.corp_company_legal_process_search_url("Acme")
        self.assertIn("jusbrasil.com.br/busca?q=Acme", out["search_url"])

    def test_debt(self):
        out = corp.corp_company_debt_search_url("Acme", cnpj="12345678000195")
        self.assertIn("serasa.com.br", out["serasa_url"])
        self.assertIn("protesto", out["protest_search_url"])

    def test_government_contract(self):
        out = corp.corp_company_government_contract_search_url("Acme")
        self.assertIn("portaldatransparencia.gov.br/busca?termo=Acme", out["portal_transparencia_url"])

    def test_sanction_br(self):
        out = corp.corp_company_sanction_br_search_url("Acme")
        self.assertIn("/sancoes/ceis", out["ceis_url"])
        self.assertIn("/sancoes/cnep", out["cnep_url"])

    def test_lobby(self):
        out = corp.corp_company_lobby_register_search_url("Acme")
        self.assertIn("transparency-register.europa.eu", out["eu_transparency_register_url"])

    def test_patent(self):
        out = corp.corp_company_patent_search_url("Acme")
        self.assertIn("busca.inpi.gov.br", out["inpi_url"])

    def test_uk_companies_house(self):
        out = corp.corp_company_uk_companies_house_search_url("Acme Ltd")
        self.assertIn("find-and-update.company-information.service.gov.uk/search?q=Acme", out["search_url"])

    def test_charity_and_ngo(self):
        charity = corp.corp_company_charity_register_search_url("Acme Foundation")
        self.assertIn("charitycommission.gov.uk", charity["uk_charity_url"])
        self.assertIn("propublica.org", charity["us_nonprofit_url"])
        ngo = corp.corp_company_ngo_register_search_url("Acme ONG")
        self.assertIn("propublica.org", ngo["us_nonprofit_url"])

    def test_franchise(self):
        out = corp.corp_company_franchise_search_url("Acme")
        self.assertIn("franquia", out["google_search_url"])

    def test_financial_filing(self):
        out = corp.corp_company_financial_filing_search_url("Acme")
        self.assertIn("rad.cvm.gov.br", out["cvm_rad_url"])
        self.assertIn("sec.gov", out["sec_edgar_url"])

    def test_breach_mention(self):
        out = corp.corp_company_data_breach_mention_search("Acme")
        self.assertIn("vazamento", out["google_search_url"])

    def test_open_data(self):
        out = corp.corp_company_open_data_dataset_search("Acme")
        self.assertIn("dados.gov.br", out["dados_gov_br_url"])
        self.assertIn("catalog.data.gov", out["data_gov_url"])

    def test_brand_variants(self):
        out = corp.corp_company_brand_variant_search("Acme Soluções Ltda")
        self.assertIn("acmesolucoes", out["variants"])
        self.assertIn("acme-solucoes", out["variants"])
        self.assertIn("AS", out["variants"])
        self.assertIn("inpi.gov.br", out["inpi_url"])


class OfflineMatchTest(unittest.TestCase):
    def test_domain_match_exact(self):
        out = corp.corp_company_domain_match("Acme Soluções Ltda", "acmesolucoes.com.br")
        self.assertEqual(out["verdict"], "exact")
        self.assertTrue(out["match"])
        self.assertEqual(out["score"], 1.0)

    def test_domain_match_none_and_errors(self):
        out = corp.corp_company_domain_match("Acme", "totallydifferent.org")
        self.assertEqual(out["verdict"], "none")
        self.assertFalse(out["match"])
        with self.assertRaises(ValidationError):
            corp.corp_company_domain_match("Acme", "não é domínio")
        with self.assertRaises(ValidationError):
            corp.corp_company_domain_match("", "acme.com")

    def test_email_pattern_guess(self):
        out = corp.corp_company_email_pattern_guess("acme.com.br", first_name="João", last_name="Silva")
        examples = [p["example"] for p in out["patterns"]]
        self.assertIn("joao.silva@acme.com.br", examples)
        self.assertIn("jsilva@acme.com.br", examples)
        self.assertIn("contato@acme.com.br", out["generic_addresses"])
        self.assertIn("Padrões prováveis apenas", out["note"])

    def test_email_pattern_guess_no_name(self):
        out = corp.corp_company_email_pattern_guess("acme.com")
        self.assertTrue(out["patterns"])
        with self.assertRaises(ValidationError):
            corp.corp_company_email_pattern_guess("dominio invalido")

    def test_subsidiary_hint(self):
        records = [
            {"name": "Acme Soluções Ltda", "cnpj": "11111111000111"},
            {"name": "Acme Logística Ltda", "cnpj": "22222222000122"},
            {"name": "Beta Comércio Ltda", "cnpj": "33333333000133"},
        ]
        out = corp.corp_company_subsidiary_hint("Acme Soluções Ltda", records)
        self.assertEqual(out["hint_count"], 1)
        self.assertEqual(out["hints"][0]["name"], "Acme Logística Ltda")
        self.assertIn("acme", out["hints"][0]["shared_tokens"])
        with self.assertRaises(ValidationError):
            corp.corp_company_subsidiary_hint("Acme", "não é lista")


class ExtractTest(unittest.TestCase):
    def test_address_extract(self):
        record = {
            "address": "Rua das Flores, 123, Centro, São Gonçalo - RJ, CEP 24400-000",
        }
        out = corp.corp_company_address_public_extract(record)
        self.assertEqual(out["cep"], "24400-000")
        self.assertTrue(out["found"])
        self.assertIn("Rua das Flores", out["street"])
        self.assertEqual(out["city_state"], "São Gonçalo - RJ")

    def test_address_extract_empty(self):
        with self.assertRaises(ValidationError):
            corp.corp_company_address_public_extract("")
        out = corp.corp_company_address_public_extract("sem endereço aqui")
        self.assertFalse(out["found"])

    def test_phone_extract(self):
        out = corp.corp_company_phone_public_extract("Contato: (21) 98765-4321 e (21) 2222-3333")
        self.assertIn("(21) 98765-4321", out["phones"])
        self.assertIn("(21) 2222-3333", out["phones"])
        self.assertEqual(out["phone_count"], 2)

    def test_founding_date(self):
        out = corp.corp_company_founding_date_public({"founded": "15/03/2010"})
        self.assertEqual(out["founded_iso"], "2010-03-15")
        self.assertTrue(out["found"])
        expected_age = date.today().year - 2010 - ((date.today().month, date.today().day) < (3, 15))
        self.assertEqual(out["age_years"], expected_age)
        out = corp.corp_company_founding_date_public({"name": "Acme"})
        self.assertFalse(out["found"])

    def test_capital(self):
        out = corp.corp_company_capital_public({"capital_social": "R$ 1.500.000,00"})
        self.assertEqual(out["capital_brl"], 1500000.0)
        self.assertEqual(out["range"], "medio")
        out = corp.corp_company_capital_public({"capital": "2,5 milhões"})
        self.assertEqual(out["capital_brl"], 2500000.0)
        out = corp.corp_company_capital_public("sem capital")
        self.assertFalse(out["found"])

    def test_cnae_lookup(self):
        out = corp.corp_company_cnae_description_lookup("6201-5/00")
        self.assertTrue(out["known"] and out["exact"])
        self.assertIn("Desenvolvimento", out["description"])
        out = corp.corp_company_cnae_description_lookup("6201500")
        self.assertEqual(out["cnae"], "6201-5/00")
        out = corp.corp_company_cnae_description_lookup("9999-9/99")
        self.assertFalse(out["known"])
        with self.assertRaises(ValidationError):
            corp.corp_company_cnae_description_lookup("abc")

    def test_activity_code_profile(self):
        out = corp.corp_company_activity_code_profile(["6201-5/00", "6311-9/00", "4711-3/01"])
        self.assertEqual(out["total"], 3)
        self.assertEqual(out["primary"], "6201-5/00")
        self.assertEqual(out["division_count"], 3)
        self.assertEqual(out["by_division"]["62"]["count"], 1)
        self.assertEqual(out["by_division"]["63"]["count"], 1)
        with self.assertRaises(ValidationError):
            corp.corp_company_activity_code_profile(["invalido"])


class PartnerDirectorTest(unittest.TestCase):
    def test_partner_network(self):
        records = [
            {"cnpj": "111", "name": "Empresa A", "partners": ["Ana Silva", "Bruno Costa"]},
            {"cnpj": "222", "name": "Empresa B", "partners": ["Ana Silva", "Carla Dias"]},
            {"cnpj": "333", "name": "Empresa C", "partners": ["Daniel Rocha"]},
        ]
        out = corp.corp_company_partner_network(records)
        self.assertEqual(out["partner_count"], 4)
        self.assertEqual(out["link_count"], 1)
        self.assertEqual(out["links"][0]["shared_partners"], ["Ana Silva"])
        self.assertEqual(out["partners"]["Ana Silva"], ["111", "222"])

    def test_partner_network_errors(self):
        with self.assertRaises(ValidationError):
            corp.corp_company_partner_network([])
        with self.assertRaises(ValidationError):
            corp.corp_company_partner_network([{"name": "A", "partners": "Ana"}])

    def test_partner_overlap(self):
        out = corp.corp_company_partner_overlap_detect(
            {"partners": ["Ana Silva", "Bruno Costa"]},
            ["Ana Silva", "Carla Dias"],
        )
        self.assertTrue(out["has_overlap"])
        self.assertEqual(out["common_partners"], ["Ana Silva"])
        self.assertAlmostEqual(out["jaccard"], 1 / 3, places=2)
        out = corp.corp_company_partner_overlap_detect(["Ana"], ["Bruno"])
        self.assertFalse(out["has_overlap"])
        with self.assertRaises(ValidationError):
            corp.corp_company_partner_overlap_detect("Ana", ["Bruno"])

    def test_director_history(self):
        entries = [
            {"person": "Ana Silva", "role": "Diretora", "company": "A", "start": "2020-01-01", "end": "2022-01-01"},
            {"person": "Ana Silva", "role": "CEO", "company": "B", "start": "2021-06-01", "end": "2023-01-01"},
            {"person": "Bruno Costa", "role": "Diretor", "company": "A", "start": "01/02/2019", "end": "01/02/2020"},
        ]
        out = corp.corp_company_director_history_signals(entries)
        self.assertEqual(out["person_count"], 2)
        ana = out["people"][0]
        self.assertEqual(ana["person"], "Ana Silva")
        self.assertEqual(ana["role_count"], 2)
        self.assertEqual(ana["concurrent_roles"], 1)
        self.assertIn("Ana Silva", out["multi_role_people"])

    def test_director_history_errors(self):
        with self.assertRaises(ValidationError):
            corp.corp_company_director_history_signals([{"person": "Ana"}])
        with self.assertRaises(ValidationError):
            corp.corp_company_director_history_signals(
                [{"person": "Ana", "start": "2022-01-01", "end": "2020-01-01"}]
            )


class PublicSignalsTest(unittest.TestCase):
    def test_politically_exposed_hint(self):
        out = corp.corp_company_politically_exposed_hint({
            "positions": [{"title": "Vereador", "year": 2020}],
            "donations": [{"amount": 150000.0}],
        })
        self.assertEqual(out["exposure_level"], "high")
        self.assertTrue(out["politically_exposed_hint"])
        out = corp.corp_company_politically_exposed_hint({"positions": [], "donations": []})
        self.assertEqual(out["exposure_level"], "none")
        with self.assertRaises(ValidationError):
            corp.corp_company_politically_exposed_hint("não é dict")

    def test_donation_profile(self):
        donations = [
            {"donor": "Acme", "recipient": "Candidato A", "year": 2022, "amount": 50000},
            {"donor": "Acme", "recipient": "Candidato A", "year": 2022, "amount": 25000},
            {"donor": "Acme", "recipient": "Partido B", "year": 2018, "amount": 10000},
        ]
        out = corp.corp_company_donation_profile_public(donations)
        self.assertEqual(out["donation_count"], 3)
        self.assertEqual(out["total_brl"], 85000.0)
        self.assertEqual(out["by_year"], {"2018": 10000.0, "2022": 75000.0})
        self.assertEqual(out["top_recipients"][0]["recipient"], "Candidato A")
        with self.assertRaises(ValidationError):
            corp.corp_company_donation_profile_public([{"recipient": "A", "year": 2022}])

    def test_reputation_score(self):
        out = corp.corp_company_reputation_score_public({
            "review_score": 4.5, "positive_news": 3, "sanctions": 0, "lawsuits": 0,
        })
        self.assertGreater(out["score"], 50)
        self.assertEqual(out["level"], "boa")
        out = corp.corp_company_reputation_score_public({"sanctions": 2, "breach_mentions": 3})
        self.assertEqual(out["score"], 0.0)
        self.assertEqual(out["level"], "ruim")
        out = corp.corp_company_reputation_score_public({})
        self.assertEqual(out["score"], 50.0)
        with self.assertRaises(ValidationError):
            corp.corp_company_reputation_score_public({"review_score": 9})

    def test_impersonation_signals(self):
        out = corp.corp_company_impersonation_signals(
            "Acme",
            ["acme.com", "acm3.com", "acme-support.com", "outra.com", "acmee.com"],
            official_domain="acme.com",
        )
        found = {item["domain"]: item["signal"] for item in out["findings"]}
        self.assertEqual(found["acm3.com"], "typosquat")
        self.assertEqual(found["acme-support.com"], "affix")
        self.assertNotIn("outra.com", found)
        self.assertNotIn("acme.com", found)
        out = corp.corp_company_impersonation_signals("Acme", [])
        self.assertEqual(out["finding_count"], 0)

    def test_stock_ticker_lookup(self):
        out = corp.corp_company_stock_ticker_lookup("Apple", tickers={"Apple Inc.": "AAPL", "Microsoft": "MSFT"})
        self.assertEqual(out["ticker"], "AAPL")
        self.assertEqual(out["matched_name"], "Apple Inc.")
        out = corp.corp_company_stock_ticker_lookup("Empresa Desconhecida")
        self.assertIsNone(out["ticker"])
        self.assertIn("b3.com.br", out["b3_search_url"])
        with self.assertRaises(ValidationError):
            corp.corp_company_stock_ticker_lookup("Acme", tickers="não é dict")


class NetworkTest(unittest.TestCase):
    def test_website_technology_profile(self):
        out = corp.corp_company_website_technology_profile("example.com", fetcher=fake_fetch)
        self.assertEqual(out["status"], 200)
        self.assertEqual(out["server"], "nginx")
        self.assertIn("WordPress", out["technologies"])
        self.assertIn("Google Analytics", out["technologies"])

    def test_website_technology_profile_plain(self):
        out = corp.corp_company_website_technology_profile("plain.test", fetcher=fake_fetch)
        self.assertEqual(out["technologies"], [])
        with self.assertRaises(ValidationError):
            corp.corp_company_website_technology_profile("não é domínio", fetcher=fake_fetch)

    def test_website_technology_profile_404(self):
        with self.assertRaises(NetworkError):
            corp.corp_company_website_technology_profile("gone.test", fetcher=fake_fetch)

    def test_press_release_rss(self):
        out = corp.corp_company_press_release_rss("example.com", fetcher=fake_fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["rss_url"], "https://example.com/feed.xml")

    def test_press_release_rss_not_found(self):
        out = corp.corp_company_press_release_rss("plain.test", fetcher=fake_fetch)
        self.assertFalse(out["found"])
        self.assertIsNone(out["rss_url"])
        self.assertIn("https://plain.test/feed", out["candidates"])

    def test_domain_portfolio(self):
        out = corp.corp_company_domain_portfolio("example.com", fetcher=fake_fetch)
        self.assertEqual(out["certificate_count"], 2)
        self.assertIn("www.example.com", out["domains"])
        self.assertIn("api.example.com", out["domains"])
        self.assertEqual(out["source"], "crt.sh")

    def test_ssl_cert_portfolio(self):
        out = corp.corp_company_ssl_cert_portfolio("example.com", fetcher=fake_fetch)
        self.assertEqual(out["certificate_count"], 2)
        self.assertEqual(out["certificates"][0]["common_name"], "example.com")
        self.assertIn("DigiCert", out["certificates"][1]["issuer_name"])

    def test_crtsh_bad_json(self):
        with self.assertRaises(NetworkError):
            corp.corp_company_domain_portfolio("example.com", fetcher=fake_fetch_bad_json)

    def test_crtsh_rate_limited(self):
        with self.assertRaises(NetworkError):
            corp.corp_company_domain_portfolio("example.com", fetcher=fake_fetch_429)

    def test_social_account_verify(self):
        out = corp.corp_company_social_account_verify("example.com", fetcher=fake_fetch)
        self.assertTrue(out["verified"])
        self.assertIn("linkedin", out["verified_platforms"])
        self.assertIn("instagram", out["verified_platforms"])
        self.assertIn("https://www.linkedin.com/company/acme", out["profiles"]["linkedin"])

    def test_social_account_verify_none(self):
        out = corp.corp_company_social_account_verify("plain.test", fetcher=fake_fetch)
        self.assertFalse(out["verified"])
        self.assertEqual(out["profile_count"], 0)

    def test_stock_price_public(self):
        out = corp.corp_company_stock_price_public("petr4", fetcher=fake_fetch)
        self.assertEqual(out["ticker"], "PETR4")
        self.assertEqual(out["price"], 42.5)
        self.assertEqual(out["currency"], "BRL")
        self.assertEqual(out["previous_close"], 41.0)
        self.assertIsNotNone(out["market_time"])

    def test_stock_price_errors(self):
        with self.assertRaises(ValidationError):
            corp.corp_company_stock_price_public("ticker inválido!", fetcher=fake_fetch)
        with self.assertRaises(ValidationError):
            corp.corp_company_stock_price_public("", fetcher=fake_fetch)

    def test_sec_edgar_filing_list(self):
        out = corp.corp_company_sec_edgar_filing_list("320193", fetcher=fake_fetch)
        self.assertEqual(out["cik"], "0000320193")
        self.assertEqual(out["name"], "Apple Inc.")
        self.assertEqual(out["filing_count"], 2)
        self.assertEqual(out["filings"][0]["form"], "10-K")
        self.assertIn("sec.gov/Archives/edgar/data/320193/000032019325000108/aapl-20250927.htm",
                      out["filings"][0]["url"])

    def test_sec_edgar_errors(self):
        with self.assertRaises(ValidationError):
            corp.corp_company_sec_edgar_filing_list("abc", fetcher=fake_fetch)
        with self.assertRaises(ValidationError):
            corp.corp_company_sec_edgar_filing_list("320193", limit=0, fetcher=fake_fetch)

    def test_lei_lookup(self):
        out = corp.corp_company_lei_lookup("Acme GmbH", fetcher=fake_fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["matches"][0]["lei"], "529900T8BM49AUR5FOT42")
        self.assertEqual(out["matches"][0]["legal_name"], "Acme GmbH")
        self.assertEqual(out["matches"][0]["entity_status"], "ACTIVE")

    def test_vat_validate_eu(self):
        out = corp.corp_company_vat_validate_eu("de", "123456789", fetcher=fake_fetch)
        self.assertTrue(out["valid"])
        self.assertEqual(out["country_code"], "DE")
        self.assertEqual(out["name"], "Acme GmbH")
        with self.assertRaises(ValidationError):
            corp.corp_company_vat_validate_eu("DEU", "123", fetcher=fake_fetch)
        with self.assertRaises(ValidationError):
            corp.corp_company_vat_validate_eu("DE", "", fetcher=fake_fetch)

    def test_us_sec_cik_lookup(self):
        out = corp.corp_company_us_sec_cik_lookup("Apple", fetcher=fake_fetch)
        self.assertTrue(out["found"])
        self.assertEqual(out["matches"][0]["ticker"], "AAPL")
        self.assertEqual(out["matches"][0]["cik"], "0000320193")
        out = corp.corp_company_us_sec_cik_lookup("Empresa Inexistente", fetcher=fake_fetch)
        self.assertFalse(out["found"])
        self.assertEqual(out["match_count"], 0)


if __name__ == "__main__":
    unittest.main()
