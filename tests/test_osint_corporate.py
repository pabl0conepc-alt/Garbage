"""Testes do grupo G14 (empresas e registros públicos), sem rede ao vivo:
o FETCH do módulo é trocado por mocks e os XMLs de sanções são sintéticos."""

import hashlib
import json
import unittest
from unittest.mock import patch

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_corporate as corp
from garbage_intel.net import FetchResult, NetworkError

# CNPJ fictício com dígitos verificadores válidos (só para os testes).
CNPJ = "11222333000181"
CNPJ_FORMATADO = "11.222.333/0001-81"

RECEITAWS_BODY = {
    "cnpj": CNPJ,
    "nome": "EXEMPLO COMERCIO DE FERRAGENS LTDA",
    "fantasia": "Ferragens Exemplo",
    "tipo": "MATRIZ",
    "porte": "ME",
    "natureza_juridica": "206-2 - Sociedade Empresária Limitada",
    "abertura": "01/01/2010",
    "situacao": "ATIVA",
    "data_situacao": "01/01/2010",
    "motivo_situacao": "",
    "logradouro": "Rua das Flores",
    "numero": "123",
    "complemento": "Sala 1",
    "bairro": "Centro",
    "municipio": "São Gonçalo",
    "uf": "RJ",
    "cep": "24400-000",
    "telefone": "(21) 3000-0000",
    "email": "contato@exemplo.com.br",
    "capital_social": 50000.0,
    "atividade_principal": [{"code": "47.44-0-01", "text": "Comércio varejista de ferragens"}],
    "atividades_secundarias": [{"code": "47.44-0-02", "text": "Comércio varejista de ferramentas"}],
    "qsa": [
        {"nome": "MARIA DA SILVA", "qual": "Sócio-Administrador", "pais_origem": "Brasil", "nome_rep_legal": ""},
        {"nome": "JOAO PEREIRA", "qual": "Sócio", "pais_origem": "Brasil", "nome_rep_legal": ""},
    ],
}

OFAC_XML = """<?xml version="1.0" encoding="UTF-8"?>
<sdnList xmlns="http://tempuri.org/sdnList.xsd">
  <publishingDate>12/01/2026</publishingDate>
  <sdnEntry>
    <uid>1001</uid>
    <firstName>ACME</firstName>
    <lastName>TRADING CO</lastName>
    <sdnType>Entity</sdnType>
    <programList><program>SDGT</program><program>IFSR</program></programList>
    <akaList><aka><firstName>ACME</firstName><lastName>TRADING COMPANY</lastName></aka></akaList>
    <remarks>Exemplo sintético.</remarks>
  </sdnEntry>
  <sdnEntry>
    <uid>1002</uid>
    <firstName>FULANO</firstName>
    <lastName>DE TAL</lastName>
    <sdnType>Individual</sdnType>
    <programList><program>SDNT</program></programList>
  </sdnEntry>
</sdnList>"""

EU_XML = """<?xml version="1.0" encoding="UTF-8"?>
<export xmlns="http://eu.europa.eu/fpi/fsd/export">
  <sanctionEntity logicalId="2001" designationDetails="x">
    <nameAlias wholeName="ACME TRADING CO" />
    <subjectType code="enterprise" />
    <regulation numberTitle="Regulamento (UE) 269/2014" />
  </sanctionEntity>
  <sanctionEntity logicalId="2002">
    <nameAlias wholeName="FULANO DE TAL" />
    <subjectType code="person" />
  </sanctionEntity>
</export>"""

UN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<CONSOLIDATED_LIST>
  <INDIVIDUALS>
    <INDIVIDUAL>
      <DATAID>3001</DATAID>
      <FIRST_NAME>FULANO</FIRST_NAME>
      <SECOND_NAME>DE</SECOND_NAME>
      <THIRD_NAME>TAL</THIRD_NAME>
      <UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>
      <REFERENCE_NUMBER>QDi.001</REFERENCE_NUMBER>
      <LISTED_ON>2020-01-15</LISTED_ON>
    </INDIVIDUAL>
  </INDIVIDUALS>
  <ENTITIES>
    <ENTITY>
      <DATAID>3002</DATAID>
      <FIRST_NAME>ACME TRADING CO</FIRST_NAME>
      <UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>
      <REFERENCE_NUMBER>QDe.001</REFERENCE_NUMBER>
      <LISTED_ON>2020-02-20</LISTED_ON>
    </ENTITY>
  </ENTITIES>
</CONSOLIDATED_LIST>"""


def result(url, status, body):
    return FetchResult(url, url, status, {}, body, hashlib.sha256(body).hexdigest(), "192.0.2.1", 1, [])


def receitaws_fetch(status=200, body=None):
    payload = RECEITAWS_BODY if body is None else body

    def fetch(url, **options):
        assert "receitaws.com.br" in url
        assert options.get("allowed_hosts") == ("receitaws.com.br",)
        return result(url, status, json.dumps(payload).encode("utf-8"))

    return fetch


class ReceitawsTests(unittest.TestCase):
    def test_company_ok(self):
        with patch.object(corp, "FETCH", receitaws_fetch()):
            data = corp.receitaws_company(CNPJ_FORMATADO)
        self.assertTrue(data["found"])
        self.assertEqual(data["cnpj"], CNPJ)
        self.assertEqual(data["name"], "EXEMPLO COMERCIO DE FERRAGENS LTDA")
        self.assertEqual(data["trade_name"], "Ferragens Exemplo")
        self.assertEqual(data["status"], "ATIVA")
        self.assertEqual(data["main_activity"][0]["code"], "47.44-0-01")
        self.assertEqual(data["partners_count"], 2)
        self.assertIn("Rua das Flores", data["address"])
        self.assertIn("São Gonçalo", data["city"])
        self.assertEqual(data["source_url"], f"https://receitaws.com.br/v1/cnpj/{CNPJ}")

    def test_company_not_found(self):
        with patch.object(corp, "FETCH", receitaws_fetch(body={"status": "ERROR", "message": "CNPJ não encontrado"})):
            data = corp.receitaws_company(CNPJ)
        self.assertFalse(data["found"])
        self.assertEqual(data["cnpj"], CNPJ)

    def test_company_http_404(self):
        with patch.object(corp, "FETCH", receitaws_fetch(status=404, body={})):
            self.assertFalse(corp.receitaws_company(CNPJ)["found"])

    def test_company_rate_limited(self):
        with patch.object(corp, "FETCH", receitaws_fetch(status=429, body={})):
            with self.assertRaises(NetworkError):
                corp.receitaws_company(CNPJ)

    def test_company_invalid_cnpj(self):
        with self.assertRaises(ValidationError):
            corp.receitaws_company("11.222.333/0001-82")
        with self.assertRaises(ValidationError):
            corp.receitaws_company("")
        with self.assertRaises(ValidationError):
            corp.receitaws_company("abc")

    def test_partners(self):
        with patch.object(corp, "FETCH", receitaws_fetch()):
            partners = corp.cnpj_partners(CNPJ)
        self.assertEqual(len(partners), 2)
        self.assertEqual(partners[0]["name"], "MARIA DA SILVA")
        self.assertEqual(partners[0]["role"], "Sócio-Administrador")
        self.assertEqual(partners[1]["role"], "Sócio")

    def test_partners_not_found_is_empty(self):
        with patch.object(corp, "FETCH", receitaws_fetch(body={"status": "ERROR", "message": "CNPJ não encontrado"})):
            self.assertEqual(corp.cnpj_partners(CNPJ), [])

    def test_partners_invalid_cnpj(self):
        with self.assertRaises(ValidationError):
            corp.cnpj_partners("00000000000000")


class NameVariantsTests(unittest.TestCase):
    def test_variants_include_stem_and_suffixes(self):
        variants = corp.company_name_variants("Ferragens Exemplo Ltda")
        self.assertIn("Ferragens Exemplo Ltda", variants)
        self.assertIn("Ferragens Exemplo", variants)
        self.assertIn("Ferragens Exemplo S.A.", variants)
        self.assertIn("Ferragens Exemplo EIRELI", variants)
        self.assertIn("FERRAGENS EXEMPLO", variants)
        self.assertEqual(len(variants), len(set(variants)))

    def test_variants_without_suffix(self):
        variants = corp.company_name_variants("Acme Trading")
        self.assertIn("Acme Trading", variants)
        self.assertIn("Acme Trading LTDA", variants)

    def test_variants_empty(self):
        with self.assertRaises(ValidationError):
            corp.company_name_variants("   ")


class OfacParseTests(unittest.TestCase):
    def test_parse(self):
        entries = corp.ofac_sdn_parse(OFAC_XML)
        self.assertEqual(len(entries), 2)
        entity = entries[0]
        self.assertEqual(entity["uid"], "1001")
        self.assertEqual(entity["name"], "ACME TRADING CO")
        self.assertEqual(entity["type"], "Entity")
        self.assertEqual(entity["programs"], ["SDGT", "IFSR"])
        self.assertEqual(entity["aliases"], ["ACME TRADING COMPANY"])
        self.assertEqual(entries[1]["type"], "Individual")

    def test_parse_bytes(self):
        self.assertEqual(len(corp.ofac_sdn_parse(OFAC_XML.encode("utf-8"))), 2)

    def test_parse_invalid_xml(self):
        with self.assertRaises(ValidationError):
            corp.ofac_sdn_parse("<sdnList><unclosed>")

    def test_parse_empty(self):
        self.assertEqual(corp.ofac_sdn_parse("<sdnList/>"), [])


class EuParseTests(unittest.TestCase):
    def test_parse(self):
        entries = corp.eu_sanctions_parse(EU_XML)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["logical_id"], "2001")
        self.assertEqual(entries[0]["name"], "ACME TRADING CO")
        self.assertEqual(entries[0]["type"], "enterprise")
        self.assertIn("269/2014", entries[0]["regulation"])
        self.assertEqual(entries[1]["type"], "person")

    def test_parse_invalid_xml(self):
        with self.assertRaises(ValidationError):
            corp.eu_sanctions_parse("não é xml")


class UnParseTests(unittest.TestCase):
    def test_parse(self):
        entries = corp.un_sanctions_parse(UN_XML)
        self.assertEqual(len(entries), 2)
        person = entries[0]
        self.assertEqual(person["name"], "FULANO DE TAL")
        self.assertEqual(person["type"], "individual")
        self.assertEqual(person["reference_number"], "QDi.001")
        self.assertEqual(person["listed_on"], "2020-01-15")
        entity = entries[1]
        self.assertEqual(entity["type"], "entity")
        self.assertEqual(entity["reference_number"], "QDe.001")

    def test_parse_empty(self):
        self.assertEqual(corp.un_sanctions_parse("<CONSOLIDATED_LIST/>"), [])


class SanctionsMatchTests(unittest.TestCase):
    def setUp(self):
        self.lists = {
            "ofac": corp.ofac_sdn_parse(OFAC_XML),
            "eu": corp.eu_sanctions_parse(EU_XML),
            "un": corp.un_sanctions_parse(UN_XML),
        }

    def test_exact_match_all_lists(self):
        matches = corp.sanctions_match("ACME TRADING CO", self.lists)
        found = {item["list"] for item in matches}
        self.assertEqual(found, {"ofac", "eu", "un"})
        self.assertTrue(all(item["score"] == 1.0 for item in matches))

    def test_alias_match(self):
        matches = corp.sanctions_match("ACME TRADING COMPANY", self.lists)
        self.assertTrue(any(item["list"] == "ofac" and item["score"] == 1.0 for item in matches))

    def test_accent_and_case_insensitive(self):
        matches = corp.sanctions_match("fulano de tal", self.lists)
        self.assertTrue(any(item["list"] == "un" for item in matches))

    def test_no_match(self):
        self.assertEqual(corp.sanctions_match("Empresa Inexistente XYZ", self.lists), [])

    def test_min_score_filters(self):
        matches = corp.sanctions_match("ACME TRADING", self.lists, min_score=0.99)
        self.assertTrue(all(item["score"] >= 0.99 for item in matches))

    def test_sorted_by_score(self):
        matches = corp.sanctions_match("ACME", self.lists)
        scores = [item["score"] for item in matches]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_invalid_inputs(self):
        with self.assertRaises(ValidationError):
            corp.sanctions_match("", self.lists)
        with self.assertRaises(ValidationError):
            corp.sanctions_match("ACME", [])


class InpiAndSocialTests(unittest.TestCase):
    def test_inpi_url(self):
        url = corp.inpi_trademark_search_url("Ferragens Exemplo")
        self.assertTrue(url.startswith("https://busca.inpi.gov.br/pePI/servlet/MarcasServletController?"))
        self.assertIn("ExpressaoPesquisa=Ferragens+Exemplo", url)
        self.assertIn("Action=search", url)

    def test_inpi_url_empty(self):
        with self.assertRaises(ValidationError):
            corp.inpi_trademark_search_url("")

    def test_social_presence(self):
        presence = corp.company_social_presence("Ferragens Exemplo")
        self.assertEqual(
            set(presence),
            {"google", "bing", "duckduckgo", "linkedin", "instagram", "x", "facebook", "youtube"},
        )
        self.assertIn("Ferragens+Exemplo", presence["google"])
        self.assertTrue(presence["linkedin"].startswith("https://www.linkedin.com/search/results/companies/"))
        for url in presence.values():
            self.assertTrue(url.startswith("https://"))

    def test_social_presence_empty(self):
        with self.assertRaises(ValidationError):
            corp.company_social_presence("  ")


if __name__ == "__main__":
    unittest.main()
