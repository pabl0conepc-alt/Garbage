"""Testes ECONINT (xint_econint) — FETCH mockado, fixtures sintéticas, sem rede.

Cobre as 83 funções do módulo (as 2 da OMC não foram implementadas: a API
Timeseries exige chave obrigatória — ver cabeçalho do módulo).
"""

import hashlib
import json
import os
import tempfile
import unittest
import zipfile
from datetime import date
from urllib.parse import unquote

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_econint as mod
from garbage_intel.net import FetchResult


def _result(url, status, body, headers=None):
    if isinstance(body, (dict, list)):
        raw = json.dumps(body).encode("utf-8")
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = body
    return FetchResult(url, url, status, headers or {}, raw, hashlib.sha256(raw).hexdigest(), "192.0.2.1", 1, [])


def _route(mapping):
    """Stub de FETCH: devolve o corpo do primeiro padrão presente na URL."""
    def fetch(url, **options):
        alvo = unquote(url)
        for key, value in mapping.items():
            if key in alvo:
                status, body = value[0], value[1]
                headers = value[2] if len(value) > 2 else None
                return _result(url, status, body, headers)
        return _result(url, 404, "not found")

    return fetch


class _Base(unittest.TestCase):
    def setUp(self):
        self._orig = mod.FETCH

    def tearDown(self):
        mod.FETCH = self._orig

    def _set_route(self, mapping):
        mod.FETCH = _route(mapping)


# ---------------------------------------------------------------------------
# Fixtures sintéticas
# ---------------------------------------------------------------------------

WB_JSON = json.dumps([
    {"page": 1, "pages": 1, "per_page": 100, "total": 2},
    [
        {"country": {"value": "Brazil"}, "date": "2024", "value": 2100000000000},
        {"country": {"value": "Brazil"}, "date": "2023", "value": 2000000000000},
    ],
])

WB_PROJECTS = json.dumps({"projects": {
    "p1": {"project_name": "Projeto ACME", "id": "P123", "countryname": "Brazil",
           "sector": "Energy", "totalamt": 1000000, "status": "Active",
           "boardapprovaldate": "2024-01-01"},
}})

WITS_JSON = json.dumps([
    {"Country": "Brazil", "Product": "ALL", "Year": "2024", "Value": 7.5, "Indicator": "AHS-TOTL"},
])

SDMX_JSON = json.dumps({
    "structure": {
        "dimensions": {
            "series": [
                {"id": "REF_AREA", "values": [{"id": "BRA", "name": "Brazil"}]},
                {"id": "INDICATOR", "values": [{"id": "NGDP_RPCH", "name": "Real GDP growth"}]},
            ],
            "observation": [{"id": "TIME_PERIOD", "values": [{"id": "2023"}, {"id": "2024"}]}],
        },
    },
    "dataSets": [{"series": {"0:0": {"observations": {"0": [3.2], "1": [2.9]}}}}],
})

OECD_FLOWS = json.dumps({"structure": {"dataflows": [
    {"id": "DF_CLI", "name": "Composite Leading Indicators"},
    {"id": "DF_GDP", "name": "GDP"},
]}})

EUROSTAT_JSON = json.dumps({
    "dimension": {"time": {"category": {"index": {"2023": 0, "2024": 1}}}},
    "value": {"0": 100, "1": 110},
})

BLS_JSON = json.dumps({"Results": {"series": [{"seriesID": "CUUR0000SA0", "data": [
    {"year": "2024", "period": "M01", "periodName": "January", "value": "308.5"},
    {"year": "2023", "period": "M12", "periodName": "December", "value": "305.1"},
]}]}})

CENSUS_JSON = json.dumps([
    ["NAME", "B01001_001E", "state"],
    ["California", "39000000", "06"],
])

OWID_CSV = (
    "Entity,Code,Year,GDP per capita\n"
    "Brazil,BRA,2023,9000\n"
    "Brazil,BRA,2024,9500\n"
    "Argentina,ARG,2024,8000\n"
)

COMTRADE_JSON = json.dumps({"data": [
    {"reporterDesc": "Brazil", "partnerDesc": "China", "cmdDesc": "Total",
     "period": 2024, "flowDesc": "Import", "primaryValue": 1000, "netWgt": 500},
    {"reporterDesc": "Brazil", "partnerDesc": "China", "cmdDesc": "Total",
     "period": 2024, "flowDesc": "Import", "primaryValue": 250, "netWgt": 100},
]})

COMTRADE_PARTNERS = json.dumps({"data": [
    {"partnerDesc": "China", "primaryValue": 1000},
    {"partnerDesc": "USA", "primaryValue": 500},
    {"partnerDesc": "World", "primaryValue": 9999},
]})

COMTRADE_PRODUCTS = json.dumps({"data": [
    {"cmdDesc": "Soja", "primaryValue": 800},
    {"cmdDesc": "Minério", "primaryValue": 200},
]})

COMTRADE_X = json.dumps({"data": [{"primaryValue": 1500}]})
COMTRADE_M = json.dumps({"data": [{"primaryValue": 1000}]})
COMTRADE_AVAIL = json.dumps({"data": [{"primaryValue": 1}]})

TRADE_DEP_JSON = json.dumps({"data": [
    {"partnerDesc": "China", "cmdDesc": "Soja", "primaryValue": 1000},
    {"partnerDesc": "USA", "cmdDesc": "Minério", "primaryValue": 500},
]})

OEC_TRADE = json.dumps({"data": [
    {"HS6": "120100", "Trade Value": 500},
    {"HS6": "260100", "Trade Value": 300},
]})

OEC_PROFILE = json.dumps({"data": [
    {"Importer Country": "China", "Exporter Country": "Brazil", "Trade Value": 500},
    {"Importer Country": "USA", "Exporter Country": "Brazil", "Trade Value": 300},
]})

OEC_ECI = json.dumps({"data": [
    {"Year": 2023, "ECI": 0.5},
    {"Year": 2024, "ECI": 0.6},
]})

OEC_TARIFFS = json.dumps({"data": [
    {"HS6": "1201", "Year": 2024, "Tariff Value": 10.0},
]})

UNCTAD_JSON = json.dumps({"value": [
    {"Economy": "BRA", "Year": 2023, "Value": 100, "Flow": "Exports"},
    {"Economy": "BRA", "Year": 2024, "Value": 120, "Flow": "Exports"},
    {"Economy": "BRA", "Year": 2024, "Value": 80, "Flow": "Imports"},
]})

BACI_CSV = (
    "i,j,t,k,v,q\n"
    "76,156,2024,1201,5000,100\n"
    "76,250,2024,1201,3000,50\n"
)

SIDRA_JSON = json.dumps([
    {"D1N": "Brasil", "D3N": "janeiro 2024", "V": "0.42",
     "VN": "IPCA - Var. % mensal", "MN": "%"},
])

SIDRA_META = json.dumps({
    "nome": "IPCA", "variaveis": [{"nome": "IPCA - Var. % mensal"}],
    "periodos": ["2024"],
})

PNAD_JSON = json.dumps([
    {"D1N": "Brasil", "D3N": "1º trimestre 2024", "V": "7.9"},
])

PIB_MUN_JSON = json.dumps([
    {"D1N": "São Gonçalo", "D3N": "2024", "V": "12345678"},
])

IPEADATA_VALORES = json.dumps({"value": [
    {"DATA": "2024-01-01", "VALVALOR": 0.42},
    {"DATA": "2024-02-01", "VALVALOR": 0.5},
]})

IPEADATA_ULTIMO = json.dumps({"value": [
    {"DATA": "2024-02-01", "VALVALOR": 0.5},
]})

IPEADATA_SEARCH = json.dumps({"value": [
    {"SERCODIGO": "PRECOS12_IPCAG12", "SERNOME": "IPCA - geral"},
]})

FGV_CSV = "data,igp-m\n2024-01,0.5\n2024-02,0.6\n"

CAGED_CSV = (
    "uf,setor,competencia,saldo,admissoes,desligamentos\n"
    "RJ,Indústria,2024-01,1000,5000,4000\n"
    "SP,Comércio,2024-01,500,3000,2500\n"
)

CKAN_JSON = json.dumps({"success": True, "result": {"results": [
    {"resources": [{"format": "CSV", "url": "https://dados.gov.br/caged.csv"}]},
]}})

CEPAL_JSON = json.dumps([
    {"country": "Brazil", "country_code": "BRA", "year": 2024, "value": 3.5},
    {"country": "Brazil", "country_code": "BRA", "year": 2023, "value": 2.9},
])

USA_JSON = json.dumps({"results": [
    {"Award ID": "A1", "Recipient Name": "ACME Corp", "Award Amount": 1000000,
     "Awarding Agency": "Department of Defense", "Awarding Sub Agency": "Army",
     "Start Date": "2024-01-01", "End Date": "2025-01-01", "Description": "Test"},
]})

USA_JSON2 = json.dumps({"results": [
    {"Award ID": "A1", "Recipient Name": "ACME Corp", "Award Amount": 1000000,
     "Awarding Agency": "Department of Defense"},
    {"Award ID": "A2", "Recipient Name": "OTHER Corp", "Award Amount": 500000,
     "Awarding Agency": "Department of Defense"},
]})

TED_JSON = json.dumps({"notices": [
    {"publication-number": "123", "publication-date": "2024-01-01",
     "notice-title": {"eng": "Test tender"}, "buyer-name": {"eng": "ACME Buyer"},
     "winner-name": {"eng": "ACME Winner"}, "classification-cpv": "72000000",
     "total-value": "1000000", "buyer-country": "DE"},
]})

FTS_CSV = (
    "beneficiary,programme,amount,year\n"
    "ACME Corp,Horizon Europe,1000000,2024\n"
    "OTHER,ERDF,500000,2024\n"
)

CORDIS_CSV = (
    "title,acronym,coordinator,totalCost,startDate,endDate\n"
    "Project Alpha,ALPHA,ACME University,1000000,2020-01-01,2023-12-31\n"
)

UNODC_CSV = "country,year,homicide rate\nBrazil,2024,20.5\nArgentina,2024,5.0\n"

CPI_CSV = "country,score,rank,year\nBrazil,38,104,2024\nArgentina,45,90,2024\n"
CPI_IRA_CSV = "country,score,rank,year\nIrã,30,150,2024\n"
BASEL_CSV = "country,score,rank,year\nBrazil,6.5,80,2024\n"
BASEL_IRA_CSV = "country,score,rank,year\nIrã,7.5,100,2024\n"
HDI_CSV = (
    "country,hdi,rank,year,life expectancy,mean years of schooling,gni per capita\n"
    "Brazil,0.76,80,2024,75.0,8.5,15000\n"
)
KOF_CSV = "country,kof,rank,year,economic,social,political\nBrazil,78.5,30,2024,80.0,75.0,70.0\n"
HERITAGE_CSV = (
    "country,overall score,rank,year,rule of law,government size,regulatory efficiency,open markets\n"
    "Brazil,60.0,100,2024,50.0,65.0,55.0,70.0\n"
)
FRASER_CSV = (
    "country,summary,rank,year,size of government,legal system,sound money,freedom to trade,regulation\n"
    "Brazil,6.5,100,2024,6.0,5.5,7.0,6.5,6.0\n"
)
GII_CSV = "country,gii,rank,year,innovation input,innovation output\nBrazil,35.0,50,2024,40.0,30.0\n"
FAO_JSON = json.dumps({"data": [
    {"Item": "Milho", "Area": "Brazil", "Year": 2024, "Value": 250.0, "Unit": "USD/t"},
]})
OPEC_CSV = "country,production,reserves,year\nSaudi Arabia,9000,260000,2024\n"
GIOC_CSV = "country,criminality,rank,year,resilience\nBrazil,6.0,80,2024,5.0\n"
GIOC_IRA_CSV = "country,criminality,rank,year,resilience\nIrã,8.0,20,2024,3.0\n"
FSI_CSV = "country,total,rank,year,cohesion,economic,political,social\nBrazil,75.0,90,2024,7.0,6.5,7.5,8.0\n"
FSI_IRA_CSV = "country,total,rank,year,cohesion,economic,political,social\nIrã,95.0,10,2024,9.0,9.5,9.0,9.5\n"
TJN_CSV = "country,secrecy score,rank,year\nBrazil,65.0,40,2024\n"

FRANKFURTER_JSON = json.dumps({"rates": {
    "2024-01-02": {"USD": 1.10},
    "2024-01-03": {"USD": 1.12},
    "2024-01-04": {"USD": 1.11},
}})

WB_KEY = "api.worldbank.org/v2/country"
SDMX_KEY = "api.imf.org/external/sdmx/2.1/data/WEO"
ILO_KEY = "sdmx.ilo.org/rest/data/ILO,DF_UNE_TOTL"
COMTRADE_KEY = "comtradeapi.un.org/public/v1/preview"
UNCTAD_KEY = "unctadstat-api.unctad.org/datamart-api"
USA_KEY = "api.usaspending.gov/api/v2/search/spending_by_award"
TED_KEY = "api.ted.europa.eu/v3/notices/search"

CASES = [
    ("wb_indicator", "econint_wb_indicator", ("NY.GDP.MKTP.CD", "BRA"), {},
     {WB_KEY: (200, WB_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2),
                   s.assertEqual(o["serie"][-1]["valor"], 2100000000000))),
    ("wb_profile", "econint_wb_country_profile", ("BRA",), {},
     {WB_KEY: (200, WB_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["ano"], "2024"),
                   s.assertEqual(o["indicadores"]["pib_usd"], 2100000000000))),
    ("wb_compare", "econint_wb_indicator_compare", ("NY.GDP.MKTP.CD", ["BRA", "ARG"]), {"ano": 2024},
     {WB_KEY: (200, WB_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tabela"]), 2),
                   s.assertEqual(o["tabela"][0]["valor"], 2100000000000))),
    ("wb_projects", "econint_wb_projects", (), {"pais": "BRA"},
     {"search.worldbank.org/api/projects": (200, WB_PROJECTS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["projetos"]), 1),
                   s.assertEqual(o["projetos"][0]["nome"], "Projeto ACME"))),
    ("wits", "econint_wits_tariff", ("BRA",), {},
     {"wits.worldbank.org/API/V1/wits/datasource/tradestats-tariff": (200, WITS_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tarifas"]), 1),
                   s.assertEqual(o["tarifas"][0]["tarifa_media"], 7.5))),
    ("imf_weo", "econint_imf_weo", ("NGDP_RPCH", "BRA"), {},
     {SDMX_KEY: (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2),
                   s.assertEqual(o["serie"][-1]["valor"], 2.9))),
    ("imf_weo_ano", "econint_imf_weo", ("NGDP_RPCH", "BRA"), {"ano": 2024},
     {SDMX_KEY: (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 1),
                   s.assertEqual(o["serie"][0]["periodo"], "2024"))),
    ("imf_country", "econint_imf_country", ("BRA",), {},
     {SDMX_KEY: (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]),
                   s.assertEqual(o["indicadores"]["pib_real_pct"]["valor"], 2.9))),
    ("imf_sdr", "econint_imf_sdr_rate", (), {"data": "2024-01-02"},
     {"api.imf.org/external/sdmx/2.1/data/IFS": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("oecd_indicator", "econint_oecd_indicator",
     ("OECD.SDD.STES,DSD_STES@DF_CLI,1.0", "CLI", "BRA"), {},
     {"sdmx.oecd.org/public/rest/data/": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("oecd_list", "econint_oecd_dataset_list", (), {"termo": "Leading"},
     {"sdmx.oecd.org/public/rest/dataflow": (200, OECD_FLOWS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["datasets"]), 1),
                   s.assertEqual(o["datasets"][0]["id"], "DF_CLI"))),
    ("eurostat_dataset", "econint_eurostat_dataset", ("nama_10_gdp",), {},
     {"ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data/nama_10_gdp": (200, EUROSTAT_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2),
                   s.assertEqual(o["serie"][-1]["valor"], 110))),
    ("eurostat_indicator", "econint_eurostat_indicator", ("pib", "BR"), {},
     {"ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data/nama_10_gdp": (200, EUROSTAT_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("ecb_exchange", "econint_ecb_exchange_rates", (), {},
     {"data-api.ecb.europa.eu/service/data/EXR": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("ecb_interest", "econint_ecb_interest_rates", (), {},
     {"data-api.ecb.europa.eu/service/data/FM": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("ecb_dataset", "econint_ecb_dataset", ("EXR", "M..EUR.SP00.A"), {},
     {"data-api.ecb.europa.eu/service/data/EXR": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["dataset"], "EXR"))),
    ("bis_dataset", "econint_bis_dataset", ("WS_EER", "BRA.A.N"), {},
     {"stats.bis.org/api/v1/data/WS_EER": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["dataset"], "WS_EER"))),
    ("bis_credit_gap", "econint_bis_credit_gap", ("BRA",), {},
     {"stats.bis.org/api/v1/data/WS_CREDIT_GAP": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("bis_eer", "econint_bis_exchange_rate", ("BRA",), {},
     {"stats.bis.org/api/v1/data/WS_EER": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("bls_series", "econint_bls_series", ("CUUR0000SA0",), {},
     {"api.bls.gov/publicAPI/v2/timeseries/data/": (200, BLS_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["valores"]), 2),
                   s.assertEqual(o["valores"][-1]["valor"], 308.5))),
    ("bls_cpi", "econint_bls_cpi", (), {},
     {"api.bls.gov/publicAPI/v2/timeseries/data/": (200, BLS_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["serie"], "CUUR0000SA0"),
                   s.assertEqual(len(o["valores"]), 2))),
    ("bls_unemp", "econint_bls_unemployment", (), {},
     {"api.bls.gov/publicAPI/v2/timeseries/data/": (200, BLS_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["serie"], "LNS14000000"))),
    ("bls_unemp_ca", "econint_bls_unemployment", (), {"estado": "CA"},
     {"api.bls.gov/publicAPI/v2/timeseries/data/": (200, BLS_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["serie"], "LASST060000000000003"))),
    ("census_acs", "econint_census_acs", ("B01001_001E", "state:06"), {},
     {"api.census.gov/data/": (200, CENSUS_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["valores"]), 1),
                   s.assertEqual(o["valores"][0]["valor"], 39000000.0),
                   s.assertEqual(o["valores"][0]["nome"], "California"))),
    ("owid", "econint_owid_indicator", ("gdp-per-capita-worldbank", "Brazil"), {},
     {"ourworldindata.org/grapher/": (200, OWID_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2),
                   s.assertEqual(o["serie"][-1]["valor"], 9500.0))),
    ("comtrade_flow", "econint_comtrade_flow", ("BRA", "CHN", "TOTAL", 2024), {},
     {COMTRADE_KEY: (200, COMTRADE_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["registros"]), 2),
                   s.assertEqual(o["registros"][0]["valor_usd"], 1000.0))),
    ("comtrade_partner", "econint_comtrade_partner_share", ("BRA", 2024), {},
     {COMTRADE_KEY: (200, COMTRADE_PARTNERS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["parceiros"]), 2),
                   s.assertEqual(o["total_usd"], 1500.0),
                   s.assertEqual(o["parceiros"][0]["parceiro"], "China"),
                   s.assertEqual(o["parceiros"][0]["participacao"], 0.6667))),
    ("comtrade_products", "econint_comtrade_top_products", ("BRA", 2024), {},
     {COMTRADE_KEY: (200, COMTRADE_PRODUCTS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["produtos"][0]["produto"], "Soja"),
                   s.assertEqual(o["produtos"][0]["valor_usd"], 800.0))),
    ("comtrade_balance", "econint_comtrade_balance", ("BRA", "CHN"), {"ano": 2024},
     {"flowCode=X": (200, COMTRADE_X), "flowCode=M": (200, COMTRADE_M)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["exportacoes"], 1500.0),
                   s.assertEqual(o["importacoes"], 1000.0), s.assertEqual(o["saldo"], 500.0))),
    ("comtrade_avail", "econint_comtrade_availability", ("BRA",), {},
     {COMTRADE_KEY: (200, COMTRADE_AVAIL)},
     lambda s, o: (s.assertTrue(o["ok"]),
                   s.assertEqual(len(o["anos_disponiveis"]), 7),
                   s.assertEqual(o["anos_disponiveis"][-1], date.today().year))),
    ("oec_bilateral", "econint_oec_bilateral_trade", ("BRA", "CHN", 2024), {},
     {"api.oec.world/tesseract/data.jsonrecords?cube=trade_i_baci_a_92": (200, OEC_TRADE)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["produtos"][0]["produto"], "120100"),
                   s.assertEqual(o["produtos"][0]["valor_usd"], 500.0))),
    ("oec_profile", "econint_oec_country_profile", ("BRA", 2024), {},
     {"api.oec.world/tesseract/data.jsonrecords?cube=trade_i_baci_a_92": (200, OEC_PROFILE)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["exportacoes_total"], 800.0),
                   s.assertEqual(o["top_destinos"][0]["parceiro"], "China"))),
    ("oec_eci", "econint_oec_complexity", ("BRA",), {"tipo": "eci"},
     {"api.oec.world/tesseract/data.jsonrecords?cube=complexity_i_eci_a": (200, OEC_ECI)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2),
                   s.assertEqual(o["serie"][-1]["valor"], 0.6))),
    ("oec_tariffs", "econint_oec_tariffs", ("BRA",), {},
     {"api.oec.world/tesseract/data.jsonrecords?cube=tariffs_i_wits_a": (200, OEC_TARIFFS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tarifas"]), 1),
                   s.assertEqual(o["tarifas"][0]["tarifa"], 10.0))),
    ("unctad_indicator", "econint_unctad_indicator", ("Value", "BRA"), {},
     {UNCTAD_KEY: (200, UNCTAD_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 3))),
    ("unctad_fdi", "econint_unctad_fdi", ("BRA",), {},
     {UNCTAD_KEY: (200, UNCTAD_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 3))),
    ("unctad_trade", "econint_unctad_trade", ("BRA",), {},
     {UNCTAD_KEY: (200, UNCTAD_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["exportacoes"], 220.0),
                   s.assertEqual(o["importacoes"], 80.0), s.assertEqual(o["saldo"], 140.0))),
    ("cepii_baci", "econint_cepii_baci_flow", ("BRA", "CHN", "1201", 2024), {"dados": BACI_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["registros"]), 1),
                   s.assertEqual(o["registros"][0]["valor_usd"], 5000.0))),
    ("sidra_table", "econint_sidra_table", ("1737",), {},
     {"apisidra.ibge.gov.br/values/t/1737/n1/all": (200, SIDRA_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["valores"]), 1),
                   s.assertEqual(o["valores"][0]["valor"], 0.42))),
    ("sidra_meta", "econint_sidra_metadata", ("1737",), {},
     {"apisidra.ibge.gov.br/values/t/1737": (200, SIDRA_META)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["nome"], "IPCA"),
                   s.assertEqual(o["variaveis"], ["IPCA - Var. % mensal"]))),
    ("sidra_ipca", "econint_sidra_ipca", (), {},
     {"apisidra.ibge.gov.br/values/t/1737/n1/all/v/63": (200, SIDRA_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["tabela"], "1737"),
                   s.assertEqual(o["valores"][0]["valor"], 0.42))),
    ("sidra_pnad", "econint_sidra_pnad_unemployment", (), {},
     {"apisidra.ibge.gov.br/values/t/4099/n1/all/v/4099": (200, PNAD_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["valores"][0]["valor"], 7.9))),
    ("sidra_pib_mun", "econint_sidra_pib_municipio", ("São Gonçalo", 2024), {},
     {"apisidra.ibge.gov.br/values/t/5938/n6/all/v/37/p/2024": (200, PIB_MUN_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["valores"]), 1),
                   s.assertEqual(o["valores"][0]["municipio"], "São Gonçalo"))),
    ("ipeadata_serie", "econint_ipeadata_serie", ("PRECOS12_IPCAG12",), {},
     {"ipeadata.gov.br/api/odata4/ValoresSerie": (200, IPEADATA_VALORES)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2),
                   s.assertEqual(o["serie"][-1]["valor"], 0.5))),
    ("ipeadata_search", "econint_ipeadata_search", ("IPCA",), {},
     {"ipeadata.gov.br/api/odata4/Series": (200, IPEADATA_SEARCH)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["series"]), 1),
                   s.assertEqual(o["series"][0]["codigo"], "PRECOS12_IPCAG12"))),
    ("ipeadata_ultimo", "econint_ipeadata_ultimo_valor", ("PRECOS12_IPCAG12",), {},
     {"ipeadata.gov.br/api/odata4/ValoresSerie": (200, IPEADATA_ULTIMO)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["valor"], 0.5),
                   s.assertEqual(o["data"], "2024-02-01"))),
    ("cepal", "econint_cepal_indicator", ("PIB", "Brazil"), {"dados": CEPAL_JSON},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2),
                   s.assertEqual(o["serie"][-1]["valor"], 3.5))),
    ("ilo_indicator", "econint_ilo_indicator", ("UNE_TOTL", "BRA"), {},
     {ILO_KEY: (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("ilo_unemp", "econint_ilo_unemployment", ("BRA",), {"ano": 2024},
     {ILO_KEY: (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 1),
                   s.assertEqual(o["serie"][0]["periodo"], "2024"))),
    ("ilo_prod", "econint_labor_productivity", ("BRA",), {},
     {"sdmx.ilo.org/rest/data/ILO,DF_LP_GDP": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("ilo_informality", "econint_informality_rate", ("BRA",), {},
     {"sdmx.ilo.org/rest/data/ILO,DF_IFL_2IFL": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("usa_recipient", "econint_usaspending_recipient", ("ACME",), {},
     {USA_KEY: (200, USA_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["awards"]), 1),
                   s.assertEqual(o["awards"][0]["beneficiario"], "ACME Corp"))),
    ("usa_awards", "econint_usaspending_awards", (), {"agencia": "Department of Defense"},
     {USA_KEY: (200, USA_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["awards"]), 1))),
    ("usa_totals", "econint_usaspending_agency_totals", (), {"agencia": "Department of Defense", "ano": 2024},
     {USA_KEY: (200, USA_JSON2)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["total"], 1500000.0),
                   s.assertEqual(o["n_awards"], 2))),
    ("ted_awards", "econint_ted_awards", ("ACME",), {},
     {TED_KEY: (200, TED_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["contratos"]), 1),
                   s.assertEqual(o["contratos"][0]["titulo"], "Test tender"),
                   s.assertEqual(o["contratos"][0]["vencedor"], "ACME Winner"))),
    ("ted_open", "econint_ted_tenders_open", (), {"cpv": "72000000"},
     {TED_KEY: (200, TED_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["avisos"]), 1))),
    ("fts_beneficiary", "econint_eu_fts_beneficiary", ("ACME",), {"dados": FTS_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["financiamentos"]), 1),
                   s.assertEqual(o["financiamentos"][0]["valor"], 1000000.0))),
    ("fts_totals", "econint_eu_fts_program_totals", (), {"programa": "Horizon Europe", "dados": FTS_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["total"], 1000000.0),
                   s.assertEqual(o["por_programa"], {"Horizon Europe": 1000000.0}))),
    ("cordis_project", "econint_cordis_project", ("Alpha",), {"dados": CORDIS_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["projetos"]), 1),
                   s.assertEqual(o["projetos"][0]["titulo"], "Project Alpha"))),
    ("cordis_dump", "econint_cordis_project", ("Alpha",), {},
     {"cordis.europa.eu/data/cordis-h2020projects.csv": (200, CORDIS_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["projetos"]), 1))),
    ("cordis_participant", "econint_cordis_participant", ("ACME University",), {"dados": CORDIS_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["participacoes"]), 1))),
    ("unodc", "econint_unodc_indicator", ("homicide rate", "Brazil"), {"dados": UNODC_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 1),
                   s.assertEqual(o["serie"][0]["valor"], 20.5))),
    ("ti_cpi", "econint_ti_cpi_country", ("Brazil",), {"dados": CPI_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertTrue(o["encontrado"]),
                   s.assertEqual(o["score"], 38.0), s.assertEqual(o["rank"], 104.0))),
    ("ti_cpi_compare", "econint_ti_cpi_compare", (["Brazil", "Argentina"],), {"dados": CPI_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tabela"]), 2),
                   s.assertEqual(o["tabela"][1]["score"], 45.0))),
    ("basel", "econint_basel_aml_score", ("Brazil",), {"dados": BASEL_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertTrue(o["encontrado"]),
                   s.assertEqual(o["score"], 6.5))),
    ("basel_compare", "econint_basel_aml_compare", (["Brazil", "Argentina"],), {"dados": "country,score,rank,year\nBrazil,6.5,80,2024\nArgentina,5.0,90,2024\n"},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tabela"]), 2),
                   s.assertEqual(o["tabela"][0]["score"], 6.5))),
    ("hdi", "econint_undp_hdi", ("Brazil",), {"dados": HDI_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertTrue(o["encontrado"]),
                   s.assertEqual(o["score"], 0.76),
                   s.assertEqual(o["componentes"]["saude"], 75.0),
                   s.assertEqual(o["componentes"]["renda"], 15000.0))),
    ("hdi_compare", "econint_undp_hdi_compare", (["Brazil", "Argentina"],), {"dados": "country,hdi,rank,year\nBrazil,0.76,80,2024\nArgentina,0.85,40,2024\n"},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tabela"]), 2),
                   s.assertEqual(o["tabela"][1]["score"], 0.85))),
    ("kof", "econint_kof_globalisation", ("Brazil",), {"dados": KOF_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 78.5),
                   s.assertEqual(o["dimensoes"]["economica"], 80.0))),
    ("heritage", "econint_heritage_freedom", ("Brazil",), {"dados": HERITAGE_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 60.0),
                   s.assertEqual(o["pilares"]["mercados_abertos"], 70.0))),
    ("fraser", "econint_fraser_freedom", ("Brazil",), {"dados": FRASER_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 6.5),
                   s.assertEqual(o["areas"]["moeda"], 7.0))),
    ("gii", "econint_wipo_gii", ("Brazil",), {"dados": GII_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 35.0),
                   s.assertEqual(o["pilares"]["insumos"], 40.0))),
    ("faostat", "econint_faostat_price", ("56",), {"pais": "76", "ano": 2024},
     {"fenixservices.fao.org/faostat/api/v1/en/data/PP": (200, FAO_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 1),
                   s.assertEqual(o["serie"][0]["valor"], 250.0))),
    ("opec", "econint_opec_production", ("Saudi Arabia",), {"dados": OPEC_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 9000.0),
                   s.assertEqual(o["reservas"], 260000.0))),
    ("gioc", "econint_gioc_score", ("Brazil",), {"dados": GIOC_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 6.0),
                   s.assertEqual(o["resiliencia"], 5.0))),
    ("fsi", "econint_fragile_states_score", ("Brazil",), {"dados": FSI_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 75.0),
                   s.assertEqual(o["indicadores"]["coesao"], 7.0))),
    ("tjn", "econint_tjn_secrecy_score", ("Brazil",), {"dados": TJN_CSV},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 65.0))),
    ("risk_bra", "econint_country_risk_profile", ("Brazil",),
     {"dados_indices": {"cpi": CPI_CSV, "basel": BASEL_CSV, "fsi": FSI_CSV, "gioc": GIOC_CSV}},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 40),
                   s.assertEqual(o["risco"], "médio"), s.assertEqual(len(o["fatores"]), 2))),
    ("risk_ira", "econint_country_risk_profile", ("Irã",),
     {"dados_indices": {"cpi": CPI_IRA_CSV, "basel": BASEL_IRA_CSV, "fsi": FSI_IRA_CSV, "gioc": GIOC_IRA_CSV}},
     {},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 100),
                   s.assertEqual(o["risco"], "alto"), s.assertEqual(len(o["fatores"]), 5))),
    ("trade_dependency", "econint_trade_dependency", ("BRA", 2024), {},
     {COMTRADE_KEY: (200, TRADE_DEP_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["top_parceiro"]["parceiro"], "China"),
                   s.assertEqual(o["top_parceiro_pct"], 0.6667),
                   s.assertEqual(o["hhi_produtos"], 0.5556),
                   s.assertEqual(o["n_parceiros"], 2), s.assertEqual(o["n_produtos"], 2))),
    ("fx_vol", "econint_fx_volatility", ("USD", "2024-01-02", "2024-01-04"), {},
     {"api.frankfurter.app/": (200, FRANKFURTER_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]),
                   s.assertAlmostEqual(o["volatilidade_diaria"], 0.013555, places=6),
                   s.assertAlmostEqual(o["volatilidade_anualizada"], 0.2152, places=4),
                   s.assertEqual(len(o["retornos"]), 2))),
    ("inflation_compare", "econint_inflation_compare", (["BRA", "ARG"],), {"ano": 2024},
     {WB_KEY: (200, WB_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tabela"]), 2),
                   s.assertEqual(o["tabela"][0]["valor"], 2100000000000))),
    ("gdp_compare", "econint_gdp_compare", (["BRA", "ARG"],), {"ano": 2024},
     {WB_KEY: (200, WB_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tabela"]), 2),
                   s.assertEqual(o["tabela"][0]["pib_nominal_usd"], 2100000000000),
                   s.assertEqual(o["tabela"][0]["pib_ppc_usd"], 2100000000000))),
    ("ppp_compare", "econint_ppp_compare", (["BRA", "ARG"],), {"ano": 2024},
     {WB_KEY: (200, WB_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tabela"]), 2))),
    ("tax_compare", "econint_tax_revenue_compare", (["BRA", "ARG"],), {"ano": 2024},
     {WB_KEY: (200, WB_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["tabela"]), 2))),
]


def _make_case(case):
    nome, fn_name, args, kwargs, mapping, check = case

    def test(self):
        self._set_route(mapping)
        fn = getattr(mod, fn_name)
        out = fn(*args, **kwargs)
        check(self, out)

    test.__name__ = f"test_case_{nome}"
    return test


class CasesTests(_Base):
    pass


for _case in CASES:
    setattr(CasesTests, f"test_case_{_case[0]}", _make_case(_case))


class LocalFileTests(_Base):
    def _temp_csv(self, texto):
        fh = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False)
        fh.write(texto)
        fh.close()
        return fh.name

    def test_fgv_arquivo(self):
        nome = self._temp_csv(FGV_CSV)
        try:
            out = mod.econint_fgv_indicator("IGP-M", nome)
            self.assertTrue(out["ok"])
            self.assertEqual(len(out["valores"]), 2)
            self.assertEqual(out["valores"][-1]["valor"], 0.6)
        finally:
            os.unlink(nome)

    def test_fgv_arquivo_inexistente(self):
        out = mod.econint_fgv_indicator("IGP-M", "/tmp/nao-existe-fgv.csv")
        self.assertFalse(out["ok"])

    def test_caged_arquivo(self):
        nome = self._temp_csv(CAGED_CSV)
        try:
            out = mod.econint_caged_saldo(uf="RJ", arquivo=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(len(out["valores"]), 1)
            self.assertEqual(out["valores"][0]["saldo"], 1000.0)
            self.assertEqual(out["valores"][0]["admissoes"], 5000.0)
        finally:
            os.unlink(nome)

    def test_caged_ckan(self):
        self._set_route({
            "dados.gov.br/api/3/action/package_search": (200, CKAN_JSON),
            "dados.gov.br/caged.csv": (200, CAGED_CSV),
        })
        out = mod.econint_caged_saldo(uf="SP")
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["valores"]), 1)
        self.assertEqual(out["valores"][0]["saldo"], 500.0)

    def test_cepal_arquivo(self):
        nome = self._temp_csv(CEPAL_JSON)
        try:
            out = mod.econint_cepal_indicator("PIB", "Brazil", arquivo=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(len(out["serie"]), 2)
        finally:
            os.unlink(nome)

    def test_fts_arquivo(self):
        nome = self._temp_csv(FTS_CSV)
        try:
            out = mod.econint_eu_fts_beneficiary("ACME", arquivo=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(len(out["financiamentos"]), 1)
        finally:
            os.unlink(nome)

    def test_cordis_arquivo(self):
        nome = self._temp_csv(CORDIS_CSV)
        try:
            out = mod.econint_cordis_participant("ACME University", arquivo=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(len(out["participacoes"]), 1)
        finally:
            os.unlink(nome)

    def test_unodc_arquivo(self):
        nome = self._temp_csv(UNODC_CSV)
        try:
            out = mod.econint_unodc_indicator("homicide rate", "Brazil", arquivo=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(out["serie"][0]["valor"], 20.5)
        finally:
            os.unlink(nome)

    def test_baci_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            caminho = os.path.join(tmp, "baci.zip")
            with zipfile.ZipFile(caminho, "w") as zf:
                zf.writestr("baci2024.csv", BACI_CSV)
            out = mod.econint_cepii_baci_flow("BRA", "CHN", "1201", 2024, arquivo=caminho)
            self.assertTrue(out["ok"])
            self.assertEqual(len(out["registros"]), 1)
            self.assertEqual(out["registros"][0]["valor_usd"], 5000.0)


class NoDataTests(_Base):
    def test_cepal_sem_dados(self):
        out = mod.econint_cepal_indicator("PIB", "Brazil")
        self.assertFalse(out["ok"])
        self.assertIn("CEPALSTAT", out["error"])

    def test_fts_sem_dados(self):
        out = mod.econint_eu_fts_beneficiary("ACME")
        self.assertFalse(out["ok"])

    def test_fts_totals_sem_dados(self):
        out = mod.econint_eu_fts_program_totals()
        self.assertFalse(out["ok"])

    def test_unodc_sem_dados(self):
        out = mod.econint_unodc_indicator("homicide rate", "Brazil")
        self.assertFalse(out["ok"])

    def test_ti_cpi_sem_dados(self):
        out = mod.econint_ti_cpi_country("Brazil")
        self.assertFalse(out["ok"])

    def test_baci_sem_dados(self):
        out = mod.econint_cepii_baci_flow("BRA", "CHN", "1201", 2024)
        self.assertFalse(out["ok"])
        self.assertIn("BACI", out["error"])

    def test_faostat_produto_nao_numerico(self):
        out = mod.econint_faostat_price("milho")
        self.assertFalse(out["ok"])
        self.assertIn("código numérico", out["error"])

    def test_index_pais_ausente(self):
        out = mod.econint_ti_cpi_country("França", dados=CPI_CSV)
        self.assertTrue(out["ok"])
        self.assertFalse(out["encontrado"])


class ValidationTests(_Base):
    def test_wb_compare_um_pais(self):
        with self.assertRaises(ValidationError):
            mod.econint_wb_indicator_compare("NY.GDP.MKTP.CD", ["BRA"])

    def test_comtrade_fluxo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.econint_comtrade_flow("BRA", "CHN", "TOTAL", 2024, fluxo="Z")

    def test_comtrade_pais_desconhecido(self):
        with self.assertRaises(ValidationError):
            mod.econint_comtrade_flow("XXX", "CHN", "TOTAL", 2024)

    def test_oec_complexity_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            mod.econint_oec_complexity("BRA", tipo="x")

    def test_bls_estado_invalido(self):
        with self.assertRaises(ValidationError):
            mod.econint_bls_unemployment(estado="XX")

    def test_sidra_tabela_invalida(self):
        with self.assertRaises(ValidationError):
            mod.econint_sidra_table("abc")

    def test_imf_pais_invalido(self):
        with self.assertRaises(ValidationError):
            mod.econint_imf_weo("NGDP_RPCH", "BR")

    def test_fx_moeda_invalida(self):
        with self.assertRaises(ValidationError):
            mod.econint_fx_volatility("US", "2024-01-02", "2024-01-04")

    def test_fx_data_invalida(self):
        with self.assertRaises(ValidationError):
            mod.econint_fx_volatility("USD", "02/01/2024", "2024-01-04")

    def test_ano_invalido(self):
        with self.assertRaises(ValidationError):
            mod.econint_comtrade_flow("BRA", "CHN", "TOTAL", 99)

    def test_ti_compare_um_pais(self):
        with self.assertRaises(ValidationError):
            mod.econint_ti_cpi_compare(["Brazil"], dados=CPI_CSV)

    def test_nome_vazio(self):
        with self.assertRaises(ValidationError):
            mod.econint_usaspending_recipient("")


class RemoteErrorTests(_Base):
    def test_wb_http_500(self):
        self._set_route({WB_KEY: (500, "erro")})
        out = mod.econint_wb_indicator("NY.GDP.MKTP.CD", "BRA")
        self.assertFalse(out["ok"])
        self.assertIn("500", out["error"])

    def test_comtrade_rate_limit(self):
        self._set_route({COMTRADE_KEY: (429, "", {"retry-after": "60"})})
        out = mod.econint_comtrade_flow("BRA", "CHN", "TOTAL", 2024)
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("rate_limited"))
        self.assertEqual(out.get("retry_after"), "60")

    def test_imf_json_invalido(self):
        self._set_route({SDMX_KEY: (200, "não-json")})
        out = mod.econint_imf_weo("NGDP_RPCH", "BRA")
        self.assertFalse(out["ok"])
        self.assertIn("JSON inválido", out["error"])

    def test_404(self):
        self._set_route({})
        out = mod.econint_wb_indicator("NY.GDP.MKTP.CD", "BRA")
        self.assertFalse(out["ok"])
        self.assertIn("404", out["error"])


class ConsistencyTests(unittest.TestCase):
    def test_all_manifest_functions_exist(self):
        with open(os.path.expanduser(
                "~/workspace/garbeige-funcoes/xint/xint-manifest.json")) as fh:
            manifest = json.load(fh)
        want = [f["name"] for f in manifest["functions"] if f["module"] == "xint_econint"]
        missing = [n for n in want if not hasattr(mod, n)]
        # As 2 da OMC não foram implementadas de propósito (chave obrigatória).
        self.assertEqual(missing, ["econint_wto_indicator", "econint_wto_services_trade"])

    def test_all_and_sources(self):
        self.assertEqual(len(mod.__all__), 83)
        self.assertEqual(len(mod.SOURCES), 42)
        for nome in mod.__all__:
            self.assertTrue(callable(getattr(mod, nome)), nome)
        for chave, fonte in mod.SOURCES.items():
            self.assertIn("nome", fonte)
            self.assertIn("url", fonte)
            self.assertTrue(fonte["url"].startswith("https://"), fonte)
            self.assertIn("needs_key", fonte)
            self.assertIn("free_tier", fonte)
            for fn in fonte["functions"]:
                self.assertIn(fn, mod.__all__, (chave, fn))

    def test_cases_cover_all_functions(self):
        cobertas = {c[1] for c in CASES}
        faltando = set(mod.__all__) - cobertas
        self.assertEqual(faltando, {"econint_fgv_indicator", "econint_caged_saldo"})


if __name__ == "__main__":
    unittest.main()
