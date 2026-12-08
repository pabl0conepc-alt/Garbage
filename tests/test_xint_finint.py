"""Testes do módulo xint_finint — FININT, sem rede ao vivo.

O FETCH do módulo é trocado por stubs que devolvem corpos sintéticos por
URL; nada aqui toca a rede. Cada função do manifesto tem ao menos um teste
(casos em CASES + testes explícitos para offline/compostos/arquivos).
"""

import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from urllib.parse import unquote

from garbage_intel.errors import ValidationError
from garbage_intel.modules import xint_finint as mod
from garbage_intel.net import FetchResult

CNPJ = "11222333000181"
LEI = "5493006KJTIH0V1B4239"

OFAC_SDN = '1,"ACME HOLDINGS",Entity,SDN RUSSIA\n2,"JOHN DOE",Individual,SDN IRAN\n'
OFAC_CONS = '10,"OTHER CORP",Entity,SSI RUSSIA\n11,"ACME HOLDINGS",Entity,NS-PLC IRAN\n'
OFAC_CRYPTO = '1,"TORNADO CASH",Entity,SDN CYBER,0x1234567890abcdef1234567890abcdef12345678\n'
UK_CSV = (
    "UK Sanctions List 2026-12-01\n"
    "Name,Unique ID,Group Type,Regime,Statement of Reasons,Date Designated\n"
    "ACME HOLDINGS,123,Entity,Russia,Test reason,2022-03-01\n"
    "OTHER CORP,124,Entity,Iran,Test reason,2022-03-02\n"
)
UK_CSV2 = (
    "UK Sanctions List 2026-12-05\n"
    "Name,Unique ID,Group Type,Regime,Statement of Reasons,Date Designated\n"
    "ACME HOLDINGS,123,Entity,Russia,Test reason updated,2022-03-01\n"
    "NEW CORP,125,Entity,Russia,Test reason,2026-12-05\n"
)
DFAT_XML = (
    "<ConsolidatedList><Entity><Name>ACME HOLDINGS</Name><Type>Entity</Type>"
    "<Regime>Russia</Regime><Reason>Test</Reason></Entity></ConsolidatedList>"
)
CANADA_XML = (
    "<ConsolidatedList><Item><LastName-NomDeFamille>ACME HOLDINGS</LastName-NomDeFamille>"
    "<Regulation-Reglement>SEMA Russia</Regulation-Reglement>"
    "<DateOfListing-DateDinscription>2022-03-01</DateOfListing-DateDinscription>"
    "</Item></ConsolidatedList>"
)
CSL_CSV = "Name,Source List,Type,Country\nACME HOLDINGS,Entity List,Entity,Russia\n"
UN_XML = (
    "<CONSOLIDATED_LIST><INDIVIDUAL><FIRST_NAME>JOHN</FIRST_NAME>"
    "<SECOND_NAME>DOE</SECOND_NAME><UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>"
    "<COMMENTS1>Test</COMMENTS1></INDIVIDUAL>"
    "<ENTITY><NAME>ACME HOLDINGS</NAME><UN_LIST_TYPE>ISIL</UN_LIST_TYPE>"
    "<COMMENTS1>Test entity</COMMENTS1></ENTITY></CONSOLIDATED_LIST>"
)
WB_DEBARRED = json.dumps({"response": [
    {"firmName": "ACME HOLDINGS", "grounds": "fraud", "periodOfDebarment": "2020-2025"},
    {"firmName": "OTHER CORP", "grounds": "collusion", "periodOfDebarment": "2021-2024"},
]})
GLEIF_SEARCH = json.dumps({"data": [{
    "attributes": {
        "lei": LEI,
        "entity": {"legalName": {"name": "ACME HOLDINGS"},
                   "legalAddress": {"country": "BR"}, "category": "GENERAL"},
        "registration": {"status": "ISSUED"},
    },
}]})
GLEIF_RECORD = json.dumps({"data": {
    "attributes": {"lei": LEI},
    "relationships": {
        "direct-parent": {"data": {"id": "PARENTLEI0000000001"}},
        "ultimate-parent": {"data": {"id": "PARENTLEI0000000001"}},
        "direct-children": {"data": [{"id": "CHILDLEI00000000001"}]},
        "ultimate-children": {"data": []},
    },
}})
VIES_XML = (
    '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
    "<soap:Body><checkVatResponse><countryCode>DE</countryCode>"
    "<vatNumber>123456789</vatNumber><valid>true</valid>"
    "<name>ACME GMBH</name><address>Berlin, Alemanha</address>"
    "</checkVatResponse></soap:Body></soap:Envelope>"
)
KRS_JSON = json.dumps({"odpis": {"dane": {
    "nazwa": "ACME SP ZOO", "stan": "aktywna", "adres": "Varsóvia",
}}})
ARES_JSON = json.dumps({
    "obchodniJmeno": "ACME SRO", "pravniForma": "s.r.o.",
    "sidlo": {"nazevObce": "Praga"},
})
HK_JSON = json.dumps([
    {"company name": "ACME LTD", "brn": "12345678", "status": "Live"},
    {"company name": "OTHER LTD", "brn": "87654321", "status": "Dissolved"},
])
IFDATA_CADASTRO = json.dumps({"value": [
    {"CodigoInstituicao": "001", "NomeInstituicao": "BANCO ACME"},
    {"CodigoInstituicao": "002", "NomeInstituicao": "BANCO OTHER"},
]})
IFDATA_VALORES = json.dumps({"value": [
    {"CodigoInstituicao": "001", "Indicador": "Ativo Total", "Valor": 1000000},
    {"CodigoInstituicao": "001", "Indicador": "Patrimônio Líquido", "Valor": 100000},
]})
BNDES_CSV = "cliente,valor,produto,ano\nACME HOLDINGS,1000000,FINAME,2024\nOTHER CORP,500000,BNDES Automático,2023\n"
SUSEP_CSV = "nome,ramos,situação,prêmios\nACME SEGUROS,Auto,Ativa,500000\nOTHER SEGUROS,Rural,Ativa,300000\n"
SUSEP_SUMMARY_CSV = (
    "ramo,uf,prêmio,sinistro\nAuto,SP,100000,40000\nAuto,RJ,50000,10000\nRural,SP,20000,5000\n"
)
CVM_CADASTRO = "cnpj_cia,denom_social,sit,setor_ativ\n11222333000181,ACME SA,Ativa,Comércio\n"
CVM_DFP = "cnpj,data_doc,versao\n11222333000181,2024-03-01,1\n"
CVM_SANC = "nome,tipo,data,penalidade\nACME SA,Processo,2024-01-01,Multa\n"
CVM_RECOMPRA = "cnpj,quantidade,prazo,status\n11222333000181,1000,2025-01-01,Em andamento\n"
CVM_VALORES = "cnpj,data,administrador,tipo,quantidade\n11222333000181,2024-02-01,JOAO,Compra,100\n"
CVM_FUND_DAILY = "cnpj,dt_comptc,vl_quota,vl_patrim_liq,captc_dia,resg_dia\n11222333000181,2024-02-01,10.5,1000000,1000,500\n"
CVM_FUND_PROFILE = "cnpj,classe,administrador,taxa adm,público alvo\n11222333000181,Renda Fixa,ACME ADM,0.5%,Geral\n"
CVM_CDA = "cnpj,dt_comptc,tp_aplic,emissor,perc,vl_mercado\n11222333000181,2024-02-01,Título Público,Tesouro,50,500000\n"
CVM_FII = "cnpj,dt_comptc,vl_patrim_liq,rendimento,imóveis\n11222333000181,2024-02-01,2000000,10000,Edifício A\n"
SEC_TICKERS = json.dumps({"0": {"cik_str": 320193, "ticker": "AAPL", "title": "Apple Inc."}})
SEC_SUBMISSIONS = json.dumps({
    "name": "Apple Inc.",
    "filings": {"recent": {
        "form": ["10-K", "4", "8-K"],
        "filingDate": ["2024-01-01", "2024-02-01", "2024-03-01"],
        "accessionNumber": ["0000320193-24-000001", "0000320193-24-000002", "0000320193-24-000003"],
        "primaryDocument": ["aapl-10k.htm", "form4.htm", "form8k.htm"],
    }},
})
SEC_FACTS = json.dumps({
    "entityName": "Apple Inc.",
    "facts": {"us-gaap": {"Revenues": {"units": {"USD": [
        {"end": "2024-09-30", "val": 1000000, "form": "10-K"},
    ]}}}},
})
SEC_EFTS = json.dumps({"hits": {"hits": [{"_source": {
    "display_names": ["Apple Inc."], "form": "10-K",
    "file_date": "2024-01-01", "file_name": "aapl-10k.htm",
}}]}})
PTAX_DIA = json.dumps({"value": [{
    "cotacaoCompra": 5.1, "cotacaoVenda": 5.12, "tipoBoletim": "Fechamento PTAX",
    "dataHoraCotacao": "2024-01-02 13:00:00",
}]})
PTAX_PERIODO = json.dumps({"value": [
    {"cotacaoCompra": 5.1, "cotacaoVenda": 5.12, "tipoBoletim": "Fechamento PTAX", "dataHoraCotacao": "2024-01-02 13:00:00"},
    {"cotacaoCompra": 5.2, "cotacaoVenda": 5.22, "tipoBoletim": "Fechamento PTAX", "dataHoraCotacao": "2024-01-03 13:00:00"},
]})
PTAX_MOEDAS = json.dumps({"value": [
    {"simbolo": "USD", "nomeFormatado": "Dólar dos EUA", "tipoMoeda": "A"},
    {"simbolo": "EUR", "nomeFormatado": "Euro", "tipoMoeda": "A"},
]})
FOCUS_ANUAL = json.dumps({"value": [{
    "Indicador": "Selic", "Data": "2025", "Mediana": 12.5, "Media": 12.6,
    "numeroRespondentes": 100, "DesvioPadrao": 0.5, "Minimo": 11.0, "Maximo": 14.0,
}]})
FOCUS_MENSAL = json.dumps({"value": [{
    "Indicador": "IPCA", "Data": "2025-01-01", "Mediana": 0.5, "Media": 0.51,
    "numeroRespondentes": 90, "DesvioPadrao": 0.1, "Minimo": 0.3, "Maximo": 0.7,
}]})
FOCUS_SELIC = json.dumps({"value": [{
    "Indicador": "Selic", "Data": "2025-03-19", "Mediana": 13.25, "Media": 13.3,
    "numeroRespondentes": 80, "DesvioPadrao": 0.2, "Minimo": 13.0, "Maximo": 13.5,
}]})
BCB_CKAN = json.dumps({"success": True, "result": {"results": [
    {"title": "IFData", "name": "ifdata",
     "resources": [{"format": "JSON"}]},
]}})
TD_CSV = (
    "título,vencimento,taxa compra,taxa venda,pu compra,pu venda,data\n"
    "Tesouro Selic 2027,2027-03-01,12.5,12.6,100,101,2024-01-02\n"
)
TD_ESTOQUE_CSV = "título,estoque,data\nTesouro Selic 2027,5000000,2024-01-02\nTesouro IPCA 2030,3000000,2024-01-02\n"
TD_RESULTADO_CSV = "data,receita,despesa,resultado\n2024-01-01,100000,80000,20000\n"
TESOURO_PACKAGE = json.dumps({"success": True, "result": {
    "title": "Tesouro Direto", "notes": "Taxas e preços",
    "resources": [{"name": "r1", "format": "CSV", "url": "https://tesourotransparente.gov.br/td.csv"}],
}})
COMEX_LIST = json.dumps({"data": {"list": [{
    "year": 2024, "month": 1, "country": "China", "state": "SP",
    "city": "Santos", "product": "Soja", "metricFOB": 1000, "metricKG": 500,
}]}})
COMEX_NCM = json.dumps({"data": [{"ncm": "1201", "description": "Soja"}]})
COMEX_COUNTRY = json.dumps({"data": [{"code": "156", "name": "China"}]})
IMPORTYETI_HTML = (
    "<html><body><article>ACME HOLDINGS from China 2024-01-15 Soja shipment</article>"
    "<article>ACME HOLDINGS from Vietnam 2024-01-20 Café shipment</article></body></html>"
)
STOOQ_QUOTE = "Symbol,Date,Time,Open,High,Low,Close,Volume\nPETR4.SA,2024-01-02,13:00:00,30.0,31.0,29.5,30.5,1000000\n"
STOOQ_HIST = (
    "Date,Open,High,Low,Close,Volume\n"
    "2024-01-02,30.0,31.0,29.5,30.5,1000000\n"
    "2024-01-03,30.5,31.5,30.0,31.0,900000\n"
)
AWESOME_USD = json.dumps({"USDBRL": {
    "code": "USD", "bid": "5.10", "ask": "5.11", "varBid": "0.01",
    "pctChange": "0.2", "create_date": "2024-01-02 13:00:00",
}})
FRANKFURTER_LATEST = json.dumps({"base": "EUR", "date": "2024-01-02", "rates": {"USD": 1.08, "BRL": 5.5}})
FRANKFURTER_HIST = json.dumps({"rates": {"2024-01-02": {"USD": 1.08}, "2024-01-03": {"USD": 1.09}}})
EXCHANGERATE = json.dumps({"result": 5.1, "info": {"rate": 5.1}, "date": "2024-01-02"})
COINLORE_TICKER = json.dumps([{
    "id": "90", "symbol": "BTC", "name": "Bitcoin", "price_usd": "50000",
    "market_cap_usd": "1000000000", "volume24": "1000000", "percent_change_24h": "1.5",
}])
COINLORE_LIST = json.dumps({"data": [{
    "id": "90", "symbol": "BTC", "name": "Bitcoin", "price_usd": "50000",
    "market_cap_usd": "1000000000", "volume24": "1000000", "percent_change_24h": "1.5",
}]})
COINLORE_MARKETS = json.dumps([{
    "name": "Binance", "pair": "BTC/USD", "price_usd": "50000", "volume_usd": "500000",
}])
COINLORE_GLOBAL = json.dumps([{
    "total_mcap": "2000000000", "btc_d": "50", "coins_count": 100, "total_volume": "100000",
}])
LLAMA_PROTOCOL = json.dumps({
    "name": "Uniswap",
    "tvl": [{"date": 1704067200, "totalLiquidityUSD": 1000000}],
    "chainTvls": {"Ethereum": {}},
})
LLAMA_CHAINS = json.dumps([{"name": "Ethereum", "tvl": 50000000000}, {"name": "Solana", "tvl": 1000000000}])
LLAMA_STABLE = json.dumps({"peggedAssets": [{
    "name": "Tether", "symbol": "USDT", "circulating": {"peggedUSD": 100000000},
}]})
LLAMA_YIELDS = json.dumps({"data": [{
    "pool": "p1", "chain": "Ethereum", "project": "Aave", "symbol": "USDC",
    "apy": 5.0, "tvlUsd": 1000000,
}]})
LLAMA_CHART = json.dumps({"totalDataChart": [[1704067200, 100000], [1704153600, 110000]]})
LLAMA_HACKS = json.dumps([{
    "date": "2024-01-01", "name": "Protocolo X", "amount": 1000000,
    "technique": "flash loan", "chain": "Ethereum",
}])
COINMETRICS = json.dumps({"data": [{
    "asset": "btc", "time": "2024-01-01", "AdrActCnt": 1000, "TxCnt": 500,
    "MVRV": 1.5, "HashRate": 100,
}]})
COINMETRICS_FLOWS = json.dumps({"data": [{
    "asset": "btc", "time": "2024-01-01", "FlowInUSD": 1000, "FlowOutUSD": 900,
}]})
FRED_CSV = "DATE,VALUE\n2024-01-01,5.0\n2024-02-01,5.1\n"
TREASURY_DEBT = json.dumps({"data": [{
    "record_date": "2024-01-01", "tot_pub_debt_out_amt": "34000000000000",
    "debt_held_by_public_amt": "27000000000000", "intragov_hold_amt": "7000000000000",
}]})
WB_INDICATOR = json.dumps([
    {"page": 1},
    [{"country": {"value": "Brazil"}, "date": "2023", "value": 1000},
     {"country": {"value": "Brazil"}, "date": "2022", "value": 900}],
])
SDMX_JSON = json.dumps({
    "structure": {"dimensions": {
        "series": [{"id": "FREQ", "values": [{"id": "A", "name": "Annual"}]}],
        "observation": [{"id": "TIME_PERIOD", "values": [
            {"id": "2023", "name": "2023"}, {"id": "2024", "name": "2024"},
        ]}],
    }},
    "dataSets": [{"series": {"0:0": {"observations": {"0": [1.5], "1": [2.0]}}}}],
})
EUROSTAT_JSON = json.dumps({
    "dimension": {
        "time": {"category": {"index": {"2023": 0, "2024": 1}}},
        "geo": {"category": {"index": {"BR": 0}}},
    },
    "value": {"0": 100, "1": 110},
})
ICIJ_HTML = "<html><body><p>ACME HOLDINGS is listed in offshore leaks database</p></body></html>"
EU_FSD_XML = (
    "<root><sanctionEntity><name>ACME HOLDINGS</name>"
    "<regulation>Reg 123</regulation><remark>Test</remark>"
    "<designationDate>2022-03-01</designationDate></sanctionEntity></root>"
)


def _ckan_json(resource_url):
    return json.dumps({"success": True, "result": {"results": [{
        "name": "ds", "title": "Dataset",
        "resources": [{"format": "CSV", "url": resource_url}],
    }]}})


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
        self._old_fetch = mod.FETCH
        self.addCleanup(setattr, mod, "FETCH", self._old_fetch)

    def _set_route(self, mapping):
        mod.FETCH = _route(mapping)


def _ok(self, out):
    self.assertTrue(out.get("ok"), out)
    return out


# nome, função, args, kwargs, mapping, checagem
CASES = [
    ("ofac_check", "finint_ofac_consolidated_check", ("ACME HOLDINGS",), {},
     {"SDN.CSV": (200, OFAC_SDN), "CONS_PRIM.CSV": (200, OFAC_CONS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 2))),
    ("ofac_check_local", "finint_ofac_consolidated_check", ("ACME HOLDINGS",), {"csv_text": OFAC_SDN},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("ofac_crypto", "finint_ofac_crypto_addresses", (), {"csv_text": OFAC_CRYPTO},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("ofac_crypto_endereco", "finint_ofac_crypto_addresses",
     ("0x1234567890abcdef1234567890abcdef12345678",), {"csv_text": OFAC_CRYPTO},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("ofac_program_summary", "finint_ofac_program_summary", (), {"csv_text": OFAC_SDN},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["total"], 2))),
    ("uk_check", "finint_uk_sanctions_check", ("ACME HOLDINGS",), {},
     {"UK-Sanctions-List.csv": (200, UK_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("dfat_check", "finint_dfat_check", ("ACME HOLDINGS",), {},
     {"consolidated-list.xml": (200, DFAT_XML)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("seco_check_local", "finint_seco_check", ("ACME HOLDINGS",),
     {"xml_text": "<root><sanction><name>ACME HOLDINGS</name><type>Entity</type></sanction></root>"},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("canada_check", "finint_canada_sanctions_check", ("ACME HOLDINGS",), {},
     {"sema-lmes.xml": (200, CANADA_XML)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("eu_fsd_parse", "finint_eu_fsd_parse", (EU_FSD_XML.encode("utf-8"),), {},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["total"], 1))),
    ("eu_fsd_check", "finint_eu_fsd_check", ("ACME HOLDINGS",), {"xml_bytes": EU_FSD_XML.encode("utf-8")},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("csl_check", "finint_us_bis_csl_check", ("ACME HOLDINGS",), {},
     {"data.trade.gov": (200, CSL_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("ddtc_local", "finint_ddtc_debarred_check", ("ACME HOLDINGS",),
     {"texto_lista": "Name,Party\nACME HOLDINGS,Entity\n"},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("wb_debarred", "finint_wb_debarred_check", ("ACME HOLDINGS",), {},
     {"debarredfirms": (200, WB_DEBARRED)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("mdb_local", "finint_mdb_debarred_check", ("ACME HOLDINGS",),
     {"dados_por_banco": {"afdb": "name,reason\nACME HOLDINGS,fraud\n"}},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("multi_screen", "finint_sanctions_multi_screen", ("ACME HOLDINGS",), {},
     {"SDN.CSV": (200, OFAC_SDN), "CONS_PRIM.CSV": (200, OFAC_CONS),
      "UK-Sanctions-List.csv": (200, UK_CSV), "consolidated-list.xml": (200, DFAT_XML),
      "sema-lmes.xml": (200, CANADA_XML), "data.trade.gov": (200, CSL_CSV),
      "scsanctions.un.org": (200, UN_XML)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["total"], 7),
                   s.assertIn("ue_fsd", o["falhas"]), s.assertIn("seco", o["falhas"]))),
    ("gleif_search", "finint_gleif_search", ("ACME HOLDINGS",), {},
     {"api.gleif.org": (200, GLEIF_SEARCH)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1),
                   s.assertEqual(o["empresas"][0]["lei"], LEI))),
    ("lei_relationships", "finint_lei_relationships", (LEI,), {},
     {"api.gleif.org": (200, GLEIF_RECORD)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["matriz_direta"], "PARENTLEI0000000001"),
                   s.assertEqual(len(o["filiais_diretas"]), 1))),
    ("vat_check", "finint_company_vat_check", ("DE", "123456789"), {},
     {"ec.europa.eu": (200, VIES_XML)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertTrue(o["valido"]),
                   s.assertEqual(o["nome"], "ACME GMBH"))),
    ("registry_pl", "finint_company_registry_pl", ("1234567890",), {},
     {"api-krs.ms.gov.pl": (200, KRS_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["razao_social"], "ACME SP ZOO"))),
    ("registry_cz", "finint_company_registry_cz", ("12345678",), {},
     {"ares.gov.cz": (200, ARES_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["razao_social"], "ACME SRO"))),
    ("registry_hk", "finint_company_registry_hk", ("ACME LTD",), {"dados": HK_JSON},
     {}, lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("bndes_search", "finint_bndes_financiamento_search", ("ACME HOLDINGS",), {},
     {"package_search": (200, _ckan_json("https://dadosabertos.bndes.gov.br/bndes.csv")),
      "bndes.csv": (200, BNDES_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("susep_profile", "finint_susep_insurer_profile", ("ACME SEGUROS",), {},
     {"package_search": (200, _ckan_json("https://dados.gov.br/susep.csv")),
      "susep.csv": (200, SUSEP_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["nome"], "ACME SEGUROS"))),
    ("ifdata_profile", "finint_bcb_ifdata_bank_profile", ("001",), {},
     {"IfDataCadastro": (200, IFDATA_CADASTRO), "IfDataValores": (200, IFDATA_VALORES)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertTrue(o["encontrado"]),
                   s.assertEqual(o["total_indicadores"], 2))),
    ("ifdata_compare", "finint_bcb_ifdata_bank_compare", (["001", "002"],), {},
     {"IfDataCadastro": (200, IFDATA_CADASTRO), "IfDataValores": (200, IFDATA_VALORES)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["bancos"]), 2))),
    ("cvm_profile", "finint_cvm_company_profile", (CNPJ,), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/cadastro.csv")),
      "cadastro.csv": (200, CVM_CADASTRO)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["denominacao"], "ACME SA"))),
    ("cvm_filings", "finint_cvm_company_filings", (CNPJ,), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/doc.csv")),
      "doc.csv": (200, CVM_DFP)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["documentos"]), 5))),
    ("cvm_sanctioned", "finint_cvm_sanctioned_search", ("ACME SA",), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/sanc.csv")),
      "sanc.csv": (200, CVM_SANC)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["encontrados"], 1))),
    ("cvm_recompra", "finint_cvm_recompra_check", (CNPJ,), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/rec.csv")),
      "rec.csv": (200, CVM_RECOMPRA)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["programas"]), 1))),
    ("cvm_valores", "finint_cvm_valores_negociados", (CNPJ,), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/val.csv")),
      "val.csv": (200, CVM_VALORES)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["operacoes"]), 1))),
    ("cvm_fund_daily", "finint_cvm_fund_daily", (CNPJ,), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/fd.csv")),
      "fd.csv": (200, CVM_FUND_DAILY)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["cota"], 10.5))),
    ("cvm_fund_profile", "finint_cvm_fund_profile", (CNPJ,), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/fp.csv")),
      "fp.csv": (200, CVM_FUND_PROFILE)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["classe"], "Renda Fixa"))),
    ("cvm_fund_portfolio", "finint_cvm_fund_portfolio", (CNPJ,), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/cda.csv")),
      "cda.csv": (200, CVM_CDA)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["ativos"]), 1))),
    ("cvm_fii", "finint_cvm_fii_report", (CNPJ,), {},
     {"package_search": (200, _ckan_json("https://dados.cvm.gov.br/fii.csv")),
      "fii.csv": (200, CVM_FII)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["informes"]), 1))),
    ("sec_facts", "finint_sec_companyfacts", ("AAPL",), {},
     {"company_tickers.json": (200, SEC_TICKERS), "companyfacts": (200, SEC_FACTS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["empresa"], "Apple Inc."),
                   s.assertIn("us-gaap:Revenues", o["fatos"]))),
    ("sec_submissions", "finint_sec_submissions", ("320193",), {},
     {"submissions": (200, SEC_SUBMISSIONS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["envios"]), 3))),
    ("sec_fulltext", "finint_sec_fulltext_search", ("Apple",), {},
     {"search-index": (200, SEC_EFTS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["documentos"]), 1))),
    ("sec_insider", "finint_sec_insider_filings", ("320193",), {},
     {"submissions": (200, SEC_SUBMISSIONS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["operacoes"]), 1))),
    ("sec_8k", "finint_sec_8k_events", ("320193",), {},
     {"submissions": (200, SEC_SUBMISSIONS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["eventos"]), 1))),
    ("bcb_ptax", "finint_bcb_ptax", ("USD", "2024-01-02"), {},
     {"CotacaoMoedaDia": (200, PTAX_DIA)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["compra"], 5.1))),
    ("bcb_ptax_period", "finint_bcb_ptax_period", ("USD", "2024-01-02", "2024-01-03"), {},
     {"CotacaoMoedaPeriodo": (200, PTAX_PERIODO)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["cotacoes"]), 2))),
    ("bcb_ptax_currencies", "finint_bcb_ptax_currency_list", (), {},
     {"Moedas": (200, PTAX_MOEDAS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["moedas"]), 2))),
    ("bcb_focus_annual", "finint_bcb_focus_annual", ("Selic",), {},
     {"ExpectativasMercadoAnuais": (200, FOCUS_ANUAL)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["expectativas"][0]["mediana"], 12.5))),
    ("bcb_focus_monthly", "finint_bcb_focus_monthly", ("IPCA",), {},
     {"ExpectativasMercadoMensais": (200, FOCUS_MENSAL)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["expectativas"][0]["mediana"], 0.5))),
    ("bcb_focus_selic", "finint_bcb_focus_selic_meeting", (), {},
     {"ExpectativasMercadoSelic": (200, FOCUS_SELIC)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["reunioes"][0]["mediana"], 13.25))),
    ("bcb_dadosabertos", "finint_bcb_dadosabertos_search", ("IFData",), {},
     {"package_search": (200, BCB_CKAN)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["datasets"]), 1))),
    ("tesouro_rates", "finint_tesouro_direto_rates", (), {},
     {"package_search": (200, _ckan_json("https://tesourotransparente.gov.br/td.csv")),
      "td.csv": (200, TD_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["titulos"]), 1),
                   s.assertEqual(o["titulos"][0]["taxa_compra"], 12.5))),
    ("tesouro_stock", "finint_tesouro_direto_stock", (), {},
     {"package_search": (200, _ckan_json("https://tesourotransparente.gov.br/est.csv")),
      "est.csv": (200, TD_ESTOQUE_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["total"], 8000000.0))),
    ("tesouro_dataset", "finint_tesouro_transparente_dataset", ("tesouro-direto",), {},
     {"package_show": (200, TESOURO_PACKAGE)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["titulo"], "Tesouro Direto"))),
    ("tesouro_resultado", "finint_tesouro_resultado", (), {},
     {"package_search": (200, _ckan_json("https://tesourotransparente.gov.br/res.csv")),
      "res.csv": (200, TD_RESULTADO_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 1))),
    ("comex_flow", "finint_comex_flow", ("export", "2024-01", "2024-01"), {},
     {"api-comexstat.mdic.gov.br/general": (200, COMEX_LIST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["registros"]), 1),
                   s.assertEqual(o["registros"][0]["pais"], "China"))),
    ("comex_partner_rank", "finint_comex_partner_rank", (), {"ano": 2024},
     {"api-comexstat.mdic.gov.br/general": (200, COMEX_LIST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["ranking"][0]["nome"], "China"))),
    ("comex_product_rank", "finint_comex_product_rank", (), {"ano": 2024},
     {"api-comexstat.mdic.gov.br/general": (200, COMEX_LIST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["ranking"][0]["nome"], "Soja"))),
    ("comex_state", "finint_comex_state_flow", ("SP", "export", "2024-01", "2024-01"), {},
     {"api-comexstat.mdic.gov.br/general": (200, COMEX_LIST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["registros"]), 1))),
    ("comex_city", "finint_comex_city_flow", ("Santos", "export", "2024-01", "2024-01"), {},
     {"api-comexstat.mdic.gov.br/general": (200, COMEX_LIST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["registros"]), 1))),
    ("comex_ncm", "finint_comex_ncm_search", ("Soja",), {},
     {"api-comexstat.mdic.gov.br/ncm": (200, COMEX_NCM)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["codigos"][0]["ncm"], "1201"))),
    ("comex_country", "finint_comex_country_search", ("China",), {},
     {"api-comexstat.mdic.gov.br/country": (200, COMEX_COUNTRY)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["paises"][0]["pais"], "China"))),
    ("importyeti", "finint_importyeti_search", ("ACME",), {},
     {"importyeti.com": (200, IMPORTYETI_HTML)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["embarques"]), 2))),
    ("importyeti_summary", "finint_importyeti_shipment_summary", ("ACME",), {},
     {"importyeti.com": (200, IMPORTYETI_HTML)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["total"], 2))),
    ("stooq_quote", "finint_stooq_quote", ("PETR4.SA",), {},
     {"stooq.com/q/l": (200, STOOQ_QUOTE)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["preco"], 30.5))),
    ("stooq_history", "finint_stooq_history", ("PETR4.SA",), {},
     {"stooq.com/q/d/l": (200, STOOQ_HIST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["velas"]), 2))),
    ("stooq_index", "finint_stooq_index", ("^BVSP",), {},
     {"stooq.com/q/l": (200, STOOQ_QUOTE)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["valor"], 30.5))),
    ("awesomeapi_quote", "finint_awesomeapi_quote", ("USD-BRL",), {},
     {"economia.awesomeapi.com.br": (200, AWESOME_USD)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["bid"], 5.1))),
    ("awesomeapi_convert", "finint_awesomeapi_convert", (10, "USD", "BRL"), {},
     {"economia.awesomeapi.com.br": (200, AWESOME_USD)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["convertido"], 51.0))),
    ("frankfurter_rates", "finint_frankfurter_rates", ("EUR",), {},
     {"api.frankfurter.app/latest": (200, FRANKFURTER_LATEST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["taxas"]["USD"], 1.08))),
    ("frankfurter_history", "finint_frankfurter_history", ("EUR", "USD", "2024-01-02", "2024-01-03"), {},
     {"api.frankfurter.app/2024": (200, FRANKFURTER_HIST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("exchangerate_convert", "finint_exchangerate_convert", (1, "USD", "BRL"), {},
     {"api.exchangerate.host": (200, EXCHANGERATE)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["convertido"], 5.1))),
    ("coinlore_ticker_id", "finint_coinlore_ticker", ("90",), {},
     {"api.coinlore.net/api/ticker": (200, COINLORE_TICKER)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["simbolo"], "BTC"))),
    ("coinlore_ticker_symbol", "finint_coinlore_ticker", ("BTC",), {},
     {"api.coinlore.net/api/tickers": (200, COINLORE_LIST)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["preco"], 50000.0))),
    ("coinlore_markets", "finint_coinlore_markets", ("90",), {},
     {"api.coinlore.net/api/coin/markets": (200, COINLORE_MARKETS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["mercados"][0]["exchange"], "Binance"))),
    ("coinlore_global", "finint_coinlore_global", (), {},
     {"api.coinlore.net/api/global": (200, COINLORE_GLOBAL)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["btc_dominancia"], 50.0))),
    ("defillama_protocol", "finint_defillama_protocol_tvl", ("uniswap",), {},
     {"api.llama.fi/protocol": (200, LLAMA_PROTOCOL)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["tvl_atual"], 1000000))),
    ("defillama_chains", "finint_defillama_chain_tvl", (), {},
     {"api.llama.fi/v2/chains": (200, LLAMA_CHAINS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["cadeias"][0]["cadeia"], "Ethereum"))),
    ("defillama_stablecoins", "finint_defillama_stablecoins", (), {},
     {"stablecoins.llama.fi": (200, LLAMA_STABLE)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["stablecoins"][0]["simbolo"], "USDT"))),
    ("defillama_yields", "finint_defillama_yields", (), {},
     {"yields.llama.fi": (200, LLAMA_YIELDS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["pools"][0]["apy"], 5.0))),
    ("defillama_fees", "finint_defillama_fees", ("ethereum",), {},
     {"api.llama.fi/overview/fees": (200, LLAMA_CHART)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["taxas"]), 2))),
    ("defillama_dex", "finint_defillama_dex_volume", ("ethereum",), {},
     {"api.llama.fi/overview/dexs": (200, LLAMA_CHART)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["volumes"]), 2))),
    ("defillama_hacks", "finint_defillama_hacks", (), {},
     {"api.llama.fi/hacks": (200, LLAMA_HACKS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["incidentes"][0]["protocolo"], "Protocolo X"))),
    ("coinmetrics_metrics", "finint_coinmetrics_asset_metrics", ("btc",), {},
     {"community-api.coinmetrics.io": (200, COINMETRICS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 1))),
    ("coinmetrics_flows", "finint_coinmetrics_exchange_flows", ("btc",), {},
     {"community-api.coinmetrics.io": (200, COINMETRICS_FLOWS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["serie"][0]["FlowInUSD"], 1000))),
    ("aml_mixer", "finint_aml_crypto_mixer_flag",
     ("0x1234567890abcdef1234567890abcdef12345678",), {},
     {"SDN.CSV": (200, OFAC_CRYPTO)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertTrue(o["sinalizado"]))),
    ("icij_crosscheck", "finint_icij_pep_crosscheck", ("ACME HOLDINGS",), {},
     {"offshoreleaks.icij.org": (200, ICIJ_HTML), "SDN.CSV": (200, OFAC_SDN),
      "CONS_PRIM.CSV": (200, OFAC_CONS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertTrue(o["em_offshore"]),
                   s.assertTrue(o["em_sancoes"]))),
    ("aml_risk", "finint_aml_risk_score", ("ACME HOLDINGS",), {"pais": "Irã"},
     {"SDN.CSV": (200, OFAC_SDN), "CONS_PRIM.CSV": (200, OFAC_CONS),
      "UK-Sanctions-List.csv": (200, UK_CSV), "debarredfirms": (200, WB_DEBARRED)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["score"], 100),
                   s.assertEqual(o["risco"], "alto"))),
    ("due_diligence", "finint_due_diligence_report", ("ACME HOLDINGS",), {},
     {"SDN.CSV": (200, OFAC_SDN), "CONS_PRIM.CSV": (200, OFAC_CONS),
      "UK-Sanctions-List.csv": (200, UK_CSV), "debarredfirms": (200, WB_DEBARRED),
      "api.gleif.org": (200, GLEIF_SEARCH)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertGreater(o["sinais_encontrados"], 0))),
    ("timeline_ticker", "finint_company_timeline", ("AAPL",), {},
     {"company_tickers.json": (200, SEC_TICKERS), "submissions": (200, SEC_SUBMISSIONS)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["eventos"]), 3))),
    ("ubo_graph", "finint_ubo_graph", ("ACME HOLDINGS",), {},
     {"api.gleif.org/api/v1/lei-records?": (200, GLEIF_SEARCH),
      "api.gleif.org/api/v1/lei-records/": (200, GLEIF_RECORD)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["nos"]), 1),
                   s.assertEqual(len(o["arestas"]), 3))),
    ("worldbank_indicator", "finint_worldbank_indicator", ("NY.GDP.MKTP.CD", "BRA"), {},
     {"api.worldbank.org": (200, WB_INDICATOR)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("worldbank_country", "finint_worldbank_country", ("BRA",), {},
     {"api.worldbank.org": (200, WB_INDICATOR)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertIsNotNone(o["indicadores"]["pib_usd"]))),
    ("imf_indicator", "finint_imf_indicator", ("NGDP_RPCH", "BRA"), {},
     {"api.imf.org": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("bis_policy", "finint_bis_policy_rates", ("BR",), {},
     {"stats.bis.org": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("ecb_fx", "finint_ecb_exchange_rates", (), {},
     {"data-api.ecb.europa.eu": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("ecb_rates", "finint_ecb_interest_rates", (), {},
     {"data-api.ecb.europa.eu": (200, SDMX_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("eurostat_indicator", "finint_eurostat_indicator", ("pib", "BR"), {},
     {"ec.europa.eu/eurostat": (200, EUROSTAT_JSON)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["serie"]), 2))),
    ("fred_csv", "finint_fred_series_csv", ("DGS10",), {},
     {"fred.stlouisfed.org": (200, FRED_CSV)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(len(o["valores"]), 2))),
    ("treasury_debt", "finint_treasury_debt", ("2024-01-01",), {},
     {"api.fiscaldata.treasury.gov": (200, TREASURY_DEBT)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["divida_total"], 34000000000000.0))),
    ("ponzi_flag", "finint_fraud_ponzi_return_flag", (0.01,), {},
     {"ExpectativasMercadoAnuais": (200, FOCUS_ANUAL)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertFalse(o["suspeito"]))),
    ("ponzi_suspeito", "finint_fraud_ponzi_return_flag", (0.10,), {},
     {"ExpectativasMercadoAnuais": (200, FOCUS_ANUAL)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertTrue(o["suspeito"]))),
    ("fraud_redflags", "finint_fraud_redflags_report", ("ACME HOLDINGS",), {"retorno_prometido": 0.10},
     {"SDN.CSV": (200, OFAC_SDN), "CONS_PRIM.CSV": (200, OFAC_CONS),
      "offshoreleaks.icij.org": (200, ICIJ_HTML),
      "ExpectativasMercadoAnuais": (200, FOCUS_ANUAL)},
     lambda s, o: (s.assertTrue(o["ok"]), s.assertEqual(o["total"], 3))),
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


class OfflineTests(_Base):
    def test_lei_valido(self):
        out = mod.finint_lei_validate(LEI)
        self.assertTrue(out["valido"])

    def test_lei_invalido(self):
        out = mod.finint_lei_validate("5493006KJTIH0V1B4200")
        self.assertFalse(out["valido"])
        out2 = mod.finint_lei_validate("123")
        self.assertFalse(out2["valido"])

    def test_alias_variants(self):
        out = mod.finint_sanctions_alias_variants("João Silva")
        self.assertIn("Silva João", out["variantes"])
        self.assertIn("Joao Silva", out["variantes"])

    def test_match_explain(self):
        out = mod.finint_sanctions_match_explain(
            "ACME HOLDINGS", {"nome": "ACME HOLDINGS LTD", "aliases": ["ACME"]}
        )
        self.assertEqual(out["score"], 95.0)
        self.assertEqual(out["veredito"], "provável casamento")
        self.assertIn("nome", out["campos"])

    def test_freshness(self):
        out = mod.finint_sanctions_list_freshness({"ofac": "2026-12-01"})
        self.assertFalse(out["listas"]["ofac"]["desatualizada"])
        self.assertIsNotNone(out["listas"]["ofac"]["idade_dias"])
        self.assertIsNone(out["listas"]["uk"]["data"])

    def test_uk_diff(self):
        out = mod.finint_uk_sanctions_diff(UK_CSV, UK_CSV2)
        self.assertEqual(len(out["adicionados"]), 1)
        self.assertEqual(len(out["removidos"]), 1)
        self.assertEqual(len(out["alterados"]), 1)

    def test_fatf_status(self):
        self.assertEqual(mod.finint_fatf_jurisdiction_status("Irã")["status"], "lista_preta")
        self.assertEqual(mod.finint_fatf_jurisdiction_status("África do Sul")["status"], "lista_cinzenta")
        self.assertEqual(mod.finint_fatf_jurisdiction_status("Brasil")["status"], "fora_das_listas")
        self.assertEqual(mod.finint_fatf_jurisdiction_status("North Korea")["status"], "lista_preta")

    def test_fatf_lists(self):
        out = mod.finint_fatf_lists()
        self.assertEqual(len(out["lista_preta"]), 3)
        self.assertIn("Mianmar", out["lista_preta"])
        self.assertGreaterEqual(len(out["lista_cinzenta"]), 20)

    def test_fatf_snapshot(self):
        html = (
            "<html><body><h1>High-Risk Jurisdictions subject to a Call for Action</h1>"
            "<p>Irã, Coreia do Norte e Mianmar.</p>"
            "<h2>Jurisdictions under Increased Monitoring</h2>"
            "<p>África do Sul, Nigéria.</p></body></html>"
        )
        out = mod.finint_fatf_lists_snapshot(html)
        self.assertEqual(len(out["lista_preta"]), 3)
        self.assertEqual(len(out["lista_cinzenta"]), 2)

    def test_benford(self):
        valores = [123, 234, 345, 456, 567, 678, 789, 891, 912, 101,
                   202, 303, 404, 505, 606, 707, 808, 909, 111, 222]
        out = mod.finint_aml_benford_test(valores)
        self.assertTrue(out["ok"])
        self.assertIn("chi2", out)

    def test_benford_poucos(self):
        with self.assertRaises(ValidationError):
            mod.finint_aml_benford_test([1, 2, 3])

    def test_round_amount(self):
        out = mod.finint_aml_round_amount_flag([1000, 1500, 1234, 2000, 999])
        self.assertEqual(out["redondos"], [1000.0, 1500.0, 2000.0])

    def test_structuring(self):
        txs = [{"valor": 9500, "data": "2024-01-01"}, {"valor": 9800, "data": "2024-01-02"},
               {"valor": 9900, "data": "2024-01-03"}, {"valor": 100, "data": "2024-01-04"}]
        out = mod.finint_aml_structuring_flag(txs, limiar=10000.0)
        self.assertTrue(out["padrao"])
        self.assertEqual(out["operacoes_abaixo_limiar"], 3)

    def test_velocity(self):
        txs = [{"valor": 100, "data": "2024-01-01"}, {"valor": 200, "data": "2024-01-01"},
               {"valor": 300, "data": "2024-01-02"}]
        out = mod.finint_aml_velocity_score(txs)
        self.assertEqual(out["giro"], 600.0)
        self.assertEqual(out["txs_por_dia"], 1.5)

    def test_trade_mispricing(self):
        out = mod.finint_aml_trade_mispricing_flag("1201", 10000, 100, 50)
        self.assertTrue(out["suspeito"])
        self.assertEqual(out["desvio_pct"], 100.0)

    def test_shell_signals(self):
        out = mod.finint_aml_shell_signals(
            "ACME", dados={"idade_anos": 0.5, "endereco_compartilhado": True, "n_socios": 1}
        )
        self.assertGreaterEqual(out["score"], 40)
        self.assertIn("empresa com menos de 1 ano", out["sinais"])

    def test_network_exposure(self):
        out = mod.finint_aml_network_exposure(
            "ACME", relacoes=[{"nome": "JOAO", "tipo": "socio", "risco": 30, "motivo": "PEP"}]
        )
        self.assertEqual(len(out["nos_de_risco"]), 1)
        self.assertEqual(out["caminhos"], ["ACME -> JOAO"])

    def test_eu_fsd_sem_xml(self):
        out = mod.finint_eu_fsd_check("ACME")
        self.assertFalse(out["ok"])
        self.assertIn("token", out["error"])

    def test_seco_sem_xml(self):
        out = mod.finint_seco_check("ACME")
        self.assertFalse(out["ok"])

    def test_ddtc_sem_lista(self):
        out = mod.finint_ddtc_debarred_check("ACME")
        self.assertFalse(out["ok"])

    def test_mdb_sem_dados(self):
        out = mod.finint_mdb_debarred_check("ACME")
        self.assertFalse(out["ok"])

    def test_validacao(self):
        with self.assertRaises(ValidationError):
            mod.finint_ofac_consolidated_check("")
        with self.assertRaises(ValidationError):
            mod.finint_bcb_ptax("US", "2024-01-02")
        with self.assertRaises(ValidationError):
            mod.finint_bcb_ptax("USD", "02/01/2024")
        with self.assertRaises(ValidationError):
            mod.finint_cvm_company_filings("123")
        with self.assertRaises(ValidationError):
            mod.finint_company_registry_cz("123")


class LocalFileTests(_Base):
    def test_cnpj_bulk_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            caminho = os.path.join(tmp, "base.zip")
            with zipfile.ZipFile(caminho, "w") as zf:
                zf.writestr("estabelecimentos.csv", f"{CNPJ};ACME SA;Ativa\n")
            out = mod.finint_receita_cnpj_bulk_lookup(CNPJ, tmp)
            self.assertTrue(out["ok"])
            self.assertIn("ACME SA", out["registro"]["linha"])

    def test_cnpj_bulk_nao_encontrado(self):
        with tempfile.TemporaryDirectory() as tmp:
            caminho = os.path.join(tmp, "base.zip")
            with zipfile.ZipFile(caminho, "w") as zf:
                zf.writestr("estabelecimentos.csv", "99999999000199;OTHER SA;Ativa\n")
            out = mod.finint_receita_cnpj_bulk_lookup(CNPJ, tmp)
            self.assertTrue(out["ok"])
            self.assertFalse(out["encontrado"])

    def test_bndes_arquivo(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write(BNDES_CSV)
            nome = fh.name
        try:
            out = mod.finint_bndes_financiamento_search("ACME", arquivo_csv=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(out["encontrados"], 1)
        finally:
            os.unlink(nome)

    def test_susep_summary(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write(SUSEP_SUMMARY_CSV)
            nome = fh.name
        try:
            out = mod.finint_susep_open_data_summary(nome)
            self.assertTrue(out["ok"])
            self.assertEqual(out["total_premio"], 170000.0)
            self.assertEqual(out["registros"], 3)
            self.assertIn("SP", out["por_uf"])
        finally:
            os.unlink(nome)

    def test_tesouro_arquivo(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write(TD_CSV)
            nome = fh.name
        try:
            out = mod.finint_tesouro_direto_rates(arquivo_csv=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(len(out["titulos"]), 1)
        finally:
            os.unlink(nome)

    def test_comex_ncm_arquivo(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write("ncm,descricao\n1201,Soja\n")
            nome = fh.name
        try:
            out = mod.finint_comex_ncm_search("Soja", arquivo=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(out["codigos"][0]["ncm"], "1201")
        finally:
            os.unlink(nome)

    def test_uk_check_arquivo(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write(UK_CSV)
            nome = fh.name
        try:
            out = mod.finint_uk_sanctions_check("ACME HOLDINGS", arquivo=nome)
            self.assertTrue(out["ok"])
            self.assertEqual(out["encontrados"], 1)
        finally:
            os.unlink(nome)


class RemoteErrorTests(_Base):
    def test_http_500(self):
        self._set_route({"SDN.CSV": (500, "erro")})
        out = mod.finint_ofac_consolidated_check("ACME")
        self.assertFalse(out["ok"])
        self.assertIn("500", out["error"])

    def test_http_404(self):
        self._set_route({})
        out = mod.finint_uk_sanctions_check("ACME")
        self.assertFalse(out["ok"])
        self.assertIn("404", out["error"])

    def test_rate_limit(self):
        self._set_route({"SDN.CSV": (429, "", {"retry-after": "30"})})
        out = mod.finint_ofac_consolidated_check("ACME")
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("rate_limited"))
        self.assertEqual(out.get("retry_after"), "30")

    def test_json_invalido(self):
        self._set_route({"api.gleif.org": (200, "não-json")})
        out = mod.finint_gleif_search("ACME")
        self.assertFalse(out["ok"])
        self.assertIn("JSON inválido", out["error"])


class ConsistencyTests(unittest.TestCase):
    def test_all_manifest_functions_exist(self):
        import json as _json
        manifest = _json.load(open(os.path.expanduser(
            "~/workspace/garbeige-funcoes/xint/xint-manifest.json")))
        want = [f["name"] for f in manifest["functions"] if f["module"] == "xint_finint"]
        missing = [n for n in want if not hasattr(mod, n)]
        self.assertEqual(missing, [])

    def test_all_and_sources(self):
        self.assertEqual(len(mod.__all__), 112)
        self.assertEqual(len(mod.SOURCES), 43)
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

    def test_no_telegram_literal(self):
        import pathlib
        texto = pathlib.Path(mod.__file__).read_text()
        self.assertNotIn("t.me", texto)


if __name__ == "__main__":
    unittest.main()
