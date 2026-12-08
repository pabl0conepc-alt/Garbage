"""ECONINT — inteligência econômica com estatísticas oficiais públicas.

Conectores somente leitura para Banco Mundial, FMI, OCDE, Eurostat, BCE,
BIS, UN Comtrade, OEC, UNCTAD, CEPAL, OIT, IBGE (SIDRA), IPEA, FGV, MTE,
BLS, Census dos EUA, gasto público (USAspending, TED, FTS, CORDIS) e
índices de risco/corrupção/desenvolvimento. Só biblioteca padrão; rede via
``net.fetch`` com ``allowed_hosts`` explícito; erro remoto vira envelope
``{"ok": False, ...}`` e nunca levanta exceção (entrada inválida levanta
``ValidationError``).

Limitação LGPD (Lei 13.709/2018): este módulo só consulta estatísticas
agregadas e registros públicos de gasto/contratação. Nenhuma função coleta
dado de pessoa física além de registros públicos (beneficiário de contrato
público, dirigente de projeto financiado). Todo resultado é indício ou
estatística, nunca prova de ilícito; registre fonte e data da consulta.

Ressalvas de fontes (confirmadas na implementação, 2026-12-07):
- OMC (WTO) Timeseries: exige chave gratuita obrigatória (registro no
  portal do desenvolvedor); as funções ``econint_wto_indicator`` e
  ``econint_wto_services_trade`` NÃO foram implementadas.
- CORDIS: a API de extração exige registro + chave; aqui só o dump CSV
  aberto (ou arquivo local).
- UNCTADstat: catálogo e datamart OData sem chave; as observações (Facts)
  podem exigir credenciais gratuitas via UNCTAD_CLIENT_ID e
  UNCTAD_API_KEY (variáveis de ambiente, nunca fixas no código).
- CEPALSTAT: API pública existe, mas o endereço exato do endpoint não foi
  confirmado; a função trabalha com o JSON/CSV baixado do portal.
- FGV IBRE, FTS, UNODC e os índices de download (CPI, Basel, IDH, KOF,
  Heritage, Fraser, GII, OPEP, GI-TOC, FSI, TJN, CEPII BACI): trabalham
  com o arquivo oficial baixado (CSV/JSON), como já previsto no relatório.
- Chaves opcionais (Comtrade preview, OEC, BLS) só via variável de
  ambiente; nenhuma chave é fixada no código.
"""

from __future__ import annotations

import csv
import io
import json
import math
import os
import re
import unicodedata
import zipfile
from datetime import date
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "econint_basel_aml_compare",
    "econint_basel_aml_score",
    "econint_bis_credit_gap",
    "econint_bis_dataset",
    "econint_bis_exchange_rate",
    "econint_bls_cpi",
    "econint_bls_series",
    "econint_bls_unemployment",
    "econint_caged_saldo",
    "econint_census_acs",
    "econint_cepal_indicator",
    "econint_cepii_baci_flow",
    "econint_comtrade_availability",
    "econint_comtrade_balance",
    "econint_comtrade_flow",
    "econint_comtrade_partner_share",
    "econint_comtrade_top_products",
    "econint_cordis_participant",
    "econint_cordis_project",
    "econint_country_risk_profile",
    "econint_ecb_dataset",
    "econint_ecb_exchange_rates",
    "econint_ecb_interest_rates",
    "econint_eu_fts_beneficiary",
    "econint_eu_fts_program_totals",
    "econint_eurostat_dataset",
    "econint_eurostat_indicator",
    "econint_faostat_price",
    "econint_fgv_indicator",
    "econint_fragile_states_score",
    "econint_fraser_freedom",
    "econint_fx_volatility",
    "econint_gdp_compare",
    "econint_gioc_score",
    "econint_heritage_freedom",
    "econint_ilo_indicator",
    "econint_ilo_unemployment",
    "econint_imf_country",
    "econint_imf_sdr_rate",
    "econint_imf_weo",
    "econint_inflation_compare",
    "econint_informality_rate",
    "econint_ipeadata_search",
    "econint_ipeadata_serie",
    "econint_ipeadata_ultimo_valor",
    "econint_kof_globalisation",
    "econint_labor_productivity",
    "econint_oec_bilateral_trade",
    "econint_oec_complexity",
    "econint_oec_country_profile",
    "econint_oec_tariffs",
    "econint_oecd_dataset_list",
    "econint_oecd_indicator",
    "econint_opec_production",
    "econint_owid_indicator",
    "econint_ppp_compare",
    "econint_sidra_ipca",
    "econint_sidra_metadata",
    "econint_sidra_pib_municipio",
    "econint_sidra_pnad_unemployment",
    "econint_sidra_table",
    "econint_tax_revenue_compare",
    "econint_ted_awards",
    "econint_ted_tenders_open",
    "econint_ti_cpi_compare",
    "econint_ti_cpi_country",
    "econint_tjn_secrecy_score",
    "econint_trade_dependency",
    "econint_unctad_fdi",
    "econint_unctad_indicator",
    "econint_unctad_trade",
    "econint_undp_hdi",
    "econint_undp_hdi_compare",
    "econint_unodc_indicator",
    "econint_usaspending_agency_totals",
    "econint_usaspending_awards",
    "econint_usaspending_recipient",
    "econint_wb_country_profile",
    "econint_wb_indicator",
    "econint_wb_indicator_compare",
    "econint_wb_projects",
    "econint_wipo_gii",
    "econint_wits_tariff",
]

SOURCES: dict[str, dict] = {
    "world_bank_indicators_api": {
        "nome": 'World Bank Indicators API',
        "url": 'https://api.worldbank.org/v2',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_gdp_compare', 'econint_inflation_compare', 'econint_ppp_compare', 'econint_tax_revenue_compare', 'econint_wb_country_profile', 'econint_wb_indicator', 'econint_wb_indicator_compare'],
    },
    "world_bank_projects_api": {
        "nome": 'World Bank Projects API',
        "url": 'https://api.worldbank.org/v2/project',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_wb_projects'],
    },
    "wits_world_integrated_trade_solution": {
        "nome": 'WITS — World Integrated Trade Solution',
        "url": 'https://wits.worldbank.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_wits_tariff'],
    },
    "fmi_datamapper_data_api": {
        "nome": 'FMI — DataMapper / Data API',
        "url": 'https://api.imf.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_imf_country', 'econint_imf_sdr_rate', 'econint_imf_weo'],
    },
    "ocde_data_explorer_sdmx": {
        "nome": 'OCDE — Data Explorer (SDMX)',
        "url": 'https://sdmx.oecd.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_inflation_compare', 'econint_oecd_dataset_list', 'econint_oecd_indicator', 'econint_tax_revenue_compare'],
    },
    "eurostat": {
        "nome": 'Eurostat',
        "url": 'https://ec.europa.eu/eurostat/api',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_eurostat_dataset', 'econint_eurostat_indicator'],
    },
    "bce_statistical_data_warehouse": {
        "nome": 'BCE — Statistical Data Warehouse',
        "url": 'https://data-api.ecb.europa.eu',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_ecb_dataset', 'econint_ecb_exchange_rates', 'econint_ecb_interest_rates'],
    },
    "bis_statistics": {
        "nome": 'BIS — Statistics',
        "url": 'https://stats.bis.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_bis_credit_gap', 'econint_bis_dataset', 'econint_bis_exchange_rate'],
    },
    "un_comtrade_public_preview": {
        "nome": 'UN Comtrade (public preview)',
        "url": 'https://comtradeapi.un.org',
        "needs_key": True,
        "free_tier": 'Gratuito, sem chave; chave gratuita opcional eleva limites.',
        "functions": ['econint_comtrade_availability', 'econint_comtrade_balance', 'econint_comtrade_flow', 'econint_comtrade_partner_share', 'econint_comtrade_top_products', 'econint_trade_dependency'],
    },
    "oec_observatory_of_economic_complexity": {
        "nome": 'OEC — Observatory of Economic Complexity',
        "url": 'https://api.oec.world/tesseract',
        "needs_key": True,
        "free_tier": 'Gratuito, sem chave; chave gratuita opcional eleva limites.',
        "functions": ['econint_oec_bilateral_trade', 'econint_oec_complexity', 'econint_oec_country_profile', 'econint_oec_tariffs', 'econint_trade_dependency'],
    },
    "cepii_baci": {
        "nome": 'CEPII BACI',
        "url": 'https://cepii.fr',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_cepii_baci_flow'],
    },
    "omc_stats_data_portal": {
        "nome": 'OMC — Stats Data Portal',
        "url": 'https://stats.wto.org',
        "needs_key": False,
        "free_tier": 'API Timeseries exige chave gratuita obrigatória (registro no portal do desenvolvedor); funções WTO NÃO implementadas neste módulo.',
        "functions": [],
    },
    "unctadstat": {
        "nome": 'UNCTADstat',
        "url": 'https://unctadstat.unctad.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_unctad_fdi', 'econint_unctad_indicator', 'econint_unctad_trade'],
    },
    "cepalstat_cepal_onu": {
        "nome": 'CEPALSTAT (CEPAL/ONU)',
        "url": 'https://statistics.cepal.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_cepal_indicator'],
    },
    "ilostat_oit": {
        "nome": 'ILOSTAT (OIT)',
        "url": 'https://ilostat.ilo.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_ilo_indicator', 'econint_ilo_unemployment', 'econint_informality_rate', 'econint_labor_productivity'],
    },
    "ibge_sidra": {
        "nome": 'IBGE SIDRA',
        "url": 'https://apisidra.ibge.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_sidra_ipca', 'econint_sidra_metadata', 'econint_sidra_pib_municipio', 'econint_sidra_pnad_unemployment', 'econint_sidra_table'],
    },
    "ipeadata": {
        "nome": 'IPEADATA',
        "url": 'https://ipeadata.gov.br/api/odata4',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_ipeadata_search', 'econint_ipeadata_serie', 'econint_ipeadata_ultimo_valor'],
    },
    "fgv_ibre": {
        "nome": 'FGV IBRE',
        "url": 'https://portalibre.fgv.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_fgv_indicator'],
    },
    "mte_dados_abertos_caged_rais": {
        "nome": 'MTE Dados Abertos (CAGED/RAIS)',
        "url": 'https://dados.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_caged_saldo'],
    },
    "bls_public_data_api_eua": {
        "nome": 'BLS Public Data API (EUA)',
        "url": 'https://api.bls.gov',
        "needs_key": True,
        "free_tier": 'Gratuito, sem chave; chave gratuita opcional eleva limites.',
        "functions": ['econint_bls_cpi', 'econint_bls_series', 'econint_bls_unemployment'],
    },
    "us_census_api": {
        "nome": 'US Census API',
        "url": 'https://api.census.gov',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_census_acs'],
    },
    "usaspending_gov": {
        "nome": 'USAspending.gov',
        "url": 'https://api.usaspending.gov',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_usaspending_agency_totals', 'econint_usaspending_awards', 'econint_usaspending_recipient'],
    },
    "ted_tenders_electronic_daily_ue": {
        "nome": 'TED — Tenders Electronic Daily (UE)',
        "url": 'https://ted.europa.eu',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_ted_awards', 'econint_ted_tenders_open'],
    },
    "ue_financial_transparency_system_fts": {
        "nome": 'UE — Financial Transparency System (FTS)',
        "url": 'https://ec.europa.eu/budget/financial-transparency-system',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_eu_fts_beneficiary', 'econint_eu_fts_program_totals'],
    },
    "cordis_ue": {
        "nome": 'CORDIS (UE)',
        "url": 'https://cordis.europa.eu',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_cordis_participant', 'econint_cordis_project'],
    },
    "unodc_data_portal": {
        "nome": 'UNODC Data Portal',
        "url": 'https://dataunodc.un.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_unodc_indicator'],
    },
    "transparency_international_cpi": {
        "nome": 'Transparency International — CPI',
        "url": 'https://transparency.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_country_risk_profile', 'econint_ti_cpi_compare', 'econint_ti_cpi_country'],
    },
    "basel_aml_index": {
        "nome": 'Basel AML Index',
        "url": 'https://index.baselgovernance.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_basel_aml_compare', 'econint_basel_aml_score', 'econint_country_risk_profile'],
    },
    "pnud_idh_hdi": {
        "nome": 'PNUD — IDH (HDI)',
        "url": 'https://hdr.undp.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_undp_hdi', 'econint_undp_hdi_compare'],
    },
    "kof_globalisation_index": {
        "nome": 'KOF Globalisation Index',
        "url": 'https://kof.ethz.ch',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_kof_globalisation'],
    },
    "heritage_index_of_economic_freedom": {
        "nome": 'Heritage — Index of Economic Freedom',
        "url": 'https://heritage.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_heritage_freedom'],
    },
    "fraser_economic_freedom_of_the_world": {
        "nome": 'Fraser — Economic Freedom of the World',
        "url": 'https://fraserinstitute.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_fraser_freedom'],
    },
    "wipo_global_innovation_index": {
        "nome": 'WIPO — Global Innovation Index',
        "url": 'https://wipo.int',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_wipo_gii'],
    },
    "our_world_in_data_grapher": {
        "nome": 'Our World in Data — Grapher',
        "url": 'https://ourworldindata.org/grapher',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_owid_indicator'],
    },
    "faostat_fao": {
        "nome": 'FAOSTAT (FAO)',
        "url": 'https://fenixservices.fao.org/faostat',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_faostat_price'],
    },
    "opep_annual_statistical_bulletin": {
        "nome": 'OPEP — Annual Statistical Bulletin',
        "url": 'https://opec.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_opec_production'],
    },
    "global_organized_crime_index_gi_toc": {
        "nome": 'Global Organized Crime Index (GI-TOC)',
        "url": 'https://ocindex.net',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_country_risk_profile', 'econint_gioc_score'],
    },
    "fragile_states_index_fund_for_peace": {
        "nome": 'Fragile States Index (Fund for Peace)',
        "url": 'https://fragilestatesindex.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_country_risk_profile', 'econint_fragile_states_score'],
    },
    "tax_justice_network_financial_secrecy_in": {
        "nome": 'Tax Justice Network — Financial Secrecy Index',
        "url": 'https://taxjustice.net',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_tjn_secrecy_score'],
    },
    "bcb_olinda_ptax_e_focus": {
        "nome": 'BCB Olinda — PTAX e Focus',
        "url": 'https://olinda.bcb.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave (OData JSON).',
        "functions": ['econint_fx_volatility'],
    },
    "fatf_listas_preta_e_cinzenta": {
        "nome": 'FATF — listas preta e cinzenta',
        "url": 'https://fatf-gafi.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_country_risk_profile'],
    },
    "frankfurter": {
        "nome": 'Frankfurter',
        "url": 'https://api.frankfurter.app',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['econint_fx_volatility'],
    },
}

# ---------------------------------------------------------------------------
# Infraestrutura interna
# ---------------------------------------------------------------------------

_ANO_RE = re.compile(r"^\d{4}$")
_DATA_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MOEDA_RE = re.compile(r"^[A-Za-z]{3}$")
_ISO2_RE = re.compile(r"^[A-Za-z]{2}$")
_ISO3_RE = re.compile(r"^[A-Za-z]{3}$")

# ISO3 -> código numérico M49 (UN Comtrade) dos países mais usados.
_M49 = {
    "BRA": 76, "USA": 842, "CHN": 156, "DEU": 276, "FRA": 250, "GBR": 826,
    "JPN": 392, "IND": 356, "ARG": 32, "MEX": 484, "CAN": 124, "ITA": 380,
    "ESP": 724, "NLD": 528, "CHE": 756, "KOR": 410, "RUS": 643, "AUS": 36,
    "ZAF": 710, "TUR": 792, "IDN": 360, "SAU": 682, "ARE": 784, "POL": 616,
    "SWE": 752, "NOR": 578, "BEL": 56, "AUT": 40, "IRL": 372, "PRT": 620,
    "GRC": 300, "CHL": 152, "COL": 170, "PER": 604, "VEN": 862, "EGY": 818,
    "NGA": 566, "KEN": 404, "ISR": 376, "NZL": 554, "THA": 764, "VNM": 704,
    "MYS": 458, "SGP": 702, "PHL": 608, "PAK": 586, "BGD": 50, "UKR": 804,
    "CZE": 203, "HUN": 348, "ROU": 642, "DNK": 208, "FIN": 246, "URY": 858,
    "PRY": 600, "BOL": 68, "ECU": 218, "CRI": 188, "PAN": 591, "DOM": 214,
    "CUB": 192, "GTM": 320, "HND": 340, "NIC": 558, "SLV": 222, "JAM": 388,
    "TTO": 780, "BHS": 44, "BRB": 52, "GUY": 328, "SUR": 740, "BLZ": 84,
}

# UF dos EUA -> código FIPS (BLS LAUS).
_US_FIPS = {
    "AL": "01", "AK": "02", "AZ": "04", "AR": "05", "CA": "06", "CO": "08",
    "CT": "09", "DE": "10", "FL": "12", "GA": "13", "HI": "15", "ID": "16",
    "IL": "17", "IN": "18", "IA": "19", "KS": "20", "KY": "21", "LA": "22",
    "ME": "23", "MD": "24", "MA": "25", "MI": "26", "MN": "27", "MS": "28",
    "MO": "29", "MT": "30", "NE": "31", "NV": "32", "NH": "33", "NJ": "34",
    "NM": "35", "NY": "36", "NC": "37", "ND": "38", "OH": "39", "OK": "40",
    "OR": "41", "PA": "42", "RI": "44", "SC": "45", "SD": "46", "TN": "47",
    "TX": "48", "UT": "49", "VT": "50", "VA": "51", "WA": "53", "WV": "54",
    "WI": "55", "WY": "56", "DC": "11",
}


def _fail(source: str, error: str, **extra: Any) -> dict[str, Any]:
    """Envelope de erro remoto: nunca levanta exceção."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": error}
    out.update(extra)
    return out


def _ok(source: str, **data: Any) -> dict[str, Any]:
    """Envelope de sucesso."""
    out: dict[str, Any] = {"source": source, "ok": True}
    out.update(data)
    return out


def _rate_limit(headers: dict[str, str]) -> dict[str, Any]:
    """Extrai marcadores de limite (429) que a resposta trouxer."""
    info: dict[str, Any] = {"rate_limited": True}
    for key, value in (headers or {}).items():
        low = key.lower()
        if low == "retry-after":
            info["retry_after"] = str(value)
        elif low == "x-ratelimit-remaining":
            info["rate_limit_remaining"] = str(value)
    return info


def _get(
    url: str,
    source: str,
    allowed_hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
    max_bytes: int | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição via FETCH; erro remoto vira envelope, não exceção."""
    try:
        kwargs: dict[str, Any] = {
            "headers": headers or {"Accept": "application/json"},
            "allowed_hosts": allowed_hosts,
        }
        if method != "GET":
            kwargs["method"] = method
        if body is not None:
            kwargs["body"] = body
        if max_bytes is not None:
            kwargs["max_bytes"] = max_bytes
        result = FETCH(url, **kwargs)
    except (NetworkError, ValueError) as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    if result.status == 429:
        return None, _fail(
            source, f"{source} limitou esta consulta (HTTP 429)", **_rate_limit(result.headers)
        )
    if result.status == 404:
        return None, _fail(source, f"recurso não encontrado em {source} (HTTP 404)")
    if result.status >= 400:
        return None, _fail(source, f"{source} respondeu HTTP {result.status}")
    return result, None


def _fetch_json(
    url: str, source: str, allowed_hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    method: str = "GET", body: bytes | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    """GET/POST + JSON em um passo; devolve ``(dados, None)`` ou ``(None, erro)``."""
    result, error = _get(url, source, allowed_hosts, headers=headers, method=method, body=body)
    if error is not None:
        return None, error
    assert result is not None
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, _fail(source, f"{source} devolveu JSON inválido: {exc}")


def _fetch_text(
    url: str, source: str, allowed_hosts: tuple[str, ...],
    headers: dict[str, str] | None = None, max_bytes: int | None = None,
) -> tuple[str | None, dict[str, Any] | None]:
    """GET + texto em um passo."""
    result, error = _get(url, source, allowed_hosts, headers=headers, max_bytes=max_bytes)
    if error is not None:
        return None, error
    assert result is not None
    return result.body.decode("utf-8", errors="replace"), None


def _post_json(
    url: str, source: str, allowed_hosts: tuple[str, ...], payload: dict[str, Any],
) -> tuple[Any, dict[str, Any] | None]:
    """POST JSON em um passo."""
    body = json.dumps(payload).encode("utf-8")
    return _fetch_json(
        url, source, allowed_hosts,
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        method="POST", body=body,
    )


def _norm(texto: Any) -> str:
    """Normaliza texto para comparação: sem acento, minúsculo, só [a-z0-9 ]."""
    if texto is None:
        return ""
    base = unicodedata.normalize("NFKD", str(texto)).encode("ascii", "ignore").decode("ascii")
    base = base.lower()
    base = re.sub(r"[^a-z0-9]+", " ", base)
    return re.sub(r"\s+", " ", base).strip()


def _to_float(valor: Any) -> float | None:
    """Converte número em formato brasileiro ou internacional para float."""
    if valor is None or isinstance(valor, bool):
        return None
    if isinstance(valor, (int, float)):
        return float(valor)
    texto = str(valor).strip().replace(" ", "")
    if not texto:
        return None
    if "," in texto and "." in texto:
        texto = texto.replace(".", "").replace(",", ".")
    elif "," in texto:
        texto = texto.replace(",", ".")
    try:
        out = float(texto)
    except ValueError:
        return None
    return out if math.isfinite(out) else None


def _require_str(valor: Any, nome: str) -> str:
    """Valida texto não vazio; levanta ValidationError."""
    if not isinstance(valor, str) or not valor.strip():
        raise ValidationError(f"{nome} vazio")
    return valor.strip()


def _require_ano(valor: Any) -> int:
    """Valida ano 1900..2100."""
    texto = str(valor).strip() if not isinstance(valor, str) else valor.strip()
    if not _ANO_RE.fullmatch(texto):
        raise ValidationError("ano inválido: esperado 4 dígitos")
    ano = int(texto)
    if not 1900 <= ano <= 2100:
        raise ValidationError("ano inválido: fora do intervalo 1900-2100")
    return ano


def _require_iso3(valor: Any, nome: str = "país") -> str:
    """Valida código ISO3 de país."""
    texto = _require_str(valor, nome).upper()
    if not _ISO3_RE.fullmatch(texto):
        raise ValidationError(f"{nome} inválido: esperado código ISO3 (ex.: BRA)")
    return texto


def _require_data(valor: Any, nome: str = "data") -> str:
    """Valida data YYYY-MM-DD."""
    texto = _require_str(valor, nome)
    if not _DATA_RE.fullmatch(texto):
        raise ValidationError(f"{nome} inválida: esperado AAAA-MM-DD")
    return texto


def _read_local(arquivo: str | Path, source: str) -> tuple[str | None, dict[str, Any] | None]:
    """Lê arquivo local de texto; erro vira envelope."""
    try:
        return Path(arquivo).read_text(encoding="utf-8", errors="replace"), None
    except (OSError, UnicodeError) as exc:
        return None, _fail(source, f"não foi possível ler o arquivo local: {exc}")


def _csv_rows(texto: str, delimiter: str | None = None) -> list[dict[str, str]]:
    """Faz parse de CSV em texto; devolve lista de dicts (chaves normalizadas)."""
    if not texto or not texto.strip():
        return []
    amostra = texto[:8192]
    try:
        dialecto = csv.Sniffer().sniff(amostra, delimiters=[",", ";", "\t", "|"])
        delim = delimiter or dialecto.delimiter
    except csv.Error:
        delim = delimiter or ","
    linhas = [l for l in texto.splitlines() if l.strip()]
    if not linhas:
        return []
    inicio = 0
    if len(linhas) > 1 and linhas[0].count(delim) < linhas[1].count(delim):
        inicio = 1
    leitor = csv.DictReader(linhas[inicio:], delimiter=delim)
    out: list[dict[str, str]] = []
    for linha in leitor:
        if linha is None:
            continue
        limpa = {(k or "").strip().lower(): (v or "").strip() for k, v in linha.items() if k}
        if any(limpa.values()):
            out.append(limpa)
    return out


def _csv_rows_from_zip(dados: bytes) -> list[dict[str, str]]:
    """Extrai o primeiro CSV de um ZIP em memória e faz o parse."""
    try:
        with zipfile.ZipFile(io.BytesIO(dados)) as zf:
            nomes = [n for n in zf.namelist() if n.lower().endswith(".csv")]
            if not nomes:
                return []
            with zf.open(nomes[0]) as fh:
                return _csv_rows(fh.read().decode("utf-8", errors="replace"))
    except zipfile.BadZipFile:
        return []


def _pick(row: dict[str, Any], *chaves: str) -> str:
    """Primeiro valor não vazio entre chaves candidatas (case-insensitive)."""
    baixo = {str(k).lower(): v for k, v in row.items()}
    for chave in chaves:
        if chave in baixo and baixo[chave] not in (None, ""):
            return str(baixo[chave])
    for chave in chaves:
        for k, v in baixo.items():
            if chave in k and v not in (None, ""):
                return str(v)
    return ""


def _pick_num(row: dict[str, Any], *chaves: str) -> float | None:
    """Primeiro número entre chaves candidatas."""
    baixo = {str(k).lower(): v for k, v in row.items()}
    for chave in chaves:
        if chave in baixo:
            valor = _to_float(baixo[chave])
            if valor is not None:
                return valor
    return None


def _sdmx_series(dados):
    """Extrai séries de um SDMX-JSON (dataSets/series/observations)."""
    if not isinstance(dados, dict):
        return []
    estrutura = dados.get("structure") or {}
    dimensoes_serie = (estrutura.get("dimensions") or {}).get("series") or []
    dimensoes_obs = (estrutura.get("dimensions") or {}).get("observation") or []
    periodos: list[str] = []
    if dimensoes_obs:
        periodos = [str(v.get("id") or v.get("name") or "") for v in dimensoes_obs[0].get("values") or []]
    conjuntos = dados.get("dataSets") or []
    if not conjuntos:
        return []
    series = conjuntos[0].get("series") or {}
    out: list[dict[str, Any]] = []
    for chave, conteudo in series.items():
        partes = chave.split(":")
        dims: dict[str, str] = {}
        for i, parte in enumerate(partes):
            if i < len(dimensoes_serie):
                valores = dimensoes_serie[i].get("values") or []
                try:
                    dims[dimensoes_serie[i].get("id") or str(i)] = str(
                        valores[int(parte)].get("name") or valores[int(parte)].get("id") or parte
                    )
                except (ValueError, IndexError):
                    dims[dimensoes_serie[i].get("id") or str(i)] = parte
        for idx_obs, obs in (conteudo.get("observations") or {}).items():
            try:
                periodo = periodos[int(idx_obs)]
            except (ValueError, IndexError):
                periodo = str(idx_obs)
            valor = obs[0] if isinstance(obs, list) and obs else None
            out.append({"periodo": periodo, "valor": valor, "dimensoes": dims})
    out.sort(key=lambda s: str(s.get("periodo") or ""))
    return out


def _ckan_search(
    host: str, source: str, termo: str, linhas: int = 5,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Busca conjuntos num portal CKAN; devolve ``(datasets, erro)``."""
    url = f"https://{host}/api/3/action/package_search?" + urlencode({"q": termo, "rows": linhas})
    dados, erro = _fetch_json(url, source, (host,))
    if erro is not None:
        return [], erro
    if not isinstance(dados, dict) or not dados.get("success"):
        return [], _fail(source, f"o catálogo CKAN de {host} não devolveu resultados")
    resultado = dados.get("result") or {}
    return resultado.get("results") or [], None


def _ckan_csv_resource(
    host: str, source: str, termo: str,
) -> tuple[list[dict[str, str]] | None, dict[str, Any] | None]:
    """Localiza o primeiro recurso CSV/ZIP de um conjunto CKAN e faz o parse."""
    conjuntos, erro = _ckan_search(host, source, termo)
    if erro is not None:
        return None, erro
    for conjunto in conjuntos:
        for recurso in conjunto.get("resources") or []:
            formato = str(recurso.get("format") or "").upper()
            url = recurso.get("url") or ""
            if formato not in ("CSV", "ZIP") or not url:
                continue
            resultado, erro2 = _get(
                url, source, (url.split("/")[2],),
                headers={"Accept": "text/csv,application/zip"},
                max_bytes=64 * 1024 * 1024,
            )
            if erro2 is not None:
                continue
            assert resultado is not None
            if formato == "ZIP" or url.lower().endswith(".zip"):
                linhas = _csv_rows_from_zip(resultado.body)
            else:
                linhas = _csv_rows(resultado.body.decode("utf-8", errors="replace"))
            return linhas, None
    return None, _fail(source, f"nenhum recurso CSV encontrado para '{termo}' em {host}")


def _local_or_none(dados, arquivo, source):
    """Conteúdo já fornecido (texto/arquivo) ou None para buscar na rede."""
    if dados is not None:
        return dados, None
    if arquivo is not None:
        return _read_local(arquivo, source)
    return None, None


def _index_rows(texto):
    """Parse de arquivo de índice (CSV ou JSON) para linhas normalizadas."""
    texto = texto.strip()
    if texto.startswith("[") or texto.startswith("{"):
        try:
            dados = json.loads(texto)
        except json.JSONDecodeError:
            return []
        itens = dados if isinstance(dados, list) else dados.get("data") or dados.get("rows") or []
        return [{str(k).lower(): str(v) for k, v in it.items()} for it in itens if isinstance(it, dict)]
    return _csv_rows(texto)


def _index_lookup(texto, pais, dicas_score=(), dicas_rank=()):
    """Localiza a linha de um país num arquivo de índice e extrai score/rank/ano."""
    pais_norm = _norm(pais)
    linhas = _index_rows(texto)
    for linha in linhas:
        texto_linha = " ".join(linha.values())
        if not pais_norm:
            continue
        if pais_norm in _norm(texto_linha) or _norm(pais) == _norm(_pick(linha, "iso3", "country code", "code")):
            score = None
            for dica in dicas_score:
                score = _pick_num(linha, dica)
                if score is not None:
                    break
            if score is None:
                for chave, valor in linha.items():
                    if "score" in chave or "value" in chave or "index" in chave:
                        score = _to_float(valor)
                        if score is not None:
                            break
            rank = None
            for dica in dicas_rank:
                rank = _pick_num(linha, dica)
                if rank is not None:
                    break
            if rank is None:
                for chave, valor in linha.items():
                    if "rank" in chave:
                        rank = _to_float(valor)
                        if rank is not None:
                            break
            return {
                "encontrado": True, "linha": linha, "score": score, "rank": rank,
                "ano": _pick(linha, "year", "ano"),
            }
    return {"encontrado": False, "linha": None, "score": None, "rank": None, "ano": None}


def _index_country(fn_busca, pais, ano=None, arquivo=None, dados=None, source=""):
    """Envolve uma busca de índice por país com arquivo local ou erro guiado."""
    pais_txt = _require_str(pais, "país")
    texto, erro = _local_or_none(dados, arquivo, source)
    if erro is not None:
        return erro
    if texto is None:
        return _fail(
            source,
            f"arquivo do índice não fornecido: baixe o CSV/JSON oficial em {source} "
            "e passe como arquivo= ou dados=",
        )
    achado = fn_busca(texto, pais_txt, ano)
    if not achado.get("encontrado"):
        return _ok(source, pais=pais_txt, encontrado=False)
    if ano is not None and achado.get("ano") and str(ano) not in str(achado["ano"]):
        return _ok(source, pais=pais_txt, encontrado=False, aviso=f"sem dados para {ano} no arquivo")
    return _ok(source, pais=pais_txt, encontrado=True, **{k: v for k, v in achado.items() if k != "encontrado"})


def _m49(codigo_ou_iso3):
    """Resolve código de país (ISO3 ou M49) para o número M49 do Comtrade."""
    texto = str(codigo_ou_iso3).strip().upper()
    if texto.isdigit():
        return texto
    if texto in _M49:
        return str(_M49[texto])
    raise ValidationError(f"país '{codigo_ou_iso3}' sem código M49 conhecido (use o número M49 ou ISO3 comum)")


def _ted_text(valor):
    """Extrai texto legível (preferência inglês) de campo multilíngue do TED."""
    if valor is None:
        return ""
    if isinstance(valor, str):
        return valor
    if isinstance(valor, dict):
        for lingua in ("eng", "en", "fra", "deu"):
            if valor.get(lingua):
                return str(valor[lingua])
        for v in valor.values():
            if isinstance(v, str):
                return v
        return ""
    if isinstance(valor, list):
        partes = [_ted_text(v) for v in valor]
        return "; ".join(p for p in partes if p)
    return str(valor)


def _ted_notice(item):
    """Normaliza um aviso do TED v3."""
    if not isinstance(item, dict):
        return {}
    return {
        "numero": _ted_text(item.get("publication-number")),
        "data": _ted_text(item.get("publication-date")),
        "titulo": _ted_text(item.get("notice-title")),
        "comprador": _ted_text(item.get("buyer-name")),
        "vencedor": _ted_text(item.get("winner-name")),
        "cpv": _ted_text(item.get("classification-cpv")),
        "valor": _ted_text(item.get("total-value") or item.get("contract-value")),
        "pais_comprador": _ted_text(item.get("buyer-country")),
    }


def _wb_indicator(indicador, pais, ano=None):
    """Série de um indicador do Banco Mundial; devolve ``(serie, erro)``."""
    params = {"format": "json", "per_page": 100}
    if ano is not None:
        params["date"] = str(ano)
    url = f"https://api.worldbank.org/v2/country/{quote(pais)}/indicator/{quote(indicador)}?" + urlencode(params)
    dados, erro = _fetch_json(url, "worldbank", ("api.worldbank.org",))
    if erro is not None:
        return None, erro
    serie = []
    if isinstance(dados, list) and len(dados) > 1:
        for item in dados[1] or []:
            if item.get("value") is None:
                continue
            serie.append({"ano": item.get("date"), "valor": item.get("value")})
    serie.sort(key=lambda s: str(s.get("ano") or ""))
    return serie, None


# ---------------------------------------------------------------------------
# Macro global — Banco Mundial, FMI, OCDE, bancos centrais
# ---------------------------------------------------------------------------

def econint_wb_indicator(indicador, pais, inicio=None, fim=None):
    """Série de um indicador do Banco Mundial por país e período."""
    ind = _require_str(indicador, "indicador")
    pais_txt = _require_str(pais, "país")
    params = {"format": "json", "per_page": 100}
    if inicio or fim:
        params["date"] = f"{inicio or ''}:{fim or ''}"
    url = f"https://api.worldbank.org/v2/country/{quote(pais_txt)}/indicator/{quote(ind)}?" + urlencode(params)
    dados, erro = _fetch_json(url, "worldbank", ("api.worldbank.org",))
    if erro is not None:
        return erro
    serie = []
    if isinstance(dados, list) and len(dados) > 1:
        for item in dados[1] or []:
            if item.get("value") is None:
                continue
            serie.append({"pais": (item.get("country") or {}).get("value"), "ano": item.get("date"), "valor": item.get("value")})
    serie.sort(key=lambda s: str(s.get("ano") or ""))
    return _ok("worldbank", indicador=ind, pais=pais_txt, serie=serie)


def econint_wb_country_profile(pais):
    """Perfil macro de um país (PIB, PIB per capita, inflação, dívida, comércio)."""
    pais_txt = _require_str(pais, "país")
    mapa = {
        "pib_usd": "NY.GDP.MKTP.CD",
        "pib_per_capita_usd": "NY.GDP.PCAP.CD",
        "inflacao_pct": "FP.CPI.TOTL.ZG",
        "divida_pct_pib": "GC.DOD.TOTL.GD.ZS",
        "comercio_pct_pib": "NE.TRD.GNFS.ZS",
        "desemprego_pct": "SL.UEM.TOTL.ZS",
    }
    indicadores: dict[str, Any] = {}
    ano_ref = None
    for chave, codigo in mapa.items():
        serie, erro = _wb_indicator(codigo, pais_txt)
        if erro is not None:
            return erro
        if serie:
            indicadores[chave] = serie[-1]["valor"]
            ano_ref = serie[-1]["ano"]
        else:
            indicadores[chave] = None
    return _ok("worldbank", pais=pais_txt, ano=ano_ref, indicadores=indicadores)


def econint_wb_indicator_compare(indicador, paises, ano=None):
    """Compara um indicador entre vários países."""
    ind = _require_str(indicador, "indicador")
    if not paises or len(paises) < 2:
        raise ValidationError("informe ao menos dois países")
    tabela: list[dict[str, Any]] = []
    for pais in paises:
        serie, erro = _wb_indicator(ind, pais, ano=ano)
        if erro is not None:
            return erro
        valor = serie[-1]["valor"] if serie else None
        ano_valor = serie[-1]["ano"] if serie else None
        tabela.append({"pais": pais, "ano": ano_valor, "valor": valor})
    return _ok("worldbank", indicador=ind, tabela=tabela)


def econint_wb_projects(pais=None, setor=None):
    """Projetos do Banco Mundial por país/setor."""
    params = {"format": "json", "rows": 20}
    if pais:
        params["countrycode_exact"] = _require_str(pais, "país").upper()
    if setor:
        params["sector"] = setor
    url = "https://search.worldbank.org/api/projects?" + urlencode(params)
    dados, erro = _fetch_json(url, "worldbank_projects", ("search.worldbank.org",))
    if erro is not None:
        return erro
    projetos = [
        {"nome": p.get("project_name"), "id": p.get("id"), "pais": p.get("countryname"),
         "setor": p.get("sector"), "valor": _to_float(p.get("totalamt")),
         "status": p.get("status"), "data_aprovacao": p.get("boardapprovaldate")}
        for p in ((dados or {}).get("projects") or {}).values() if isinstance(p, dict)
    ]
    return _ok("worldbank_projects", projetos=projetos)


def econint_wits_tariff(pais, produto=None):
    """Tarifa média aplicada/consolidada de um país por produto (WITS)."""
    pais_txt = _require_iso3(pais)
    produto_txt = (produto or "ALL").strip().upper()
    url = (
        f"https://wits.worldbank.org/API/V1/wits/datasource/tradestats-tariff/"
        f"country/{pais_txt}/product/{quote(produto_txt)}/tradeflow/Import/partner/ALL/"
        f"indicator/AHS-TOTL?format=json"
    )
    dados, erro = _fetch_json(url, "wits", ("wits.worldbank.org",))
    if erro is not None:
        return erro
    tarifas: list[dict[str, Any]] = []
    for item in dados if isinstance(dados, list) else []:
        if not isinstance(item, dict):
            continue
        tarifas.append({
            "pais": item.get("Country"), "produto": item.get("Product"),
            "ano": item.get("Year"), "tarifa_media": _to_float(item.get("Value")),
            "indicador": item.get("Indicator"),
        })
    return _ok("wits", pais=pais_txt, produto=produto_txt, tarifas=tarifas)


def econint_imf_weo(indicador, pais, ano=None):
    """Indicador do World Economic Outlook (PIB real, inflação, conta corrente)."""
    ind = _require_str(indicador, "indicador").upper()
    pais_txt = _require_iso3(pais)
    url = f"https://api.imf.org/external/sdmx/2.1/data/WEO/{pais_txt}.{ind}?format=jsondata"
    dados, erro = _fetch_json(url, "imf", ("api.imf.org",))
    if erro is not None:
        return erro
    serie = _sdmx_series(dados)
    if ano is not None:
        serie = [s for s in serie if str(ano) in str(s.get("periodo") or "")]
    return _ok("imf", indicador=ind, pais=pais_txt, dataset="WEO", serie=serie)


def econint_imf_country(pais):
    """Panorama macro de um país no FMI (WEO + IFS)."""
    pais_txt = _require_iso3(pais)
    mapa = {
        "pib_real_pct": "NGDP_RPCH",
        "inflacao_pct": "PCPIEPCH",
        "conta_corrente_pct_pib": "BCA_NGDPD",
        "pib_nominal_usd": "NGDPD",
        "desemprego_pct": "LUR",
    }
    indicadores: dict[str, Any] = {}
    for chave, codigo in mapa.items():
        out = econint_imf_weo(codigo, pais_txt)
        if not out.get("ok"):
            return out
        serie = out.get("serie") or []
        indicadores[chave] = serie[-1] if serie else None
    return _ok("imf", pais=pais_txt, indicadores=indicadores)


def econint_imf_sdr_rate(data=None, indicador="SDR_USD"):
    """Taxa do DES (SDR) do FMI em USD e moedas."""
    ind = _require_str(indicador, "indicador").upper()
    params = {"format": "jsondata"}
    if data:
        params["startPeriod"] = _require_data(data, "data")
        params["endPeriod"] = _require_data(data, "data")
    url = f"https://api.imf.org/external/sdmx/2.1/data/IFS/.{ind}?{urlencode(params)}"
    dados, erro = _fetch_json(url, "imf", ("api.imf.org",))
    if erro is not None:
        return erro
    return _ok("imf", indicador=ind, serie=_sdmx_series(dados))


def econint_oecd_indicator(dataset, indicador, pais, chave=None):
    """Série de indicador da OCDE (SDMX) por país.

    ``dataset`` ex.: ``OECD.SDD.STES,DSD_STES@DF_CLI,1.0``. A chave SDMX
    varia por dataset; se ``chave`` não for dada, usa ``{país}.{indicador}``.
    """
    ds = _require_str(dataset, "dataset")
    ind = _require_str(indicador, "indicador")
    pais_txt = _require_iso3(pais)
    chave_txt = chave or f"{pais_txt}.{ind}"
    url = f"https://sdmx.oecd.org/public/rest/data/{quote(ds, safe=',.@')},{quote(chave_txt, safe='.')}?format=jsondata"
    dados, erro = _fetch_json(url, "oecd", ("sdmx.oecd.org",))
    if erro is not None:
        return erro
    return _ok("oecd", dataset=ds, indicador=ind, pais=pais_txt, serie=_sdmx_series(dados))


def econint_oecd_dataset_list(termo=None):
    """Lista datasets disponíveis na API da OCDE."""
    url = "https://sdmx.oecd.org/public/rest/dataflow/OECD/all?format=jsondata"
    dados, erro = _fetch_json(url, "oecd", ("sdmx.oecd.org",))
    if erro is not None:
        return erro
    fluxos = ((dados or {}).get("structure") or {}).get("dataflows") or []
    datasets = [
        {"id": f.get("id"), "nome": f.get("name")}
        for f in fluxos if isinstance(f, dict)
    ]
    if termo:
        datasets = [d for d in datasets if _norm(termo) in _norm(str(d.get("nome") or "") + str(d.get("id") or ""))]
    return _ok("oecd", datasets=datasets)


def econint_eurostat_dataset(codigo, filtros=None):
    """Consulta um dataset do Eurostat por código e dimensões."""
    codigo_txt = _require_str(codigo, "código")
    params = {"format": "JSON", "lang": "EN"}
    for chave, valor in (filtros or {}).items():
        params[str(chave)] = str(valor)
    url = f"https://ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data/{quote(codigo_txt)}?" + urlencode(params)
    dados, erro = _fetch_json(url, "eurostat", ("ec.europa.eu",))
    if erro is not None:
        return erro
    serie: list[dict[str, Any]] = []
    try:
        dimensao = (dados or {}).get("dimension") or {}
        tempos = dimensao.get("time", {}).get("category", {}).get("index") or {}
        valores = (dados or {}).get("value") or {}
        for tempo, idx_t in tempos.items():
            if str(idx_t) in valores:
                serie.append({"periodo": tempo, "valor": valores[str(idx_t)]})
    except (AttributeError, TypeError):
        serie = []
    serie.sort(key=lambda s: str(s.get("periodo") or ""))
    return _ok("eurostat", dataset=codigo_txt, serie=serie)


def econint_eurostat_indicator(indicador, pais):
    """Indicador do Eurostat por país (PIB, HICP, desemprego)."""
    ind = _require_str(indicador, "indicador").lower()
    pais_txt = _require_str(pais, "país").upper()
    mapa = {
        "pib": "nama_10_gdp", "hicp": "prc_hicp_manr",
        "desemprego": "une_rt_a", "inflacao": "prc_hicp_manr",
    }
    codigo = mapa.get(ind, ind)
    return econint_eurostat_dataset(codigo, filtros={"geo": pais_txt})


def econint_ecb_exchange_rates(data=None):
    """Câmbio de referência do BCE (euro vs. moedas)."""
    params = {"format": "jsondata"}
    if data:
        params["startPeriod"] = _require_data(data, "data")
    url = "https://data-api.ecb.europa.eu/service/data/EXR/M..EUR.SP00.A?" + urlencode(params)
    dados, erro = _fetch_json(url, "ecb", ("data-api.ecb.europa.eu",))
    if erro is not None:
        return erro
    return _ok("ecb", serie=_sdmx_series(dados))


def econint_ecb_interest_rates(chave=None):
    """Taxas de juro oficiais do BCE (refi, depósito, empréstimo).

    Passe a chave SDW da série desejada; o padrão é a EURIBOR 3 meses.
    """
    chave_txt = chave or "M.U2.EUR.RT.MM.EURIBOR3TD_.HSTA"
    url = f"https://data-api.ecb.europa.eu/service/data/FM/{quote(chave_txt)}?format=jsondata"
    dados, erro = _fetch_json(url, "ecb", ("data-api.ecb.europa.eu",))
    if erro is not None:
        return erro
    return _ok("ecb", chave=chave_txt, serie=_sdmx_series(dados))


def econint_ecb_dataset(dataset, chave=None):
    """Consulta genérica a um dataset do SDW do BCE."""
    ds = _require_str(dataset, "dataset")
    chave_txt = chave or ""
    url = f"https://data-api.ecb.europa.eu/service/data/{quote(ds, safe=',')},{quote(chave_txt, safe='.,')}?format=jsondata"
    dados, erro = _fetch_json(url, "ecb", ("data-api.ecb.europa.eu",))
    if erro is not None:
        return erro
    return _ok("ecb", dataset=ds, chave=chave_txt, serie=_sdmx_series(dados))


def econint_bis_dataset(dataset, chave=None):
    """Consulta genérica a um dataset do BIS (SDMX)."""
    ds = _require_str(dataset, "dataset")
    chave_txt = chave or ""
    url = f"https://stats.bis.org/api/v1/data/{quote(ds, safe=',')},{quote(chave_txt, safe='.,')}?format=jsondata"
    dados, erro = _fetch_json(url, "bis", ("stats.bis.org",))
    if erro is not None:
        return erro
    return _ok("bis", dataset=ds, chave=chave_txt, serie=_sdmx_series(dados))


def econint_bis_credit_gap(pais):
    """Hiato crédito/PIB (credit-to-GDP gap) por país."""
    pais_txt = _require_iso3(pais)
    return econint_bis_dataset("WS_CREDIT_GAP", f"{pais_txt}.Q")


def econint_bis_exchange_rate(pais, tipo=None):
    """Taxa de câmbio efetiva (nominal/real) por país."""
    pais_txt = _require_iso3(pais)
    tipo_txt = (tipo or "N").strip().upper()
    return econint_bis_dataset("WS_EER", f"{pais_txt}.A.{tipo_txt}")


def _bls_fetch(serie, inicio=None, fim=None):
    """Busca uma série no BLS Public Data API v2 (sem chave até 25 req/dia)."""
    params = {}
    if inicio:
        params["startyear"] = str(_require_ano(inicio))
    if fim:
        params["endyear"] = str(_require_ano(fim))
    url = f"https://api.bls.gov/publicAPI/v2/timeseries/data/{quote(serie)}"
    if params:
        url += "?" + urlencode(params)
    dados, erro = _fetch_json(url, "bls", ("api.bls.gov",))
    if erro is not None:
        return None, erro
    series = ((dados or {}).get("Results") or {}).get("series") or []
    valores: list[dict[str, Any]] = []
    if series:
        for ponto in series[0].get("data") or []:
            valores.append({
                "ano": ponto.get("year"), "periodo": ponto.get("period"),
                "periodo_nome": ponto.get("periodName"), "valor": _to_float(ponto.get("value")),
            })
    valores.sort(key=lambda v: (str(v.get("ano") or ""), str(v.get("periodo") or "")))
    return valores, None


def econint_bls_series(codigo_serie, inicio=None, fim=None):
    """Série do BLS (CPI, emprego, salários) por código."""
    codigo = _require_str(codigo_serie, "código da série")
    valores, erro = _bls_fetch(codigo, inicio, fim)
    if erro is not None:
        return erro
    return _ok("bls", serie=codigo, valores=valores or [])


def econint_bls_cpi(categoria=None, inicio=None, fim=None):
    """CPI (inflação ao consumidor) dos EUA por categoria."""
    mapa = {
        "todos": "CUUR0000SA0", "alimentacao": "CUUR0000SAF1",
        "energia": "CUUR0000SA0E", "moradia": "CUUR0000SAH1",
        "transporte": "CUUR0000SAT1", "saude": "CUUR0000SAM1",
    }
    codigo = mapa.get((categoria or "todos").strip().lower(), "CUUR0000SA0")
    valores, erro = _bls_fetch(codigo, inicio, fim)
    if erro is not None:
        return erro
    return _ok("bls", categoria=categoria or "todos", serie=codigo, valores=valores or [])


def econint_bls_unemployment(estado=None, inicio=None, fim=None):
    """Taxa de desemprego dos EUA (nacional/estadual)."""
    if estado:
        uf = _require_str(estado, "estado").upper()
        fips = _US_FIPS.get(uf, uf if uf.isdigit() else None)
        if fips is None:
            raise ValidationError(f"estado '{estado}' desconhecido (use sigla, ex.: CA, ou FIPS)")
        codigo = f"LASST{fips}0000000000003"
    else:
        codigo = "LNS14000000"
    valores, erro = _bls_fetch(codigo, inicio, fim)
    if erro is not None:
        return erro
    return _ok("bls", estado=estado, serie=codigo, valores=valores or [])


def econint_census_acs(variavel, regiao, ano=2023):
    """Indicadores da American Community Survey (renda, pobreza) por região."""
    var = _require_str(variavel, "variável")
    reg = _require_str(regiao, "região")
    ano_int = _require_ano(ano)
    url = f"https://api.census.gov/data/{ano_int}/acs/acs5?" + urlencode({"get": f"NAME,{var}", "for": reg})
    dados, erro = _fetch_json(url, "census", ("api.census.gov",))
    if erro is not None:
        return erro
    valores: list[dict[str, Any]] = []
    if isinstance(dados, list) and len(dados) > 1:
        cabecalho = dados[0]
        for linha in dados[1:]:
            registro = dict(zip(cabecalho, linha))
            valores.append({
                "nome": registro.get("NAME"), "variavel": var,
                "valor": _to_float(registro.get(var)), "regiao": reg,
            })
    return _ok("census", variavel=var, regiao=reg, ano=ano_int, valores=valores)


def econint_owid_indicator(slug, pais=None):
    """Série longa do Our World in Data (economia, energia, desenvolvimento)."""
    slug_txt = _require_str(slug, "slug")
    url = f"https://ourworldindata.org/grapher/{quote(slug_txt)}.csv"
    texto, erro = _fetch_text(url, "owid", ("ourworldindata.org",), max_bytes=8 * 1024 * 1024)
    if erro is not None:
        return erro
    assert texto is not None
    linhas = _csv_rows(texto)
    serie: list[dict[str, Any]] = []
    for linha in linhas:
        entidade = _pick(linha, "entity")
        if pais and _norm(pais) not in _norm(entidade):
            continue
        ano_txt = _pick(linha, "year")
        valor = None
        for chave, val in linha.items():
            if chave not in ("entity", "code", "year"):
                valor = _to_float(val)
                break
        serie.append({"entidade": entidade, "ano": ano_txt, "valor": valor})
    serie.sort(key=lambda s: (str(s.get("entidade") or ""), str(s.get("ano") or "")))
    return _ok("owid", slug=slug_txt, serie=serie)


# ---------------------------------------------------------------------------
# Comércio internacional
# ---------------------------------------------------------------------------

# As funções da OMC (econint_wto_indicator / econint_wto_services_trade)
# NÃO foram implementadas: a API Timeseries da OMC exige chave gratuita
# obrigatória (registro no portal do desenvolvedor), o que o briefing desta
# fase proíbe. Os dados podem ser consultados no portal stats.wto.org.

def _comtrade_get(params):
    """GET no preview público do UN Comtrade (sem chave; 500 registros)."""
    url = "https://comtradeapi.un.org/public/v1/preview/C/A/HS?" + urlencode(params)
    dados, erro = _fetch_json(url, "comtrade", ("comtradeapi.un.org",))
    if erro is not None:
        return None, erro
    if isinstance(dados, dict):
        return dados.get("data") or [], None
    return None, _fail("comtrade", "Comtrade devolveu resposta inesperada")


def econint_comtrade_flow(reporter, parceiro, produto, ano, fluxo="M"):
    """Fluxo de comércio (exp./imp.) entre dois países por produto e período."""
    rep = _m49(reporter)
    par = _m49(parceiro)
    ano_int = _require_ano(ano)
    fluxo_txt = _require_str(fluxo, "fluxo").upper()
    if fluxo_txt not in ("M", "X"):
        raise ValidationError("fluxo inválido: use 'M' (importação) ou 'X' (exportação)")
    cmd = str(produto).strip().upper() or "TOTAL"
    dados, erro = _comtrade_get({
        "reporterCode": rep, "partnerCode": par, "cmdCode": cmd,
        "flowCode": fluxo_txt, "period": ano_int, "max": 100,
    })
    if erro is not None:
        return erro
    registros = [
        {"reporter": r.get("reporterDesc"), "parceiro": r.get("partnerDesc"),
         "produto": r.get("cmdDesc"), "ano": r.get("period"), "fluxo": r.get("flowDesc"),
         "valor_usd": _to_float(r.get("primaryValue")), "peso_kg": _to_float(r.get("netWgt"))}
        for r in dados or [] if isinstance(r, dict)
    ]
    return _ok("comtrade", reporter=rep, parceiro=par, produto=cmd, ano=ano_int, registros=registros)


def econint_comtrade_partner_share(reporter, ano, direcao="M"):
    """Participação de cada parceiro no comércio de um país."""
    rep = _m49(reporter)
    ano_int = _require_ano(ano)
    fluxo_txt = "M" if str(direcao).strip().upper().startswith("I") or str(direcao).strip().upper() == "M" else "X"
    dados, erro = _comtrade_get({
        "reporterCode": rep, "partnerCode": 0, "cmdCode": "TOTAL",
        "flowCode": fluxo_txt, "period": ano_int, "max": 250,
    })
    if erro is not None:
        return erro
    agregado: dict[str, float] = {}
    for r in dados or []:
        if not isinstance(r, dict):
            continue
        nome = str(r.get("partnerDesc") or "")
        valor = _to_float(r.get("primaryValue")) or 0.0
        if nome and nome.lower() != "world":
            agregado[nome] = agregado.get(nome, 0.0) + valor
    total = sum(agregado.values())
    parceiros = [
        {"parceiro": k, "valor_usd": round(v, 2), "participacao": round(v / total, 4) if total else 0.0}
        for k, v in sorted(agregado.items(), key=lambda i: -i[1])
    ]
    return _ok("comtrade", reporter=rep, ano=ano_int, parceiros=parceiros, total_usd=round(total, 2))


def econint_comtrade_top_products(reporter, ano, direcao="M"):
    """Principais produtos comercializados por um país."""
    rep = _m49(reporter)
    ano_int = _require_ano(ano)
    fluxo_txt = "M" if str(direcao).strip().upper().startswith("I") or str(direcao).strip().upper() == "M" else "X"
    dados, erro = _comtrade_get({
        "reporterCode": rep, "partnerCode": 0, "cmdCode": "AG2",
        "flowCode": fluxo_txt, "period": ano_int, "max": 250,
    })
    if erro is not None:
        return erro
    agregado: dict[str, float] = {}
    for r in dados or []:
        if not isinstance(r, dict):
            continue
        nome = str(r.get("cmdDesc") or "")
        valor = _to_float(r.get("primaryValue")) or 0.0
        if nome:
            agregado[nome] = agregado.get(nome, 0.0) + valor
    produtos = [
        {"produto": k, "valor_usd": round(v, 2)}
        for k, v in sorted(agregado.items(), key=lambda i: -i[1])
    ]
    return _ok("comtrade", reporter=rep, ano=ano_int, produtos=produtos)


def econint_comtrade_balance(reporter, parceiro=None, ano=None):
    """Balança comercial bilateral ou total de um país."""
    rep = _m49(reporter)
    ano_int = _require_ano(ano) if ano is not None else date.today().year - 1
    par = _m49(parceiro) if parceiro else 0
    exp, erro = _comtrade_get({
        "reporterCode": rep, "partnerCode": par, "cmdCode": "TOTAL",
        "flowCode": "X", "period": ano_int, "max": 100,
    })
    if erro is not None:
        return erro
    imp, erro2 = _comtrade_get({
        "reporterCode": rep, "partnerCode": par, "cmdCode": "TOTAL",
        "flowCode": "M", "period": ano_int, "max": 100,
    })
    if erro2 is not None:
        return erro2
    total_exp = sum(_to_float(r.get("primaryValue")) or 0.0 for r in exp or [] if isinstance(r, dict))
    total_imp = sum(_to_float(r.get("primaryValue")) or 0.0 for r in imp or [] if isinstance(r, dict))
    return _ok(
        "comtrade", reporter=rep, parceiro=par, ano=ano_int,
        exportacoes=round(total_exp, 2), importacoes=round(total_imp, 2),
        saldo=round(total_exp - total_imp, 2),
    )


def econint_comtrade_availability(reporter):
    """Disponibilidade de dados de comércio por país/período."""
    rep = _m49(reporter)
    anos: list[int] = []
    for ano in range(date.today().year - 6, date.today().year + 1):
        dados, erro = _comtrade_get({
            "reporterCode": rep, "partnerCode": 0, "cmdCode": "TOTAL",
            "flowCode": "M", "period": ano, "max": 1,
        })
        if erro is None and dados:
            anos.append(ano)
    return _ok("comtrade", reporter=rep, anos_disponiveis=anos)


def _oec_data(cubo, drilldowns, medidas, filtros=None, limite=100):
    """Consulta o Tesseract do OEC (sem chave p/ dados históricos)."""
    params = {
        "cube": cubo, "drilldowns": ",".join(drilldowns),
        "measures": ",".join(medidas), "locale": "en", "limit": limite,
    }
    for chave, valor in (filtros or {}).items():
        params[str(chave)] = str(valor)
    token = os.environ.get("OEC_TOKEN")
    if token:
        params["token"] = token
    url = "https://api.oec.world/tesseract/data.jsonrecords?" + urlencode(params)
    dados, erro = _fetch_json(url, "oec", ("api.oec.world",))
    if erro is not None:
        return None, erro
    if isinstance(dados, dict):
        return dados.get("data") or [], None
    return None, _fail("oec", "OEC devolveu resposta inesperada")


def econint_oec_bilateral_trade(exportador, importador, ano):
    """Comércio bilateral por produto (base BACI/Comtrade, via OEC)."""
    exp = _require_iso3(exportador)
    imp = _require_iso3(importador)
    ano_int = _require_ano(ano)
    dados, erro = _oec_data(
        "trade_i_baci_a_92", ["HS6"], ["Trade Value"],
        filtros={"Exporter Country": exp, "Importer Country": imp, "Year": ano_int},
    )
    if erro is not None:
        return erro
    produtos = [
        {"produto": r.get("HS6"), "valor_usd": _to_float(r.get("Trade Value"))}
        for r in dados or [] if isinstance(r, dict)
    ]
    produtos.sort(key=lambda p: -(p["valor_usd"] or 0))
    return _ok("oec", exportador=exp, importador=imp, ano=ano_int, produtos=produtos)


def econint_oec_country_profile(pais, ano):
    """Perfil comercial de um país (exportações, importações, parceiros)."""
    pais_txt = _require_iso3(pais)
    ano_int = _require_ano(ano)
    exp, erro = _oec_data(
        "trade_i_baci_a_92", ["Importer Country"], ["Trade Value"],
        filtros={"Exporter Country": pais_txt, "Year": ano_int},
    )
    if erro is not None:
        return erro
    imp, erro2 = _oec_data(
        "trade_i_baci_a_92", ["Exporter Country"], ["Trade Value"],
        filtros={"Importer Country": pais_txt, "Year": ano_int},
    )
    if erro2 is not None:
        return erro2
    def _top(dados, chave):
        agregado: dict[str, float] = {}
        for r in dados or []:
            nome = str(r.get(chave) or "")
            agregado[nome] = agregado.get(nome, 0.0) + (_to_float(r.get("Trade Value")) or 0.0)
        return [{"parceiro": k, "valor_usd": round(v, 2)} for k, v in sorted(agregado.items(), key=lambda i: -i[1])[:10]]
    top_destinos = _top(exp, "Importer Country")
    top_origens = _top(imp, "Exporter Country")
    total_exp = sum(p["valor_usd"] for p in top_destinos)
    total_imp = sum(p["valor_usd"] for p in top_origens)
    return _ok(
        "oec", pais=pais_txt, ano=ano_int, exportacoes_total=round(total_exp, 2),
        importacoes_total=round(total_imp, 2), top_destinos=top_destinos, top_origens=top_origens,
    )


def econint_oec_complexity(pais_ou_produto, tipo="eci"):
    """Índices de complexidade econômica (ECI do país, PCI do produto, RCA)."""
    alvo = _require_str(pais_ou_produto, "país ou produto")
    tipo_txt = _require_str(tipo, "tipo").lower()
    cubos = {"eci": "complexity_i_eci_a", "pci": "complexity_i_pci_a", "rca": "complexity_i_rca_a"}
    cubo = cubos.get(tipo_txt)
    if cubo is None:
        raise ValidationError("tipo inválido: use 'eci', 'pci' ou 'rca'")
    filtros: dict[str, str] = {}
    if tipo_txt in ("eci", "rca"):
        filtros["Country"] = alvo.upper()
    else:
        filtros["HS6"] = alvo
    dados, erro = _oec_data(cubo, ["Year"], ["ECI"] if tipo_txt == "eci" else (["PCI"] if tipo_txt == "pci" else ["RCA"]))
    if erro is not None:
        return erro
    serie = [
        {"ano": r.get("Year"), "valor": _to_float(r.get("ECI") or r.get("PCI") or r.get("RCA"))}
        for r in dados or [] if isinstance(r, dict)
    ]
    serie.sort(key=lambda s: str(s.get("ano") or ""))
    return _ok("oec", alvo=alvo, tipo=tipo_txt, serie=serie)


def econint_oec_tariffs(pais, produto=None):
    """Tarifas por produto/país no cubo WITS do OEC."""
    pais_txt = _require_iso3(pais)
    filtros: dict[str, str] = {"Country": pais_txt}
    if produto:
        filtros["HS6"] = str(produto).strip()
    dados, erro = _oec_data(
        "tariffs_i_wits_a", ["HS6", "Year"], ["Tariff Value"], filtros=filtros,
    )
    if erro is not None:
        return erro
    tarifas = [
        {"produto": r.get("HS6"), "ano": r.get("Year"), "tarifa": _to_float(r.get("Tariff Value"))}
        for r in dados or [] if isinstance(r, dict)
    ]
    return _ok("oec", pais=pais_txt, produto=produto, tarifas=tarifas)


def _unctad_headers():
    """Cabeçalhos opcionais da UNCTAD (chave gratuita via env, nunca fixa)."""
    client_id = os.environ.get("UNCTAD_CLIENT_ID")
    api_key = os.environ.get("UNCTAD_API_KEY")
    headers: dict[str, str] = {"Accept": "application/json"}
    if client_id:
        headers["ClientId"] = client_id
    if api_key:
        headers["ClientSecret"] = api_key
    return headers


def _unctad_facts(dataset, filtros_odata=None, limite=100):
    """Observações de um dataset UNCTAD via datamart OData (sem chave p/ metadados)."""
    params = {"$format": "json", "$top": limite}
    if filtros_odata:
        params["$filter"] = filtros_odata
    url = f"https://unctadstat-api.unctad.org/datamart-api/{quote(dataset, safe='.')}/cur/Facts?" + urlencode(params)
    dados, erro = _fetch_json(url, "unctad", ("unctadstat-api.unctad.org",), headers=_unctad_headers())
    if erro is not None:
        return None, erro
    if isinstance(dados, dict):
        return dados.get("value") or [], None
    return None, _fail("unctad", "UNCTADstat devolveu resposta inesperada")


def econint_unctad_indicator(indicador, pais, dataset="US.TradeMerchTotal"):
    """Indicador da UNCTAD (comércio, economia digital, transporte)."""
    ind = _require_str(indicador, "indicador")
    pais_txt = _require_iso3(pais)
    filtro = f"Economy eq '{pais_txt}'"
    dados, erro = _unctad_facts(dataset, filtros_odata=filtro)
    if erro is not None:
        return erro
    serie = [
        {"pais": r.get("Economy"), "ano": r.get("Year"),
         "valor": _to_float(r.get(ind) or r.get("Value") or r.get("FactValue"))}
        for r in dados or [] if isinstance(r, dict)
    ]
    serie.sort(key=lambda s: str(s.get("ano") or ""))
    return _ok("unctad", indicador=ind, pais=pais_txt, dataset=dataset, serie=serie)


def econint_unctad_fdi(pais, ano=None, dataset="US.FdiFlows"):
    """Investimento estrangeiro direto (entrada/saída/estoque) por país."""
    pais_txt = _require_iso3(pais)
    filtro = f"Economy eq '{pais_txt}'"
    if ano is not None:
        filtro += f" and Year eq {_require_ano(ano)}"
    dados, erro = _unctad_facts(dataset, filtros_odata=filtro)
    if erro is not None:
        return erro
    serie = [
        {"pais": r.get("Economy"), "ano": r.get("Year"), "fluxo": r.get("Flow"),
         "valor_usd": _to_float(r.get("Value") or r.get("FactValue"))}
        for r in dados or [] if isinstance(r, dict)
    ]
    serie.sort(key=lambda s: str(s.get("ano") or ""))
    return _ok("unctad", pais=pais_txt, dataset=dataset, serie=serie)


def econint_unctad_trade(pais, ano=None, dataset="US.TradeMerchTotal"):
    """Comércio de mercadorias e serviços por país (UNCTAD)."""
    pais_txt = _require_iso3(pais)
    filtro = f"Economy eq '{pais_txt}'"
    if ano is not None:
        filtro += f" and Year eq {_require_ano(ano)}"
    dados, erro = _unctad_facts(dataset, filtros_odata=filtro)
    if erro is not None:
        return erro
    exp = imp = 0.0
    anos: set[str] = set()
    for r in dados or []:
        if not isinstance(r, dict):
            continue
        fluxo = str(r.get("Flow") or "").lower()
        valor = _to_float(r.get("Value") or r.get("FactValue")) or 0.0
        if "export" in fluxo:
            exp += valor
        elif "import" in fluxo:
            imp += valor
        if r.get("Year"):
            anos.add(str(r["Year"]))
    return _ok(
        "unctad", pais=pais_txt, anos=sorted(anos),
        exportacoes=round(exp, 2), importacoes=round(imp, 2), saldo=round(exp - imp, 2),
    )


def econint_cepii_baci_flow(exportador, importador, produto, ano, arquivo=None, dados=None):
    """Fluxo bilateral reconciliado (arquivo BACI baixado, local)."""
    exp = _require_iso3(exportador)
    imp = _require_iso3(importador)
    ano_int = _require_ano(ano)
    if dados is None and arquivo is not None and str(arquivo).lower().endswith(".zip"):
        try:
            linhas = _csv_rows_from_zip(Path(arquivo).read_bytes())
        except OSError as exc:
            return _fail("cepii_baci", f"não foi possível ler o arquivo local: {exc}")
        registros: list[dict[str, Any]] = []
        for linha in linhas:
            if _pick(linha, "i", "exporter", "exportador") not in (exp, str(_M49.get(exp, ""))):
                continue
            if _pick(linha, "j", "importer", "importador") not in (imp, str(_M49.get(imp, ""))):
                continue
            if str(ano_int) not in _pick(linha, "t", "year", "ano"):
                continue
            if produto and str(produto) not in _pick(linha, "k", "product", "produto", "hs6"):
                continue
            registros.append({
                "exportador": exp, "importador": imp, "produto": _pick(linha, "k", "product", "hs6"),
                "ano": ano_int, "valor_usd": _pick_num(linha, "v", "value", "valor"),
                "quantidade": _pick_num(linha, "q", "quantity", "quantidade"),
            })
        return _ok("cepii_baci", exportador=exp, importador=imp, ano=ano_int, registros=registros)
    texto, erro = _local_or_none(dados, arquivo, "cepii_baci")
    if erro is not None:
        return erro
    if texto is None:
        return _fail(
            "cepii_baci",
            "O BACI é distribuído como download em massa (CEPII): baixe o CSV do "
            "ano e passe como arquivo= ou dados=",
        )
    linhas = _csv_rows(texto)
    registros: list[dict[str, Any]] = []
    for linha in linhas:
        if _pick(linha, "i", "exporter", "exportador") not in (exp, str(_M49.get(exp, ""))):
            continue
        if _pick(linha, "j", "importer", "importador") not in (imp, str(_M49.get(imp, ""))):
            continue
        if str(ano_int) not in _pick(linha, "t", "year", "ano"):
            continue
        if produto and str(produto) not in _pick(linha, "k", "product", "produto", "hs6"):
            continue
        registros.append({
            "exportador": exp, "importador": imp, "produto": _pick(linha, "k", "product", "hs6"),
            "ano": ano_int, "valor_usd": _pick_num(linha, "v", "value", "valor"),
            "quantidade": _pick_num(linha, "q", "quantity", "quantidade"),
        })
    return _ok("cepii_baci", exportador=exp, importador=imp, ano=ano_int, registros=registros)


# ---------------------------------------------------------------------------
# Brasil — IBGE, IPEA, FGV, MTE
# ---------------------------------------------------------------------------

def _sidra_get(tabela, variavel=None, periodo=None, nivel="n1"):
    """GET na API SIDRA; devolve a lista de valores ou erro."""
    tabela_txt = str(tabela).strip()
    if not tabela_txt.isdigit():
        raise ValidationError("tabela SIDRA inválida: esperado número")
    partes = [f"t/{tabela_txt}", f"{nivel}/all"]
    if variavel:
        partes.append(f"v/{variavel}")
    if periodo:
        partes.append(f"p/{periodo}")
    url = "https://apisidra.ibge.gov.br/values/" + "/".join(partes)
    dados, erro = _fetch_json(url, "sidra", ("apisidra.ibge.gov.br",))
    if erro is not None:
        return None, erro
    if not isinstance(dados, list):
        return None, _fail("sidra", "SIDRA devolveu resposta inesperada")
    return dados, None


def econint_sidra_table(tabela, nivel="n1", variavel=None, periodo=None):
    """Valores de uma tabela SIDRA (território, variável, período)."""
    dados, erro = _sidra_get(tabela, variavel=variavel, periodo=periodo, nivel=nivel or "n1")
    if erro is not None:
        return erro
    valores = []
    for item in dados or []:
        if not isinstance(item, dict) or "V" not in item:
            continue
        valores.append({
            "territorio": item.get("D1N") or item.get("D2N"),
            "variavel": item.get("VN"),
            "periodo": item.get("D3N") or item.get("D2N"),
            "valor": _to_float(item.get("V")),
            "unidade": item.get("MN"),
        })
    return _ok("sidra", tabela=str(tabela), valores=valores)


def econint_sidra_metadata(tabela):
    """Metadados de uma tabela SIDRA (variáveis, classificações, períodos)."""
    tabela_txt = str(tabela).strip()
    if not tabela_txt.isdigit():
        raise ValidationError("tabela SIDRA inválida: esperado número")
    url = f"https://apisidra.ibge.gov.br/values/t/{tabela_txt}"
    dados, erro = _fetch_json(url, "sidra", ("apisidra.ibge.gov.br",))
    if erro is not None:
        return erro
    if isinstance(dados, dict):
        return _ok(
            "sidra", tabela=tabela_txt, nome=dados.get("nome"),
            variaveis=[v.get("nome") for v in dados.get("variaveis") or []],
            periodos=dados.get("periodos"),
        )
    return _ok("sidra", tabela=tabela_txt, metadados=dados)


def econint_sidra_ipca(inicio=None, fim=None):
    """IPCA mensal (tabela 1737) por período."""
    periodo = None
    if inicio or fim:
        periodo = f"{inicio or ''}-{fim or ''}"
    dados, erro = _sidra_get("1737", variavel="63", periodo=periodo)
    if erro is not None:
        return erro
    valores = [
        {"periodo": item.get("D3N"), "valor": _to_float(item.get("V"))}
        for item in dados or [] if isinstance(item, dict) and "V" in item
    ]
    return _ok("sidra", tabela="1737", indicador="IPCA", valores=valores)


def econint_sidra_pnad_unemployment(nivel="n1", periodo=None):
    """Taxa de desocupação da PNAD Contínua (tabela 4099)."""
    dados, erro = _sidra_get("4099", variavel="4099", periodo=periodo, nivel=nivel or "n1")
    if erro is not None:
        return erro
    valores = [
        {"territorio": item.get("D1N"), "periodo": item.get("D3N"), "valor": _to_float(item.get("V"))}
        for item in dados or [] if isinstance(item, dict) and "V" in item
    ]
    return _ok("sidra", tabela="4099", indicador="taxa de desocupação", valores=valores)


def econint_sidra_pib_municipio(municipio=None, ano=None):
    """PIB municipal (tabela 5938) por município/ano."""
    periodo = str(ano) if ano is not None else None
    dados, erro = _sidra_get("5938", variavel="37", periodo=periodo, nivel="n6")
    if erro is not None:
        return erro
    valores = []
    for item in dados or []:
        if not isinstance(item, dict) or "V" not in item:
            continue
        nome_mun = str(item.get("D1N") or "")
        if municipio and _norm(municipio) not in _norm(nome_mun):
            continue
        valores.append({"municipio": nome_mun, "ano": item.get("D3N"), "valor": _to_float(item.get("V"))})
    return _ok("sidra", tabela="5938", indicador="PIB municipal", valores=valores)


def _ipeadata_get(caminho, params=None):
    """GET no OData do IPEADATA."""
    url = f"https://ipeadata.gov.br/api/odata4/{caminho}"
    if params:
        url += "?" + urlencode(params)
    dados, erro = _fetch_json(url, "ipeadata", ("ipeadata.gov.br",))
    if erro is not None:
        return None, erro
    if isinstance(dados, dict):
        return dados.get("value") or [], None
    return None, _fail("ipeadata", "IPEADATA devolveu resposta inesperada")


def econint_ipeadata_serie(codigo, inicio=None, fim=None):
    """Valores de uma série do IPEADATA por código (SERCODIGO)."""
    codigo_txt = _require_str(codigo, "código da série")
    params = {"$format": "json", "$top": 1000, "$orderby": "DATA"}
    filtros = []
    if inicio:
        filtros.append(f"DATA ge {inicio}")
    if fim:
        filtros.append(f"DATA le {fim}")
    if filtros:
        params["$filter"] = " and ".join(filtros)
    valores, erro = _ipeadata_get(f"ValoresSerie(SERCODIGO='{codigo_txt}')", params)
    if erro is not None:
        return erro
    serie = [
        {"data": item.get("DATA"), "valor": _to_float(item.get("VALVALOR"))}
        for item in valores or [] if isinstance(item, dict)
    ]
    return _ok("ipeadata", codigo=codigo_txt, serie=serie)


def econint_ipeadata_search(termo):
    """Busca séries do IPEADATA por nome/prefixo."""
    termo_txt = _require_str(termo, "termo")
    params = {
        "$format": "json", "$top": 20,
        "$filter": f"contains(SERNOME,'{termo_txt}')",
        "$select": "SERCODIGO,SERNOME",
    }
    valores, erro = _ipeadata_get("Series", params)
    if erro is not None:
        return erro
    series = [
        {"codigo": item.get("SERCODIGO"), "nome": item.get("SERNOME")}
        for item in valores or [] if isinstance(item, dict)
    ]
    return _ok("ipeadata", termo=termo_txt, series=series)


def econint_ipeadata_ultimo_valor(codigo):
    """Último valor de uma série do IPEADATA."""
    codigo_txt = _require_str(codigo, "código da série")
    params = {"$format": "json", "$top": 1, "$orderby": "DATA desc"}
    valores, erro = _ipeadata_get(f"ValoresSerie(SERCODIGO='{codigo_txt}')", params)
    if erro is not None:
        return erro
    if not valores:
        return _fail("ipeadata", f"sem valores para a série '{codigo_txt}'")
    item = valores[0]
    return _ok("ipeadata", codigo=codigo_txt, valor=_to_float(item.get("VALVALOR")), data=item.get("DATA"))


def econint_fgv_indicator(indicador, arquivo):
    """Indicador da FGV IBRE (IGP-M, IGP-DI, IPC) a partir de arquivo baixado do portal."""
    ind = _require_str(indicador, "indicador")
    texto, erro = _read_local(arquivo, "fgv")
    if erro is not None:
        return erro
    linhas = _csv_rows(texto or "")
    valores: list[dict[str, Any]] = []
    for linha in linhas:
        data_linha = ""
        valor = None
        for chave, val in linha.items():
            if "data" in chave or "per" in chave or "mes" in chave or "ano" in chave:
                data_linha = val
            if _norm(ind) in _norm(chave) or "valor" in chave or "indice" in chave:
                valor = _to_float(val)
        if data_linha and valor is not None:
            valores.append({"data": data_linha, "valor": valor})
    valores.sort(key=lambda v: str(v.get("data") or ""))
    return _ok("fgv", indicador=ind, valores=valores)


def econint_caged_saldo(uf=None, setor=None, periodo=None, arquivo=None):
    """Saldo de emprego formal (CAGED) por UF/setor/mês."""
    linhas: list[dict[str, str]] | None = None
    if arquivo is not None:
        texto, erro = _read_local(arquivo, "caged")
        if erro is not None:
            return erro
        linhas = _csv_rows(texto or "")
    else:
        linhas, erro = _ckan_csv_resource("dados.gov.br", "caged", "CAGED saldo emprego")
        if erro is not None:
            return erro
    assert linhas is not None
    valores: list[dict[str, Any]] = []
    for linha in linhas:
        uf_linha = _pick(linha, "uf", "estado").upper()
        setor_linha = _pick(linha, "setor", "grupamento", "seção")
        periodo_linha = _pick(linha, "competência", "competencia", "mês", "mes", "período")
        if uf and uf.strip().upper() != uf_linha:
            continue
        if setor and _norm(setor) not in _norm(setor_linha):
            continue
        if periodo and str(periodo) not in periodo_linha:
            continue
        valores.append({
            "uf": uf_linha, "setor": setor_linha, "periodo": periodo_linha,
            "saldo": _pick_num(linha, "saldo", "saldo emprego"),
            "admissoes": _pick_num(linha, "admissões", "admissoes"),
            "desligamentos": _pick_num(linha, "desligamentos"),
        })
    return _ok("caged", valores=valores)


def econint_cepal_indicator(indicador, pais, arquivo=None, dados=None):
    """Indicador da CEPAL para país da América Latina/Caribe.

    A API pública da CEPALSTAT existe, mas o endereço exato do endpoint não
    foi confirmado; trabalhe com o JSON/CSV baixado do portal
    (statistics.cepal.org) em ``arquivo``/``dados``.
    """
    ind = _require_str(indicador, "indicador")
    pais_txt = _require_str(pais, "país")
    texto, erro = _local_or_none(dados, arquivo, "cepal")
    if erro is not None:
        return erro
    if texto is None:
        return _fail(
            "cepal",
            "Endpoint da API CEPALSTAT não confirmado: baixe o JSON/CSV do "
            "indicador no portal statistics.cepal.org e passe como arquivo= ou dados=",
        )
    texto = texto.strip()
    serie: list[dict[str, Any]] = []
    if texto.startswith("[") or texto.startswith("{"):
        try:
            dados_json = json.loads(texto)
        except json.JSONDecodeError as exc:
            return _fail("cepal", f"JSON local inválido: {exc}")
        itens = dados_json if isinstance(dados_json, list) else dados_json.get("data") or dados_json.get("value") or []
        for item in itens:
            if not isinstance(item, dict):
                continue
            pais_item = str(item.get("country") or item.get("pais") or item.get("Country") or "")
            if pais_txt and _norm(pais_txt) not in _norm(pais_item) and pais_txt.upper() not in str(item.get("country_code") or ""):
                continue
            serie.append({
                "pais": pais_item, "ano": item.get("year") or item.get("ano"),
                "valor": _to_float(item.get("value") or item.get("valor")),
            })
    else:
        for linha in _csv_rows(texto):
            pais_linha = _pick(linha, "country", "país", "pais")
            if pais_txt and _norm(pais_txt) not in _norm(pais_linha):
                continue
            serie.append({
                "pais": pais_linha, "ano": _pick(linha, "year", "ano"),
                "valor": _pick_num(linha, "value", "valor"),
            })
    serie.sort(key=lambda s: str(s.get("ano") or ""))
    return _ok("cepal", indicador=ind, pais=pais_txt, serie=serie)


# ---------------------------------------------------------------------------
# Trabalho global e gasto público
# ---------------------------------------------------------------------------

def econint_ilo_indicator(indicador, pais, dataset=None, chave=None):
    """Indicador da OIT (ILOSTAT) por país (SDMX; dataset ex.: DF_UNE_TOTL)."""
    ind = _require_str(indicador, "indicador")
    pais_txt = _require_iso3(pais)
    ds = dataset or "DF_UNE_TOTL"
    chave_txt = chave or f"{pais_txt}.A"
    url = f"https://sdmx.ilo.org/rest/data/ILO,{quote(ds, safe=',')},1.0/{quote(chave_txt, safe='.,')}?format=jsondata"
    dados, erro = _fetch_json(url, "ilo", ("sdmx.ilo.org",))
    if erro is not None:
        return erro
    return _ok("ilo", indicador=ind, pais=pais_txt, dataset=ds, serie=_sdmx_series(dados))


def econint_ilo_unemployment(pais, ano=None):
    """Taxa de desemprego da OIT por país/ano."""
    pais_txt = _require_iso3(pais)
    out = econint_ilo_indicator("UNE_TOTL", pais_txt, dataset="DF_UNE_TOTL")
    if not out.get("ok"):
        return out
    serie = out.get("serie") or []
    if ano is not None:
        serie = [s for s in serie if str(ano) in str(s.get("periodo") or "")]
    return _ok("ilo", pais=pais_txt, indicador="desemprego", serie=serie)


def econint_labor_productivity(pais, ano=None):
    """Produtividade do trabalho (PIB por trabalhador) por país."""
    pais_txt = _require_iso3(pais)
    out = econint_ilo_indicator("LP_GDP", pais_txt, dataset="DF_LP_GDP")
    if not out.get("ok"):
        return out
    serie = out.get("serie") or []
    if ano is not None:
        serie = [s for s in serie if str(ano) in str(s.get("periodo") or "")]
    return _ok("ilo", pais=pais_txt, indicador="produtividade do trabalho", serie=serie)


def econint_informality_rate(pais, ano=None):
    """Taxa de informalidade do emprego por país."""
    pais_txt = _require_iso3(pais)
    out = econint_ilo_indicator("IFL", pais_txt, dataset="DF_IFL_2IFL")
    if not out.get("ok"):
        return out
    serie = out.get("serie") or []
    if ano is not None:
        serie = [s for s in serie if str(ano) in str(s.get("periodo") or "")]
    return _ok("ilo", pais=pais_txt, indicador="informalidade", serie=serie)


def _usaspending_search(filtros, limite=20):
    """Busca awards no USAspending.gov (POST, sem chave)."""
    payload = {
        "filters": filtros,
        "fields": ["Award ID", "Recipient Name", "Award Amount", "Awarding Agency",
                   "Awarding Sub Agency", "Start Date", "End Date", "Description"],
        "page": 1, "limit": limite, "sort": "Award Amount", "order": "desc",
    }
    dados, erro = _post_json(
        "https://api.usaspending.gov/api/v2/search/spending_by_award/",
        "usaspending", ("api.usaspending.gov",), payload,
    )
    if erro is not None:
        return None, erro
    resultados = (dados or {}).get("results") or []
    awards = [
        {"id": r.get("Award ID"), "beneficiario": r.get("Recipient Name"),
         "valor": _to_float(r.get("Award Amount")), "agencia": r.get("Awarding Agency"),
         "subagencia": r.get("Awarding Sub Agency"), "inicio": r.get("Start Date"),
         "fim": r.get("End Date"), "descricao": r.get("Description")}
        for r in resultados if isinstance(r, dict)
    ]
    return awards, None


def econint_usaspending_recipient(nome):
    """Contratos/auxílios federais dos EUA recebidos por uma empresa/pessoa."""
    nome_txt = _require_str(nome, "nome")
    awards, erro = _usaspending_search({"recipient_search_text": [nome_txt]})
    if erro is not None:
        return erro
    return _ok("usaspending", nome=nome_txt, awards=awards or [])


def econint_usaspending_awards(agencia=None, palavra_chave=None, periodo=None):
    """Busca de awards federais por agência, período ou palavra-chave."""
    filtros: dict[str, Any] = {}
    if agencia:
        filtros["agencies"] = [{"type": "awarding", "tier": "toptier", "name": agencia}]
    if palavra_chave:
        filtros["keyword_search"] = [palavra_chave]
    if periodo:
        partes = str(periodo).split(":")
        if len(partes) == 2:
            filtros["time_period"] = [{"start_date": partes[0], "end_date": partes[1]}]
    awards, erro = _usaspending_search(filtros)
    if erro is not None:
        return erro
    return _ok("usaspending", awards=awards or [])


def econint_usaspending_agency_totals(agencia=None, ano=None):
    """Totais de gasto por agência federal dos EUA num ano fiscal."""
    filtros: dict[str, Any] = {}
    if agencia:
        filtros["agencies"] = [{"type": "awarding", "tier": "toptier", "name": agencia}]
    if ano is not None:
        ano_int = _require_ano(ano)
        filtros["time_period"] = [{"start_date": f"{ano_int - 1}-10-01", "end_date": f"{ano_int}-09-30"}]
    awards, erro = _usaspending_search(filtros, limite=100)
    if erro is not None:
        return erro
    total = sum(a.get("valor") or 0.0 for a in awards or [])
    return _ok(
        "usaspending", agencia=agencia, ano=ano, total=round(total, 2),
        n_awards=len(awards or []),
        aviso="total somado dos 100 maiores awards do filtro; use o portal para o total oficial",
    )


def _ted_search(consulta, limite=25):
    """POST na Search API v3 do TED (gratuita, sem chave)."""
    payload = {
        "query": consulta,
        "fields": ["publication-number", "publication-date", "notice-title",
                   "buyer-name", "winner-name", "classification-cpv",
                   "total-value", "buyer-country"],
        "limit": limite,
    }
    dados, erro = _post_json(
        "https://api.ted.europa.eu/v3/notices/search", "ted",
        ("api.ted.europa.eu",), payload,
    )
    if erro is not None:
        return None, erro
    notices = (dados or {}).get("notices") or []
    return [_ted_notice(n) for n in notices if isinstance(n, dict)], None


def econint_ted_awards(empresa_ou_comprador):
    """Contratos adjudicados na UE por empresa/comprador (TED)."""
    nome = _require_str(empresa_ou_comprador, "empresa ou comprador")
    seguro = nome.replace('"', " ")
    consulta = f'notice-type IN (cn-award) AND (winner-name~("{seguro}") OR buyer-name~("{seguro}"))'
    avisos, erro = _ted_search(consulta)
    if erro is not None:
        return erro
    return _ok("ted", consulta=nome, contratos=avisos or [])


def econint_ted_tenders_open(cpv=None, pais=None, comprador=None):
    """Licitações abertas na UE por CPV, país ou comprador."""
    partes = ["notice-type IN (cn-standard)", "publication-date>=today(-30)"]
    if cpv:
        partes.append(f"classification-cpv={str(cpv).strip()}*")
    if pais:
        partes.append(f"buyer-country IN ({_require_str(pais, 'país').upper()})")
    if comprador:
        partes.append(f'buyer-name~("{comprador.replace(chr(34), " ")}")')
    avisos, erro = _ted_search(" AND ".join(partes))
    if erro is not None:
        return erro
    return _ok("ted", avisos=avisos or [])


def econint_eu_fts_beneficiary(nome, arquivo=None, dados=None):
    """Financiamento direto da UE recebido por um beneficiário (FTS).

    O FTS publica os dados como download CSV/XML no portal; passe o arquivo
    baixado em ``arquivo``/``dados``.
    """
    nome_txt = _require_str(nome, "nome")
    texto, erro = _local_or_none(dados, arquivo, "eu_fts")
    if erro is not None:
        return erro
    if texto is None:
        return _fail(
            "eu_fts",
            "Baixe o export CSV/XML de beneficiários no portal "
            "ec.europa.eu/budget/financial-transparency-system e passe como arquivo= ou dados=",
        )
    linhas = _index_rows(texto)
    financiamentos: list[dict[str, Any]] = []
    for linha in linhas:
        beneficiario = _pick(linha, "beneficiary", "beneficiário", "beneficiario", "name")
        if beneficiario and _norm(nome_txt) in _norm(beneficiario):
            financiamentos.append({
                "beneficiario": beneficiario,
                "programa": _pick(linha, "programme", "programa", "program"),
                "valor": _pick_num(linha, "amount", "valor", "committed amount"),
                "ano": _pick(linha, "year", "ano", "budget year"),
                "registro": linha,
            })
    return _ok("eu_fts", nome=nome_txt, financiamentos=financiamentos)


def econint_eu_fts_program_totals(programa=None, ano=None, arquivo=None, dados=None):
    """Totais do FTS por programa e ano."""
    texto, erro = _local_or_none(dados, arquivo, "eu_fts")
    if erro is not None:
        return erro
    if texto is None:
        return _fail(
            "eu_fts",
            "Baixe o export CSV/XML do FTS no portal "
            "ec.europa.eu/budget/financial-transparency-system e passe como arquivo= ou dados=",
        )
    linhas = _index_rows(texto)
    totais: dict[str, float] = {}
    total = 0.0
    for linha in linhas:
        programa_linha = _pick(linha, "programme", "programa", "program")
        ano_linha = _pick(linha, "year", "ano", "budget year")
        if programa and _norm(programa) not in _norm(programa_linha):
            continue
        if ano is not None and str(ano) not in ano_linha:
            continue
        valor = _pick_num(linha, "amount", "valor", "committed amount") or 0.0
        chave = programa_linha or "sem programa"
        totais[chave] = totais.get(chave, 0.0) + valor
        total += valor
    return _ok(
        "eu_fts", programa=programa, ano=ano, total=round(total, 2),
        por_programa={k: round(v, 2) for k, v in sorted(totais.items(), key=lambda i: -i[1])},
    )


def _cordis_rows(framework=None, arquivo=None, dados=None):
    """Linhas do dump CSV aberto do CORDIS (ou arquivo local)."""
    if arquivo is not None:
        texto, erro = _read_local(arquivo, "cordis")
        if erro is not None:
            return None, erro
        return _csv_rows(texto or ""), None
    if dados is not None:
        return _csv_rows(dados), None
    framework_txt = (framework or "h2020").strip().lower()
    url = f"https://cordis.europa.eu/data/cordis-{framework_txt}projects.csv"
    texto, erro = _fetch_text(url, "cordis", ("cordis.europa.eu",), max_bytes=64 * 1024 * 1024)
    if erro is not None:
        return None, erro
    assert texto is not None
    return _csv_rows(texto), None


def econint_cordis_project(termo, framework=None, arquivo=None, dados=None):
    """Projeto de pesquisa da UE (CORDIS) por título/tema."""
    termo_txt = _require_str(termo, "termo")
    linhas, erro = _cordis_rows(framework=framework, arquivo=arquivo, dados=dados)
    if erro is not None:
        return erro
    projetos: list[dict[str, Any]] = []
    for linha in linhas or []:
        texto_linha = " ".join(linha.values())
        if _norm(termo_txt) not in _norm(texto_linha):
            continue
        projetos.append({
            "titulo": _pick(linha, "title", "project title", "acronym"),
            "sigla": _pick(linha, "acronym"),
            "coordenador": _pick(linha, "coordinator", "coordinator name"),
            "orcamento": _pick_num(linha, "totalcost", "total cost", "ec contribution"),
            "inicio": _pick(linha, "startdate", "start date"),
            "fim": _pick(linha, "enddate", "end date"),
            "registro": linha,
        })
    return _ok("cordis", termo=termo_txt, projetos=projetos)


def econint_cordis_participant(organizacao, framework=None, arquivo=None, dados=None):
    """Participações de uma organização em projetos CORDIS."""
    org = _require_str(organizacao, "organização")
    linhas, erro = _cordis_rows(framework=framework, arquivo=arquivo, dados=dados)
    if erro is not None:
        return erro
    participacoes: list[dict[str, Any]] = []
    for linha in linhas or []:
        texto_linha = " ".join(linha.values())
        if _norm(org) not in _norm(texto_linha):
            continue
        participacoes.append({
            "projeto": _pick(linha, "title", "project title", "acronym"),
            "organizacao": org,
            "papel": _pick(linha, "role", "activity type"),
            "orcamento": _pick_num(linha, "totalcost", "total cost", "ec contribution"),
            "registro": linha,
        })
    return _ok("cordis", organizacao=org, participacoes=participacoes)


# ---------------------------------------------------------------------------
# Índices de risco, corrupção e desenvolvimento
# ---------------------------------------------------------------------------

def econint_unodc_indicator(indicador, pais, arquivo=None, dados=None):
    """Indicador do UNODC (homicídios, corrupção, drogas) por país.

    Trabalha com o CSV/JSON baixado do portal dataunodc.un.org.
    """
    ind = _require_str(indicador, "indicador")
    pais_txt = _require_str(pais, "país")
    texto, erro = _local_or_none(dados, arquivo, "unodc")
    if erro is not None:
        return erro
    if texto is None:
        return _fail(
            "unodc",
            "Baixe o CSV/JSON do indicador no portal dataunodc.un.org e passe como arquivo= ou dados=",
        )
    serie: list[dict[str, Any]] = []
    for linha in _index_rows(texto):
        pais_linha = _pick(linha, "country", "país", "pais")
        if _norm(pais_txt) not in _norm(pais_linha):
            continue
        valor = None
        for chave, val in linha.items():
            if _norm(ind) in _norm(chave):
                valor = _to_float(val)
                break
        if valor is None:
            valor = _pick_num(linha, "value", "valor")
        serie.append({"pais": pais_linha, "ano": _pick(linha, "year", "ano"), "valor": valor})
    serie.sort(key=lambda s: str(s.get("ano") or ""))
    return _ok("unodc", indicador=ind, pais=pais_txt, serie=serie)


def _ti_busca(texto, pais, ano):
    achado = _index_lookup(texto, pais, dicas_score=("score", "cpi score"), dicas_rank=("rank",))
    if not achado["encontrado"]:
        return achado
    linha = achado["linha"] or {}
    score = achado["score"]
    if ano is not None:
        for chave, valor in linha.items():
            if str(ano) in chave and ("score" in chave or "cpi" in chave):
                score = _to_float(valor)
                break
    achado["score"] = score
    achado["ano"] = str(ano) if ano is not None else achado["ano"]
    return achado


def econint_ti_cpi_country(pais, ano=None, arquivo=None, dados=None):
    """Pontuação e posição de um país no CPI da Transparência Internacional."""
    return _index_country(_ti_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="transparency_cpi")


def econint_ti_cpi_compare(paises, ano=None, arquivo=None, dados=None):
    """Compara CPI entre países num ano."""
    if not paises or len(paises) < 2:
        raise ValidationError("informe ao menos dois países")
    tabela: list[dict[str, Any]] = []
    for pais in paises:
        out = econint_ti_cpi_country(pais, ano=ano, arquivo=arquivo, dados=dados)
        if not out.get("ok"):
            return out
        tabela.append({"pais": pais, "score": out.get("score"), "rank": out.get("rank"), "ano": out.get("ano")})
    return _ok("transparency_cpi", ano=ano, tabela=tabela)


def econint_basel_aml_score(pais, ano=None, arquivo=None, dados=None):
    """Pontuação de risco AML de um país no Basel AML Index."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt,
            dicas_score=("score", "overall score", "risk score"),
            dicas_rank=("rank",),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            subscores = {k: v for k, v in linha.items() if "domain" in k or "sub" in k}
            achado["subscores"] = subscores
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="basel_aml")


def econint_basel_aml_compare(paises, ano=None, arquivo=None, dados=None):
    """Compara Basel AML Index entre países."""
    if not paises or len(paises) < 2:
        raise ValidationError("informe ao menos dois países")
    tabela: list[dict[str, Any]] = []
    for pais in paises:
        out = econint_basel_aml_score(pais, ano=ano, arquivo=arquivo, dados=dados)
        if not out.get("ok"):
            return out
        tabela.append({"pais": pais, "score": out.get("score"), "rank": out.get("rank"), "ano": out.get("ano")})
    return _ok("basel_aml", ano=ano, tabela=tabela)


def econint_undp_hdi(pais, ano=None, arquivo=None, dados=None):
    """IDH de um país e componentes (saúde, educação, renda)."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt, dicas_score=("hdi", "human development index"),
            dicas_rank=("rank", "hdi rank"),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            achado["componentes"] = {
                "saude": _pick_num(linha, "life expectancy", "expectativa de vida"),
                "educacao": _pick_num(linha, "mean years of schooling", "escolaridade"),
                "renda": _pick_num(linha, "gni per capita", "renda"),
            }
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="undp_hdi")


def econint_undp_hdi_compare(paises, ano=None, arquivo=None, dados=None):
    """Compara IDH entre países."""
    if not paises or len(paises) < 2:
        raise ValidationError("informe ao menos dois países")
    tabela: list[dict[str, Any]] = []
    for pais in paises:
        out = econint_undp_hdi(pais, ano=ano, arquivo=arquivo, dados=dados)
        if not out.get("ok"):
            return out
        tabela.append({"pais": pais, "score": out.get("score"), "rank": out.get("rank"), "ano": out.get("ano")})
    return _ok("undp_hdi", ano=ano, tabela=tabela)


def econint_kof_globalisation(pais, ano=None, arquivo=None, dados=None):
    """Índice de globalização KOF de um país."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt,
            dicas_score=("kof", "globalisation", "globalization"),
            dicas_rank=("rank",),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            achado["dimensoes"] = {
                "economica": _pick_num(linha, "economic"),
                "social": _pick_num(linha, "social"),
                "politica": _pick_num(linha, "political"),
            }
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="kof")


def econint_heritage_freedom(pais, ano=None, arquivo=None, dados=None):
    """Liberdade econômica (Heritage) de um país."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt,
            dicas_score=("overall score", "score", "economic freedom"),
            dicas_rank=("rank", "world rank"),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            achado["pilares"] = {
                "estado_de_direito": _pick_num(linha, "rule of law"),
                "tamanho_governo": _pick_num(linha, "government size"),
                "eficiencia_regulatoria": _pick_num(linha, "regulatory efficiency"),
                "mercados_abertos": _pick_num(linha, "open markets"),
            }
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="heritage")


def econint_fraser_freedom(pais, ano=None, arquivo=None, dados=None):
    """Liberdade econômica (Fraser) de um país."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt,
            dicas_score=("summary", "score", "economic freedom"),
            dicas_rank=("rank",),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            achado["areas"] = {
                "tamanho_governo": _pick_num(linha, "size of government"),
                "sistema_juridico": _pick_num(linha, "legal system"),
                "moeda": _pick_num(linha, "sound money"),
                "comercio": _pick_num(linha, "freedom to trade"),
                "regulacao": _pick_num(linha, "regulation"),
            }
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="fraser")


def econint_wipo_gii(pais, ano=None, arquivo=None, dados=None):
    """Posição e pontuação de um país no Global Innovation Index."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt, dicas_score=("gii", "score"), dicas_rank=("rank", "gii rank"),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            achado["pilares"] = {
                "insumos": _pick_num(linha, "innovation input"),
                "produtos": _pick_num(linha, "innovation output"),
            }
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="wipo_gii")


def econint_faostat_price(produto, pais=None, ano=None, dominio="PP", elemento="231"):
    """Preços de produtos agrícolas (FAOSTAT) por país/produto."""
    produto_txt = _require_str(produto, "produto")
    params = {"format": "json"}
    if pais:
        params["area"] = str(pais).strip()
    if produto_txt.isdigit():
        params["item"] = produto_txt
    else:
        return _fail(
            "faostat",
            "informe o código numérico do item FAOSTAT (ex.: 56 = milho); "
            "consulte a lista de itens em fenixservices.fao.org/faostat",
        )
    params["element"] = str(elemento)
    if ano is not None:
        params["year"] = str(_require_ano(ano))
    url = f"https://fenixservices.fao.org/faostat/api/v1/en/data/{quote(dominio)}?" + urlencode(params)
    dados, erro = _fetch_json(url, "faostat", ("fenixservices.fao.org",))
    if erro is not None:
        return erro
    serie = []
    itens = (dados or {}).get("data") or []
    for item in itens:
        if not isinstance(item, dict):
            continue
        serie.append({
            "produto": item.get("Item"), "pais": item.get("Area"),
            "ano": item.get("Year"), "valor": _to_float(item.get("Value")),
            "unidade": item.get("Unit"),
        })
    serie.sort(key=lambda s: str(s.get("ano") or ""))
    return _ok("faostat", produto=produto_txt, pais=pais, serie=serie)


def econint_opec_production(pais, ano=None, arquivo=None, dados=None):
    """Produção de petróleo de membro da OPEP (ASB)."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt,
            dicas_score=("production", "produção", "crude oil production"),
            dicas_rank=(),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            achado["reservas"] = _pick_num(linha, "reserves", "reservas")
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="opec")


def econint_gioc_score(pais, ano=None, arquivo=None, dados=None):
    """Pontuação de criminalidade organizada e resiliência (GI-TOC)."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt,
            dicas_score=("criminality", "crime", "organized crime"),
            dicas_rank=("rank",),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            achado["resiliencia"] = _pick_num(linha, "resilience", "resiliência")
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="gioc")


def econint_fragile_states_score(pais, ano=None, arquivo=None, dados=None):
    """Pontuação de fragilidade estatal (FSI) por país."""
    def _busca(texto, pais_txt, ano_txt):
        achado = _index_lookup(
            texto, pais_txt, dicas_score=("total", "score", "fsi"), dicas_rank=("rank",),
        )
        if achado["encontrado"]:
            linha = achado["linha"] or {}
            achado["indicadores"] = {
                "coesao": _pick_num(linha, "cohesion"),
                "economico": _pick_num(linha, "economic"),
                "politico": _pick_num(linha, "political"),
                "social": _pick_num(linha, "social"),
            }
        return achado
    return _index_country(_busca, pais, ano=ano, arquivo=arquivo, dados=dados, source="fragile_states")


def econint_tjn_secrecy_score(jurisdicao, arquivo=None, dados=None):
    """Pontuação de sigilo financeiro de uma jurisdição (FSI/TJN)."""
    def _busca(texto, pais_txt, ano_txt):
        return _index_lookup(
            texto, pais_txt,
            dicas_score=("secrecy score", "secrecy", "fsi"),
            dicas_rank=("rank", "fsi rank"),
        )
    return _index_country(_busca, jurisdicao, arquivo=arquivo, dados=dados, source="tjn")


# ---------------------------------------------------------------------------
# Composições e análises
# ---------------------------------------------------------------------------

def econint_country_risk_profile(pais, dados_indices=None):
    """Perfil de risco-país composto (FATF, CPI, Basel AML, FSI, GI-TOC)."""
    pais_txt = _require_str(pais, "país")
    fatores: list[dict[str, Any]] = []
    score = 0
    try:
        from .xint_finint import finint_fatf_jurisdiction_status
        fatf = finint_fatf_jurisdiction_status(pais_txt)
        if fatf.get("status") == "lista_preta":
            fatores.append({"fator": "FATF lista preta", "peso": 30})
            score += 30
        elif fatf.get("status") == "lista_cinzenta":
            fatores.append({"fator": "FATF lista cinzenta", "peso": 15})
            score += 15
    except Exception:
        fatores.append({"fator": "FATF indisponível", "peso": 0})
    dados_indices = dados_indices or {}
    cpi = econint_ti_cpi_country(pais_txt, dados=dados_indices.get("cpi"))
    if cpi.get("ok") and cpi.get("encontrado") and cpi.get("score") is not None:
        if cpi["score"] < 40:
            fatores.append({"fator": f"CPI baixo ({cpi['score']})", "peso": 20})
            score += 20
        elif cpi["score"] < 60:
            fatores.append({"fator": f"CPI moderado ({cpi['score']})", "peso": 10})
            score += 10
    basel = econint_basel_aml_score(pais_txt, dados=dados_indices.get("basel"))
    if basel.get("ok") and basel.get("encontrado") and basel.get("score") is not None:
        if basel["score"] > 6:
            fatores.append({"fator": f"Basel AML alto ({basel['score']})", "peso": 20})
            score += 20
    fsi = econint_fragile_states_score(pais_txt, dados=dados_indices.get("fsi"))
    if fsi.get("ok") and fsi.get("encontrado") and fsi.get("score") is not None:
        if fsi["score"] > 90:
            fatores.append({"fator": f"FSI alto ({fsi['score']})", "peso": 15})
            score += 15
    gioc = econint_gioc_score(pais_txt, dados=dados_indices.get("gioc"))
    if gioc.get("ok") and gioc.get("encontrado") and gioc.get("score") is not None:
        if gioc["score"] > 7:
            fatores.append({"fator": f"criminalidade organizada alta ({gioc['score']})", "peso": 15})
            score += 15
    score = min(score, 100)
    return _ok(
        "country_risk", pais=pais_txt, score=score,
        risco="alto" if score >= 50 else ("médio" if score >= 20 else "baixo"),
        fatores=fatores,
        fontes=["FATF", "Transparency International (CPI)", "Basel AML Index", "Fragile States Index", "GI-TOC"],
        aviso="perfil composto de indícios; índices de arquivo precisam do CSV oficial",
    )


def econint_trade_dependency(pais, ano):
    """Dependência comercial de um país (parceiro dominante, concentração de produtos)."""
    pais_txt = _require_iso3(pais)
    ano_int = _require_ano(ano)
    parceiros = econint_comtrade_partner_share(pais_txt, ano_int, direcao="M")
    if not parceiros.get("ok"):
        return parceiros
    produtos = econint_comtrade_top_products(pais_txt, ano_int, direcao="M")
    if not produtos.get("ok"):
        return produtos
    lista_parceiros = parceiros.get("parceiros") or []
    lista_produtos = produtos.get("produtos") or []
    top_parceiro = lista_parceiros[0] if lista_parceiros else None
    total_prod = sum(p["valor_usd"] for p in lista_produtos)
    hhi = 0.0
    if total_prod:
        hhi = sum((p["valor_usd"] / total_prod) ** 2 for p in lista_produtos)
    return _ok(
        "trade_dependency", pais=pais_txt, ano=ano_int,
        top_parceiro=top_parceiro,
        top_parceiro_pct=(top_parceiro or {}).get("participacao"),
        hhi_produtos=round(hhi, 4),
        n_parceiros=len(lista_parceiros), n_produtos=len(lista_produtos),
    )


def econint_fx_volatility(moeda, inicio, fim):
    """Volatilidade cambial de uma moeda num período (desvio-padrão dos retornos)."""
    moeda_txt = _require_str(moeda, "moeda").upper()
    if not _MOEDA_RE.fullmatch(moeda_txt):
        raise ValidationError("moeda inválida: esperado código de 3 letras")
    inicio_txt = _require_data(inicio, "início")
    fim_txt = _require_data(fim, "fim")
    url = f"https://api.frankfurter.app/{inicio_txt}..{fim_txt}?" + urlencode({"from": "EUR", "to": moeda_txt})
    dados, erro = _fetch_json(url, "frankfurter", ("api.frankfurter.app",))
    if erro is not None:
        return erro
    taxas = (dados or {}).get("rates") or {}
    serie = sorted((data_v, float(v.get(moeda_txt))) for data_v, v in taxas.items() if v.get(moeda_txt))
    if len(serie) < 2:
        return _fail("fx_volatility", "série curta demais para calcular volatilidade")
    retornos = [serie[i][1] / serie[i - 1][1] - 1 for i in range(1, len(serie))]
    media = sum(retornos) / len(retornos)
    variancia = sum((r - media) ** 2 for r in retornos) / len(retornos)
    vol = math.sqrt(variancia)
    return _ok(
        "fx_volatility", moeda=moeda_txt, inicio=inicio_txt, fim=fim_txt,
        volatilidade_diaria=round(vol, 6),
        volatilidade_anualizada=round(vol * math.sqrt(252), 4),
        retornos=[round(r, 6) for r in retornos],
    )


def _wb_compare(indicador, paises, ano):
    """Compara um indicador do Banco Mundial entre países num ano."""
    tabela: list[dict[str, Any]] = []
    for pais in paises:
        serie, erro = _wb_indicator(indicador, pais, ano=ano)
        if erro is not None:
            return None, erro
        tabela.append({"pais": pais, "ano": ano, "valor": serie[-1]["valor"] if serie else None})
    return tabela, None


def econint_inflation_compare(paises, ano=None):
    """Compara inflação (CPI) entre países."""
    if not paises or len(paises) < 2:
        raise ValidationError("informe ao menos dois países")
    ano_int = _require_ano(ano) if ano is not None else date.today().year - 1
    tabela, erro = _wb_compare("FP.CPI.TOTL.ZG", paises, ano_int)
    if erro is not None:
        return erro
    return _ok("inflation_compare", indicador="FP.CPI.TOTL.ZG", tabela=tabela)


def econint_gdp_compare(paises, ano=None):
    """Compara PIB (nominal e PPC) entre países."""
    if not paises or len(paises) < 2:
        raise ValidationError("informe ao menos dois países")
    ano_int = _require_ano(ano) if ano is not None else date.today().year - 1
    tabela_nom, erro = _wb_compare("NY.GDP.MKTP.CD", paises, ano_int)
    if erro is not None:
        return erro
    tabela_ppc, erro2 = _wb_compare("NY.GDP.MKTP.PP.CD", paises, ano_int)
    if erro2 is not None:
        return erro2
    tabela = [
        {"pais": n["pais"], "ano": ano_int, "pib_nominal_usd": n["valor"],
         "pib_ppc_usd": p["valor"]}
        for n, p in zip(tabela_nom, tabela_ppc)
    ]
    return _ok("gdp_compare", tabela=tabela)


def econint_ppp_compare(paises, ano=None):
    """Compara PIB per capita em PPC entre países."""
    if not paises or len(paises) < 2:
        raise ValidationError("informe ao menos dois países")
    ano_int = _require_ano(ano) if ano is not None else date.today().year - 1
    tabela, erro = _wb_compare("NY.GDP.PCAP.PP.CD", paises, ano_int)
    if erro is not None:
        return erro
    return _ok("ppp_compare", indicador="NY.GDP.PCAP.PP.CD", tabela=tabela)


def econint_tax_revenue_compare(paises, ano=None):
    """Compara arrecadação tributária (% PIB) entre países."""
    if not paises or len(paises) < 2:
        raise ValidationError("informe ao menos dois países")
    ano_int = _require_ano(ano) if ano is not None else date.today().year - 1
    tabela, erro = _wb_compare("GC.TAX.TOTL.GD.ZS", paises, ano_int)
    if erro is not None:
        return erro
    return _ok("tax_revenue_compare", indicador="GC.TAX.TOTL.GD.ZS", tabela=tabela)
