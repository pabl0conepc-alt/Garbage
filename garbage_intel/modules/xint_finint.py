"""FININT — inteligência financeira com dados públicos e passivos (área *INT).

Conectores somente leitura para listas de sanções e de inidôneos, registros
corporativos abertos, mercado de capitais (CVM/SEC), Banco Central, Tesouro,
comércio exterior, cotações, cripto/DeFi e análise de padrões (AML/fraude)
sobre dados já públicos. Só biblioteca padrão; rede via ``net.fetch`` com
``allowed_hosts`` explícito; erro remoto vira envelope ``{"ok": False, ...}``
e nunca levanta exceção (entrada inválida levanta ``ValidationError``).

Limitação LGPD (Lei 13.709/2018): nenhuma função aqui acessa dado bancário
privado, dado fiscal sigiloso, CPF, endereço residencial, telefone ou e-mail
pessoal. Nomes de pessoas só aparecem quando já constam de lista pública
oficial (sanção, inidôneo, processo sancionador público, dirigente de empresa
listada). Todo resultado é indício, nunca prova de ilícito: registre fonte e
data da consulta no relatório e confirme o casamento no documento oficial
antes de qualquer decisão.

Ressalvas de fontes (confirmadas na implementação, 2026-12-07):
- FSD da UE: o download do XML exige token de sessão gerado no portal
  (sem cadastro); as funções da FSD trabalham com o XML já baixado.
- ImportYeti: sem API oficial; a busca faz parse da página de resultados.
- IF.data: API OData pública do BCB (Olinda), recursos IfDataCadastro e
  IfDataValores, sem chave.
- BNDES/SUSEP/CAGED/Tesouro/CVM/BCB Dados Abertos: portais CKAN; a busca
  localiza o conjunto e baixa o recurso CSV/ZIP oficial.
- WTO Timeseries: exige chave gratuita obrigatória (registro no portal);
  por isso as funções da OMC NÃO foram implementadas neste módulo.
- CORDIS: a API de extração exige registro + chave; aqui só o dump CSV
  aberto (ou arquivo local).
- UNCTADstat: o catálogo e o datamart OData são sem chave; as observações
  (Facts) podem exigir credenciais gratuitas via UNCTAD_CLIENT_ID e
  UNCTAD_API_KEY (variáveis de ambiente, nunca fixas no código).
- Chaves opcionais (OpenFIGI não está neste módulo) só via variável de
  ambiente; nenhuma chave é fixada no código.
"""

from __future__ import annotations

import csv
import difflib
import hashlib
import io
import json
import math
import os
import re
import unicodedata
import zipfile
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "finint_aml_benford_test",
    "finint_aml_crypto_mixer_flag",
    "finint_aml_network_exposure",
    "finint_aml_risk_score",
    "finint_aml_round_amount_flag",
    "finint_aml_shell_signals",
    "finint_aml_structuring_flag",
    "finint_aml_trade_mispricing_flag",
    "finint_aml_velocity_score",
    "finint_awesomeapi_convert",
    "finint_awesomeapi_quote",
    "finint_bcb_dadosabertos_search",
    "finint_bcb_focus_annual",
    "finint_bcb_focus_monthly",
    "finint_bcb_focus_selic_meeting",
    "finint_bcb_ifdata_bank_compare",
    "finint_bcb_ifdata_bank_profile",
    "finint_bcb_ptax",
    "finint_bcb_ptax_currency_list",
    "finint_bcb_ptax_period",
    "finint_bis_policy_rates",
    "finint_bndes_financiamento_search",
    "finint_canada_sanctions_check",
    "finint_coinlore_global",
    "finint_coinlore_markets",
    "finint_coinlore_ticker",
    "finint_coinmetrics_asset_metrics",
    "finint_coinmetrics_exchange_flows",
    "finint_comex_city_flow",
    "finint_comex_country_search",
    "finint_comex_flow",
    "finint_comex_ncm_search",
    "finint_comex_partner_rank",
    "finint_comex_product_rank",
    "finint_comex_state_flow",
    "finint_company_registry_cz",
    "finint_company_registry_hk",
    "finint_company_registry_pl",
    "finint_company_timeline",
    "finint_company_vat_check",
    "finint_cvm_company_filings",
    "finint_cvm_company_profile",
    "finint_cvm_fii_report",
    "finint_cvm_fund_daily",
    "finint_cvm_fund_portfolio",
    "finint_cvm_fund_profile",
    "finint_cvm_recompra_check",
    "finint_cvm_sanctioned_search",
    "finint_cvm_valores_negociados",
    "finint_ddtc_debarred_check",
    "finint_defillama_chain_tvl",
    "finint_defillama_dex_volume",
    "finint_defillama_fees",
    "finint_defillama_hacks",
    "finint_defillama_protocol_tvl",
    "finint_defillama_stablecoins",
    "finint_defillama_yields",
    "finint_dfat_check",
    "finint_due_diligence_report",
    "finint_ecb_exchange_rates",
    "finint_ecb_interest_rates",
    "finint_eu_fsd_check",
    "finint_eu_fsd_parse",
    "finint_eurostat_indicator",
    "finint_exchangerate_convert",
    "finint_fatf_jurisdiction_status",
    "finint_fatf_lists",
    "finint_fatf_lists_snapshot",
    "finint_frankfurter_history",
    "finint_frankfurter_rates",
    "finint_fraud_ponzi_return_flag",
    "finint_fraud_redflags_report",
    "finint_fred_series_csv",
    "finint_gleif_search",
    "finint_icij_pep_crosscheck",
    "finint_imf_indicator",
    "finint_importyeti_search",
    "finint_importyeti_shipment_summary",
    "finint_lei_relationships",
    "finint_lei_validate",
    "finint_mdb_debarred_check",
    "finint_ofac_consolidated_check",
    "finint_ofac_crypto_addresses",
    "finint_ofac_program_summary",
    "finint_receita_cnpj_bulk_lookup",
    "finint_sanctions_alias_variants",
    "finint_sanctions_list_freshness",
    "finint_sanctions_match_explain",
    "finint_sanctions_multi_screen",
    "finint_sec_8k_events",
    "finint_sec_companyfacts",
    "finint_sec_fulltext_search",
    "finint_sec_insider_filings",
    "finint_sec_submissions",
    "finint_seco_check",
    "finint_stooq_history",
    "finint_stooq_index",
    "finint_stooq_quote",
    "finint_susep_insurer_profile",
    "finint_susep_open_data_summary",
    "finint_tesouro_direto_rates",
    "finint_tesouro_direto_stock",
    "finint_tesouro_resultado",
    "finint_tesouro_transparente_dataset",
    "finint_treasury_debt",
    "finint_ubo_graph",
    "finint_uk_sanctions_check",
    "finint_uk_sanctions_diff",
    "finint_us_bis_csl_check",
    "finint_wb_debarred_check",
    "finint_worldbank_country",
    "finint_worldbank_indicator",
]

SOURCES: dict[str, dict] = {
    "uk_sanctions_list_fcdo": {
        "nome": 'UK Sanctions List (FCDO)',
        "url": 'https://sanctionslist.fcdo.gov.uk',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_due_diligence_report', 'finint_fraud_redflags_report', 'finint_sanctions_list_freshness', 'finint_sanctions_match_explain', 'finint_sanctions_multi_screen', 'finint_uk_sanctions_check', 'finint_uk_sanctions_diff'],
    },
    "dfat_consolidated_list_australia": {
        "nome": 'DFAT Consolidated List (Austrália)',
        "url": 'https://dfat.gov.au',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_dfat_check', 'finint_due_diligence_report', 'finint_fraud_redflags_report', 'finint_sanctions_list_freshness', 'finint_sanctions_match_explain', 'finint_sanctions_multi_screen'],
    },
    "seco_sancoes_suica_sesam": {
        "nome": 'SECO Sanções (Suíça, SESAM)',
        "url": 'https://seco.admin.ch',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_due_diligence_report', 'finint_fraud_redflags_report', 'finint_sanctions_list_freshness', 'finint_sanctions_match_explain', 'finint_sanctions_multi_screen', 'finint_seco_check'],
    },
    "canada_lista_consolidada_de_sancoes_auto": {
        "nome": 'Canadá — Lista Consolidada de Sanções Autônomas',
        "url": 'https://international.gc.ca',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_canada_sanctions_check', 'finint_due_diligence_report', 'finint_fraud_redflags_report', 'finint_sanctions_list_freshness', 'finint_sanctions_match_explain', 'finint_sanctions_multi_screen'],
    },
    "fatf_listas_preta_e_cinzenta": {
        "nome": 'FATF — listas preta e cinzenta',
        "url": 'https://fatf-gafi.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_due_diligence_report', 'finint_fatf_jurisdiction_status', 'finint_fatf_lists', 'finint_fatf_lists_snapshot', 'finint_fraud_redflags_report', 'finint_sanctions_list_freshness', 'finint_sanctions_match_explain', 'finint_sanctions_multi_screen'],
    },
    "ue_financial_sanctions_database_fsd": {
        "nome": 'UE — Financial Sanctions Database (FSD)',
        "url": 'https://webgate.ec.europa.eu/fsd',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_due_diligence_report', 'finint_eu_fsd_check', 'finint_eu_fsd_parse', 'finint_fraud_redflags_report', 'finint_sanctions_list_freshness', 'finint_sanctions_match_explain', 'finint_sanctions_multi_screen'],
    },
    "ofac_consolidated_list_eua": {
        "nome": 'OFAC Consolidated List (EUA)',
        "url": 'https://sanctionslistservice.ofac.treas.gov',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_crypto_mixer_flag', 'finint_aml_risk_score', 'finint_due_diligence_report', 'finint_fraud_redflags_report', 'finint_icij_pep_crosscheck', 'finint_ofac_consolidated_check', 'finint_ofac_crypto_addresses', 'finint_ofac_program_summary', 'finint_sanctions_list_freshness', 'finint_sanctions_match_explain', 'finint_sanctions_multi_screen'],
    },
    "us_bis_consolidated_screening_list_csl": {
        "nome": 'US BIS Consolidated Screening List (CSL)',
        "url": 'https://bis.doc.gov',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_due_diligence_report', 'finint_fraud_redflags_report', 'finint_sanctions_list_freshness', 'finint_sanctions_match_explain', 'finint_sanctions_multi_screen', 'finint_us_bis_csl_check'],
    },
    "us_ddtc_debarred_parties": {
        "nome": 'US DDTC — Debarred Parties',
        "url": 'https://pmddtc.state.gov',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_ddtc_debarred_check', 'finint_due_diligence_report', 'finint_fraud_redflags_report'],
    },
    "world_bank_debarred_firms": {
        "nome": 'World Bank — Debarred Firms',
        "url": 'https://api.worldbank.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_due_diligence_report', 'finint_fraud_redflags_report', 'finint_wb_debarred_check'],
    },
    "mdb_debarment_lists_afdb_adb_idb_ebrd": {
        "nome": 'MDB Debarment Lists (AfDB, ADB, IDB, EBRD)',
        "url": 'https://afdb.org / adb.org / iadb.org / ebrd.com',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_due_diligence_report', 'finint_fraud_redflags_report', 'finint_mdb_debarred_check'],
    },
    "bcb_olinda_ptax_e_focus": {
        "nome": 'BCB Olinda — PTAX e Focus',
        "url": 'https://olinda.bcb.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_bcb_focus_annual', 'finint_bcb_focus_monthly', 'finint_bcb_focus_selic_meeting', 'finint_bcb_ptax', 'finint_bcb_ptax_currency_list', 'finint_bcb_ptax_period', 'finint_fraud_ponzi_return_flag'],
    },
    "bcb_dados_abertos_ckan": {
        "nome": 'BCB Dados Abertos (CKAN)',
        "url": 'https://dadosabertos.bcb.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_bcb_dadosabertos_search'],
    },
    "bcb_if_data": {
        "nome": 'BCB IF.data',
        "url": 'https://ifdata.bcb.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_bcb_ifdata_bank_compare', 'finint_bcb_ifdata_bank_profile'],
    },
    "tesouro_transparente_ckan": {
        "nome": 'Tesouro Transparente (CKAN)',
        "url": 'https://tesourotransparente.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_fraud_ponzi_return_flag', 'finint_fraud_redflags_report', 'finint_tesouro_direto_rates', 'finint_tesouro_direto_stock', 'finint_tesouro_resultado', 'finint_tesouro_transparente_dataset'],
    },
    "comex_stat_mdic": {
        "nome": 'Comex Stat (MDIC)',
        "url": 'https://api-comexstat.mdic.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_trade_mispricing_flag', 'finint_comex_city_flow', 'finint_comex_country_search', 'finint_comex_flow', 'finint_comex_ncm_search', 'finint_comex_partner_rank', 'finint_comex_product_rank', 'finint_comex_state_flow'],
    },
    "importyeti": {
        "nome": 'ImportYeti',
        "url": 'https://importyeti.com',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_importyeti_search', 'finint_importyeti_shipment_summary'],
    },
    "receita_federal_dados_abertos_cnpj_bulk": {
        "nome": 'Receita Federal — Dados Abertos (CNPJ bulk)',
        "url": 'https://dados.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_risk_score', 'finint_aml_shell_signals', 'finint_receita_cnpj_bulk_lookup'],
    },
    "bndes_dados_abertos": {
        "nome": 'BNDES Dados Abertos',
        "url": 'https://bndes.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_bndes_financiamento_search'],
    },
    "susep_dados_abertos": {
        "nome": 'SUSEP Dados Abertos',
        "url": 'https://gov.br/susep',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_susep_insurer_profile', 'finint_susep_open_data_summary'],
    },
    "stooq": {
        "nome": 'Stooq',
        "url": 'https://stooq.com',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_stooq_history', 'finint_stooq_index', 'finint_stooq_quote'],
    },
    "awesomeapi_economia": {
        "nome": 'AwesomeAPI — Economia',
        "url": 'https://economia.awesomeapi.com.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_awesomeapi_convert', 'finint_awesomeapi_quote'],
    },
    "frankfurter": {
        "nome": 'Frankfurter',
        "url": 'https://api.frankfurter.app',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_frankfurter_history', 'finint_frankfurter_rates'],
    },
    "exchangerate_host": {
        "nome": 'exchangerate.host',
        "url": 'https://api.exchangerate.host',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_exchangerate_convert'],
    },
    "coinlore": {
        "nome": 'CoinLore',
        "url": 'https://api.coinlore.net',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_coinlore_global', 'finint_coinlore_markets', 'finint_coinlore_ticker'],
    },
    "defillama": {
        "nome": 'DeFiLlama',
        "url": 'https://api.llama.fi (+ coins, stablecoins, yields)',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_defillama_chain_tvl', 'finint_defillama_dex_volume', 'finint_defillama_fees', 'finint_defillama_hacks', 'finint_defillama_protocol_tvl', 'finint_defillama_stablecoins', 'finint_defillama_yields'],
    },
    "coin_metrics_community": {
        "nome": 'Coin Metrics Community',
        "url": 'https://community-api.coinmetrics.io',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_coinmetrics_asset_metrics', 'finint_coinmetrics_exchange_flows'],
    },
    "vies_validacao_de_iva_ue": {
        "nome": 'VIES — validação de IVA (UE)',
        "url": 'https://ec.europa.eu/taxation_customs/vies',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_company_vat_check'],
    },
    "krs_registro_nacional_de_empresas_poloni": {
        "nome": 'KRS — Registro Nacional de Empresas (Polônia)',
        "url": 'https://api-krs.ms.gov.pl',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_company_registry_pl'],
    },
    "ares_registro_de_entidades_chequia": {
        "nome": 'ARES — Registro de Entidades (Chéquia)',
        "url": 'https://ares.gov.cz',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_company_registry_cz'],
    },
    "hong_kong_companies_registry": {
        "nome": 'Hong Kong Companies Registry',
        "url": 'https://data.gov.hk',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_aml_shell_signals', 'finint_company_registry_hk'],
    },
    "imf_data_api": {
        "nome": 'IMF Data API',
        "url": 'https://dataservices.imf.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_imf_indicator'],
    },
    "bis_data_portal": {
        "nome": 'BIS Data Portal',
        "url": 'https://data.bis.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_bis_policy_rates'],
    },
    "ecb_data_portal_api": {
        "nome": 'ECB Data Portal API',
        "url": 'https://data.ecb.europa.eu',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_ecb_exchange_rates', 'finint_ecb_interest_rates'],
    },
    "fred_csv_publico": {
        "nome": 'FRED (CSV público)',
        "url": 'https://fred.stlouisfed.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_fred_series_csv'],
    },
    "u_s_treasury_fiscal_data_api": {
        "nome": 'U.S. Treasury Fiscal Data API',
        "url": 'https://api.fiscaldata.treasury.gov',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_treasury_debt'],
    },
    "cvm_dados_abertos_ja_existente_no_projet": {
        "nome": 'CVM Dados Abertos (já existente no projeto)',
        "url": 'https://dados.cvm.gov.br',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave (CKAN).',
        "functions": ['finint_company_timeline', 'finint_cvm_company_filings', 'finint_cvm_company_profile', 'finint_cvm_fii_report', 'finint_cvm_fund_daily', 'finint_cvm_fund_portfolio', 'finint_cvm_fund_profile', 'finint_cvm_recompra_check', 'finint_cvm_sanctioned_search', 'finint_cvm_valores_negociados', 'finint_due_diligence_report'],
    },
    "sec_edgar_ja_existente_no_projeto": {
        "nome": 'SEC EDGAR (já existente no projeto)',
        "url": 'https://data.sec.gov',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_company_timeline', 'finint_sec_8k_events', 'finint_sec_companyfacts', 'finint_sec_fulltext_search', 'finint_sec_insider_filings', 'finint_sec_submissions'],
    },
    "gleif_ja_existente_no_projeto": {
        "nome": 'GLEIF (já existente no projeto)',
        "url": 'https://api.gleif.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_gleif_search', 'finint_lei_relationships', 'finint_ubo_graph'],
    },
    "icij_offshore_leaks_ja_existente_no_proj": {
        "nome": 'ICIJ Offshore Leaks (já existente no projeto)',
        "url": 'https://offshoreleaks.icij.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_icij_pep_crosscheck'],
    },
    "openownership_ja_existente_no_projeto": {
        "nome": 'OpenOwnership (já existente no projeto)',
        "url": 'https://api.openownership.org',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave (dados BODS públicos).',
        "functions": ['finint_ubo_graph'],
    },
    "eurostat": {
        "nome": 'Eurostat',
        "url": 'https://ec.europa.eu/eurostat/api',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_eurostat_indicator'],
    },
    "world_bank_indicators_api": {
        "nome": 'World Bank Indicators API',
        "url": 'https://api.worldbank.org/v2',
        "needs_key": False,
        "free_tier": 'Gratuito, sem chave.',
        "functions": ['finint_worldbank_country', 'finint_worldbank_indicator'],
    },
}

# ---------------------------------------------------------------------------
# Infraestrutura interna
# ---------------------------------------------------------------------------

_CNPJ_RE = re.compile(r"^\d{14}$")
_ANO_RE = re.compile(r"^\d{4}$")
_DATA_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MOEDA_RE = re.compile(r"^[A-Za-z]{3}$")
_ISO2_RE = re.compile(r"^[A-Za-z]{2}$")
_ISO3_RE = re.compile(r"^[A-Za-z]{3}$")
_LEI_RE = re.compile(r"^[A-Z0-9]{18}[0-9]{2}$")
_HEXADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

# Instantâneo curado das listas do FATF (comunicado de outubro/2025).
# ATENÇÃO: conferir no comunicado oficial mais recente antes de usar em
# decisão; use finint_fatf_lists_snapshot() para atualizar a partir do HTML.
_FATF_SNAPSHOT_DATE = "2025-10-24"
_FATF_BLACK = ("Coreia do Norte", "Irã", "Mianmar")
_FATF_GREY = (
    "África do Sul", "Argélia", "Angola", "Bolívia", "Bulgária",
    "Burkina Faso", "Camarões", "Congo (Rep. Dem.)", "Costa do Marfim",
    "Filipinas", "Haiti", "Iêmen", "Laos", "Líbano", "Mônaco",
    "Moçambique", "Namíbia", "Nepal", "Nigéria", "Papua-Nova Guiné",
    "Quênia", "Síria", "Sudão do Sul", "Tanzânia", "Venezuela", "Vietnã",
)
_FATF_ALIASES = {
    "north korea": "Coreia do Norte", "dprk": "Coreia do Norte",
    "korea, democratic people's republic of": "Coreia do Norte",
    "iran": "Irã", "islamic republic of iran": "Irã",
    "myanmar": "Mianmar", "burma": "Mianmar",
    "south africa": "África do Sul", "algeria": "Argélia",
    "angola": "Angola", "bolivia": "Bolívia",
    "bulgaria": "Bulgária", "burkina faso": "Burkina Faso",
    "cameroon": "Camarões", "cote d'ivoire": "Costa do Marfim",
    "côte d'ivoire": "Costa do Marfim", "ivory coast": "Costa do Marfim",
    "democratic republic of the congo": "Congo (Rep. Dem.)",
    "dr congo": "Congo (Rep. Dem.)", "drc": "Congo (Rep. Dem.)",
    "haiti": "Haiti", "yemen": "Iêmen", "lao pdr": "Laos",
    "laos": "Laos", "lebanon": "Líbano", "monaco": "Mônaco",
    "mozambique": "Moçambique", "namibia": "Namíbia",
    "nepal": "Nepal", "nigeria": "Nigéria",
    "papua new guinea": "Papua-Nova Guiné", "kenya": "Quênia",
    "syria": "Síria", "syrian arab republic": "Síria",
    "south sudan": "Sudão do Sul", "tanzania": "Tanzânia",
    "united republic of tanzania": "Tanzânia", "venezuela": "Venezuela",
    "viet nam": "Vietnã", "vietnam": "Vietnã", "philippines": "Filipinas",
}

# Endereços de mixers/atores designados pela OFAC (lista pública curada;
# conferir na lista SDN/consolidada; a função de mixer consulta a OFAC).
_OFAC_MIXER_HINTS = ("tornado cash", "blender.io", "sinbad.io")

# URLs oficiais confirmadas (downloads públicos, sem chave).
_OFAC_BASE = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports"
_UK_CSV_URL = "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv"
_UK_XML_URL = "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.xml"
_DFAT_XML_URL = "https://www.dfat.gov.au/sites/default/files/consolidated-list.xml"
_CANADA_XML_URL = (
    "https://www.international.gc.ca/world-monde/assets/office_docs/"
    "international_relations-relations_internationales/sanctions/sema-lmes.xml"
)
_CSL_CSV_URL = "https://data.trade.gov/downloadable_consolidated_screening_list/v1/consolidated.csv"
_UN_XML_URL = "https://scsanctions.un.org/resources/xml/en/consolidated.xml"
_WB_DEBARRED_URL = "https://search.worldbank.org/api/debarredfirms?format=json&rows=100"
_FSD_URL = (
    "https://webgate.ec.europa.eu/fsd/fsf/public/files/"
    "xmlFullSanctionsList_1_1/content"
)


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


def _similarity(a: str, b: str) -> float:
    """Similaridade 0..1 entre dois nomes já normalizados."""
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def _name_match(consulta: str, candidato: str, limiar: float = 0.55) -> bool:
    """Casamento tolerante: todos os tokens da consulta no candidato, ou similaridade alta."""
    q = _norm(consulta)
    c = _norm(candidato)
    if not q or not c:
        return False
    if q == c or q in c or c in q:
        return True
    tokens = q.split()
    if tokens and all(t in c for t in tokens):
        return True
    return _similarity(q, c) >= max(limiar, 0.72)


def _score_match(consulta: str, candidato: str) -> float:
    """Escore 0..100 de casamento entre dois nomes."""
    q, c = _norm(consulta), _norm(candidato)
    if not q or not c:
        return 0.0
    if q == c:
        return 100.0
    if q in c or c in q:
        return 95.0
    tokens = q.split()
    if tokens:
        cobertos = sum(1 for t in tokens if t in c)
        base = 60.0 * cobertos / len(tokens)
    else:
        base = 0.0
    return round(max(base, 100.0 * _similarity(q, c)), 1)


def _num(valor: Any) -> float | None:
    """Converte valor para float; devolve None quando não é número."""
    if valor is None or isinstance(valor, bool):
        return None
    if isinstance(valor, (int, float)):
        return float(valor) if math.isfinite(float(valor)) else None
    texto = str(valor).strip().replace(".", "").replace(",", ".") if "," in str(valor) else str(valor).strip()
    try:
        out = float(texto)
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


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


def _require_data(valor: Any, nome: str = "data") -> str:
    """Valida data YYYY-MM-DD; levanta ValidationError."""
    texto = _require_str(valor, nome)
    if not _DATA_RE.fullmatch(texto):
        raise ValidationError(f"{nome} inválida: esperado AAAA-MM-DD")
    try:
        datetime.strptime(texto, "%Y-%m-%d")
    except ValueError:
        raise ValidationError(f"{nome} inválida: data inexistente") from None
    return texto


def _require_ano(valor: Any) -> int:
    """Valida ano 1900..2100."""
    texto = str(valor).strip() if not isinstance(valor, str) else valor.strip()
    if not _ANO_RE.fullmatch(texto):
        raise ValidationError("ano inválido: esperado 4 dígitos")
    ano = int(texto)
    if not 1900 <= ano <= 2100:
        raise ValidationError("ano inválido: fora do intervalo 1900-2100")
    return ano


def _cnpj_digits(cnpj: str) -> str:
    """Valida um CNPJ (14 dígitos com verificadores); levanta ValidationError."""
    if not isinstance(cnpj, str) or not cnpj.strip():
        raise ValidationError("CNPJ vazio")
    digits = re.sub(r"\D", "", cnpj)
    if not _CNPJ_RE.fullmatch(digits) or len(set(digits)) == 1:
        raise ValidationError("CNPJ inválido: esperado 14 dígitos")
    for size, weights in (
        (12, (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)),
        (13, (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)),
    ):
        total = sum(int(digits[i]) * weights[i] for i in range(size))
        resto = total % 11
        if (0 if resto < 2 else 11 - resto) != int(digits[size]):
            raise ValidationError("CNPJ inválido (dígitos verificadores não conferem)")
    return digits


def _read_local(arquivo: str | Path, source: str) -> tuple[str | None, dict[str, Any] | None]:
    """Lê arquivo local de texto; erro vira envelope."""
    try:
        return Path(arquivo).read_text(encoding="utf-8", errors="replace"), None
    except (OSError, UnicodeError) as exc:
        return None, _fail(source, f"não foi possível ler o arquivo local: {exc}")


def _read_local_bytes(arquivo: str | Path, source: str) -> tuple[bytes | None, dict[str, Any] | None]:
    """Lê arquivo local em bytes; erro vira envelope."""
    try:
        return Path(arquivo).read_bytes(), None
    except OSError as exc:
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
    # Alguns CSVs oficiais trazem a data do relatório na primeira linha.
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
        chave_l = chave.lower()
        if chave_l in baixo and baixo[chave_l] not in (None, ""):
            return str(baixo[chave_l])
    for chave in chaves:
        chave_l = chave.lower()
        for k, v in baixo.items():
            if chave_l in k and v not in (None, ""):
                return str(v)
    return ""


def _pick_num(row: dict[str, Any], *chaves: str) -> float | None:
    """Primeiro número entre chaves candidatas."""
    for chave in chaves:
        baixo = {str(k).lower(): v for k, v in row.items()}
        chave_l = chave.lower()
        if chave_l in baixo:
            valor = _to_float(baixo[chave_l])
            if valor is not None:
                return valor
    return None


def _ckan_search(
    host: str, source: str, termo: str, linhas: int = 5,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Busca conjuntos num portal CKAN; devolve ``(datasets, erro)``."""
    url = f"https://{host}/api/3/action/package_search?" + urlencode(
        {"q": termo, "rows": linhas}
    )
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


def _ckan_package(host: str, source: str, package_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Metadados de um conjunto CKAN por id."""
    url = f"https://{host}/api/3/action/package_show?" + urlencode({"id": package_id})
    dados, erro = _fetch_json(url, source, (host,))
    if erro is not None:
        return None, erro
    if not isinstance(dados, dict) or not dados.get("success"):
        return None, _fail(source, f"conjunto '{package_id}' não encontrado em {host}")
    return dados.get("result") or {}, None


def _xml_text(elemento: Any) -> str:
    """Texto concatenado de um elemento XML."""
    if elemento is None:
        return ""
    return "".join(elemento.itertext()).strip()


def _xml_find_text(elemento: Any, *nomes: str) -> str:
    """Primeiro texto não vazio entre nomes de filhos (ignora namespace)."""
    if elemento is None:
        return ""
    for filho in elemento.iter():
        local = filho.tag.rsplit("}", 1)[-1].lower()
        if local in [n.lower() for n in nomes]:
            texto = _xml_text(filho)
            if texto:
                return texto
    return ""


def _direct_text(elemento: Any, *nomes: str) -> str:
    """Texto do primeiro filho direto com um dos nomes (ignora namespace)."""
    if elemento is None:
        return ""
    alvos = [n.lower() for n in nomes]
    for filho in list(elemento):
        if filho.tag.rsplit("}", 1)[-1].lower() in alvos:
            texto = _xml_text(filho)
            if texto:
                return texto
    return ""


def _local_file_or_fetch(
    texto: str | None, arquivo: str | Path | None, source: str,
) -> tuple[str | None, dict[str, Any] | None]:
    """Conteúdo já fornecido (texto/arquivo) ou None para buscar na rede."""
    if texto is not None:
        return texto, None
    if arquivo is not None:
        return _read_local(arquivo, source)
    return None, None


# ---------------------------------------------------------------------------
# Sanções e listas restritivas
# ---------------------------------------------------------------------------

def _ofac_rows(csv_texto: str) -> list[dict[str, str]]:
    """Parse do CSV da OFAC (SDN.CSV / CONS_PRIM.CSV): sem cabeçalho oficial."""
    linhas = [l for l in csv_texto.splitlines() if l.strip()]
    out: list[dict[str, str]] = []
    for linha in linhas:
        try:
            campos = next(csv.reader([linha]))
        except csv.Error:
            continue
        if len(campos) < 3:
            continue
        out.append({
            "entidade": campos[1].strip(),
            "tipo": campos[2].strip(),
            "programa": campos[3].strip() if len(campos) > 3 else "",
            "registro": linha.strip(),
        })
    return out


def finint_ofac_consolidated_check(nome, csv_text=None, arquivo=None):
    """Busca nome/entidade na lista consolidada da OFAC (SDN + não-SDN).

    Baixa SDN.CSV e CONS_PRIM.CSV do serviço oficial da OFAC, ou usa o CSV
    já baixado (``csv_text``/``arquivo``). Devolve os registros que casam.
    """
    nome = _require_str(nome, "nome")
    texto, erro = _local_file_or_fetch(csv_text, arquivo, "ofac")
    if erro is not None:
        return erro
    registros: list[dict[str, Any]] = []
    if texto is None:
        for nome_arquivo, lista in (("SDN.CSV", "SDN"), ("CONS_PRIM.CSV", "Consolidada")):
            url = f"{_OFAC_BASE}/{nome_arquivo}"
            corpo, erro2 = _fetch_text(
                url, "ofac", ("sanctionslistservice.ofac.treas.gov",),
                max_bytes=64 * 1024 * 1024,
            )
            if erro2 is not None:
                return erro2
            assert corpo is not None
            for linha in _ofac_rows(corpo):
                if _name_match(nome, linha["entidade"]):
                    linha["lista"] = lista
                    linha["score"] = _score_match(nome, linha["entidade"])
                    registros.append(linha)
    else:
        for linha in _ofac_rows(texto):
            if _name_match(nome, linha["entidade"]):
                linha["lista"] = "fornecida"
                linha["score"] = _score_match(nome, linha["entidade"])
                registros.append(linha)
    registros.sort(key=lambda r: r["score"], reverse=True)
    return _ok("ofac", nome=nome, encontrados=len(registros), registros=registros)


def finint_ofac_crypto_addresses(endereco=None, moeda=None, csv_text=None, arquivo=None):
    """Extrai endereços de criptoativos designados pela OFAC.

    Varre o campo de observações do SDN.CSV/CONS_PRIM.CSV procurando
    endereços (0x..., bc1..., carteiras) e, quando ``endereco`` é dado,
    verifica se ele consta da lista.
    """
    texto, erro = _local_file_or_fetch(csv_text, arquivo, "ofac")
    if erro is not None:
        return erro
    if texto is None:
        corpo, erro2 = _fetch_text(
            f"{_OFAC_BASE}/SDN.CSV", "ofac",
            ("sanctionslistservice.ofac.treas.gov",), max_bytes=64 * 1024 * 1024,
        )
        if erro2 is not None:
            return erro2
        texto = corpo or ""
    padrao = re.compile(
        r"(0x[0-9a-fA-F]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}"
        r"|X[1-9A-HJ-NP-Za-km-z]{33}|L[a-km-zA-HJ-NP-Z1-9]{26,33}"
        r"|T[1-9A-HJ-NP-Za-km-z]{33}|9[A-Za-z0-9]{32,44})"
    )
    achados: list[dict[str, Any]] = []
    vistos: set[str] = set()
    for linha in texto.splitlines():
        for achado in padrao.findall(linha):
            chave = achado.lower()
            if chave in vistos:
                continue
            vistos.add(chave)
            campos = next(csv.reader([linha]), [])
            entidade = campos[1].strip() if len(campos) > 1 else ""
            achados.append({"endereco": achado, "entidade": entidade, "programa": campos[3].strip() if len(campos) > 3 else ""})
    if endereco:
        alvo = endereco.strip().lower()
        achados = [a for a in achados if a["endereco"].lower() == alvo]
    if moeda:
        prefixos = {"btc": ("bc1", "1", "3"), "eth": ("0x",), "ltc": ("L",), "xmr": (), "trx": ("T",)}
        alvos = prefixos.get(moeda.strip().lower())
        if alvos:
            achados = [a for a in achados if a["endereco"].startswith(alvos)]
    return _ok("ofac", encontrados=len(achados), enderecos=achados)


def finint_ofac_program_summary(csv_text=None, arquivo=None):
    """Resume programas de sanções da OFAC e contagem de designações."""
    texto, erro = _local_file_or_fetch(csv_text, arquivo, "ofac")
    if erro is not None:
        return erro
    if texto is None:
        corpo, erro2 = _fetch_text(
            f"{_OFAC_BASE}/SDN.CSV", "ofac",
            ("sanctionslistservice.ofac.treas.gov",), max_bytes=64 * 1024 * 1024,
        )
        if erro2 is not None:
            return erro2
        texto = corpo or ""
    contagem: dict[str, int] = {}
    total = 0
    for linha in _ofac_rows(texto):
        programa = linha["programa"] or "sem programa"
        contagem[programa] = contagem.get(programa, 0) + 1
        total += 1
    return _ok(
        "ofac", total=total,
        programas=[{"programa": k, "designacoes": v} for k, v in sorted(contagem.items(), key=lambda i: -i[1])],
    )


def _uk_rows(csv_texto: str) -> list[dict[str, str]]:
    """Parse do CSV da UK Sanctions List (a 1ª linha é a data do relatório)."""
    linhas = _csv_rows(csv_texto)
    out: list[dict[str, str]] = []
    for linha in linhas:
        nome = _pick(linha, "name", "nome", "full name")
        if not nome:
            nome = " ".join(
                _pick(linha, k) for k in ("first name", "last name", "surname", "forename")
                if _pick(linha, k)
            ).strip()
        if not nome:
            continue
        out.append({
            "nome": nome,
            "id": _pick(linha, "unique id", "id", "group id"),
            "tipo": _pick(linha, "group type", "type", "regime"),
            "regime": _pick(linha, "regime", "sanctions regime"),
            "motivo": _pick(linha, "statement of reasons", "reason", "grounds"),
            "data_designacao": _pick(linha, "date designated", "designated date"),
            "registro": linha,
        })
    return out


def finint_uk_sanctions_check(nome, csv_text=None, arquivo=None):
    """Busca nome na UK Sanctions List (CSV oficial da FCDO).

    Baixa o CSV atual (cerca de 50 MB) ou usa o conteúdo já baixado.
    """
    nome = _require_str(nome, "nome")
    texto, erro = _local_file_or_fetch(csv_text, arquivo, "uk_sanctions")
    if erro is not None:
        return erro
    if texto is None:
        texto, erro2 = _fetch_text(
            _UK_CSV_URL, "uk_sanctions", ("sanctionslist.fcdo.gov.uk",),
            max_bytes=96 * 1024 * 1024,
        )
        if erro2 is not None:
            return erro2
    assert texto is not None
    achados = []
    for linha in _uk_rows(texto):
        if _name_match(nome, linha["nome"]):
            linha["score"] = _score_match(nome, linha["nome"])
            achados.append(linha)
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("uk_sanctions", nome=nome, encontrados=len(achados), registros=achados)


def finint_uk_sanctions_diff(csv_antigo, csv_novo):
    """Diferença entre duas versões da lista do Reino Unido (entradas/saídas)."""
    if csv_antigo is None or csv_novo is None:
        raise ValidationError("csv_antigo e csv_novo são obrigatórios")
    antigo = {r["id"] or r["nome"]: r for r in _uk_rows(csv_antigo)}
    novo = {r["id"] or r["nome"]: r for r in _uk_rows(csv_novo)}
    adicionados = [novo[k] for k in novo.keys() - antigo.keys()]
    removidos = [antigo[k] for k in antigo.keys() - novo.keys()]
    alterados = []
    for chave in novo.keys() & antigo.keys():
        if novo[chave]["registro"] != antigo[chave]["registro"]:
            alterados.append({"antes": antigo[chave], "agora": novo[chave]})
    return _ok(
        "uk_sanctions", adicionados=adicionados, removidos=removidos,
        alterados=alterados, total_antes=len(antigo), total_agora=len(novo),
    )


def _dfat_rows(xml_texto: str) -> list[dict[str, str]]:
    """Parse do XML da lista consolidada da DFAT (Austrália)."""
    try:
        raiz = ET.fromstring(xml_texto)
    except ET.ParseError:
        return []
    out: list[dict[str, str]] = []
    for el in raiz.iter():
        nome = _direct_text(el, "name", "entityName", "individualName", "Name")
        if not nome:
            continue
        out.append({
            "nome": nome,
            "tipo": _direct_text(el, "type", "entityType", "Type"),
            "regime": _direct_text(el, "regime", "sanctionRegime", "Regime"),
            "motivo": _direct_text(el, "reason", "listingReason", "Reason"),
            "registro": _xml_text(el)[:500],
        })
    return out


def finint_dfat_check(nome, xml_text=None, arquivo=None):
    """Busca nome na lista consolidada da Austrália (DFAT, XML oficial)."""
    nome = _require_str(nome, "nome")
    texto, erro = _local_file_or_fetch(xml_text, arquivo, "dfat")
    if erro is not None:
        return erro
    if texto is None:
        texto, erro2 = _fetch_text(
            _DFAT_XML_URL, "dfat", ("www.dfat.gov.au",), max_bytes=16 * 1024 * 1024,
        )
        if erro2 is not None:
            return erro2
    assert texto is not None
    achados = []
    for linha in _dfat_rows(texto):
        if _name_match(nome, linha["nome"]):
            linha["score"] = _score_match(nome, linha["nome"])
            achados.append(linha)
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("dfat", nome=nome, encontrados=len(achados), registros=achados)


def _seco_rows(xml_texto: str) -> list[dict[str, str]]:
    """Parse do XML consolidado suíço (SECO/SESAM)."""
    try:
        raiz = ET.fromstring(xml_texto)
    except ET.ParseError:
        return []
    out: list[dict[str, str]] = []
    for el in raiz.iter():
        local = el.tag.rsplit("}", 1)[-1].lower()
        if local not in ("sanction", "target", "person", "entity", "entry", "sanctioned"):
            continue
        nome = _direct_text(el, "name", "fullName", "entityName", "firstName")
        if not nome:
            continue
        out.append({
            "nome": nome,
            "tipo": _direct_text(el, "type", "category"),
            "regime": _direct_text(el, "regime", "sanctionRegime", "program"),
            "motivo": _direct_text(el, "reason", "justification", "remarks"),
            "registro": _xml_text(el)[:500],
        })
    return out


def finint_seco_check(nome, xml_text=None, arquivo=None):
    """Busca nome na lista consolidada suíça (SECO/SESAM, XML).

    Sem ``xml_text``/``arquivo``, tenta o XML publicado pela SECO; se o
    endereço mudar, baixe o XML na página de busca SESAM e passe o conteúdo.
    """
    nome = _require_str(nome, "nome")
    texto, erro = _local_file_or_fetch(xml_text, arquivo, "seco")
    if erro is not None:
        return erro
    if texto is None:
        return _fail(
            "seco",
            "XML da SECO não fornecido: baixe o XML consolidado na página de "
            "busca SESAM (seco.admin.ch) e passe como xml_text= ou arquivo=",
        )
    achados = []
    for linha in _seco_rows(texto):
        if _name_match(nome, linha["nome"]):
            linha["score"] = _score_match(nome, linha["nome"])
            achados.append(linha)
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("seco", nome=nome, encontrados=len(achados), registros=achados)


def _canada_rows(xml_texto: str) -> list[dict[str, str]]:
    """Parse do XML sema-lmes.xml do Canadá (bilíngue, sem namespace)."""
    try:
        raiz = ET.fromstring(xml_texto)
    except ET.ParseError:
        return []
    out: list[dict[str, str]] = []
    for el in raiz.iter():
        local = el.tag.rsplit("}", 1)[-1].lower()
        if local not in ("item", "entry", "record", "sanction"):
            continue
        nome = (
            _direct_text(el, "LastName-NomDeFamille", "EntityName-NomEntite")
            or _direct_text(el, "name", "entity")
        )
        if not nome:
            continue
        out.append({
            "nome": nome,
            "lei": _direct_text(el, "Regulation-Reglement", "Schedule-Annexe"),
            "cronograma": _direct_text(el, "DateOfListing-DateDinscription", "DateOfBirth-DateDeNaissance"),
            "registro": _xml_text(el)[:500],
        })
    return out


def finint_canada_sanctions_check(nome, xml_text=None, arquivo=None):
    """Busca nome na lista consolidada canadense (SEMA etc., XML oficial)."""
    nome = _require_str(nome, "nome")
    texto, erro = _local_file_or_fetch(xml_text, arquivo, "canada_sanctions")
    if erro is not None:
        return erro
    if texto is None:
        texto, erro2 = _fetch_text(
            _CANADA_XML_URL, "canada_sanctions", ("www.international.gc.ca",),
            max_bytes=16 * 1024 * 1024,
        )
        if erro2 is not None:
            return erro2
    assert texto is not None
    achados = []
    for linha in _canada_rows(texto):
        if _name_match(nome, linha["nome"]):
            linha["score"] = _score_match(nome, linha["nome"])
            achados.append(linha)
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("canada_sanctions", nome=nome, encontrados=len(achados), registros=achados)


def finint_eu_fsd_parse(xml_bytes):
    """Faz parse do XML da base de sanções financeiras da UE (FSD).

    Recebe os bytes do XML baixado do portal (o download exige token de
    sessão gerado no site, sem cadastro) e devolve registros normalizados.
    """
    if xml_bytes is None:
        raise ValidationError("xml_bytes é obrigatório")
    dados = xml_bytes if isinstance(xml_bytes, (bytes, bytearray)) else str(xml_bytes).encode("utf-8")
    try:
        raiz = ET.fromstring(dados)
    except ET.ParseError as exc:
        return _fail("eu_fsd", f"XML da FSD inválido: {exc}")
    registros: list[dict[str, Any]] = []
    for el in raiz.iter():
        local = el.tag.rsplit("}", 1)[-1].lower()
        if local not in ("sanctionentity", "entity", "person", "organisation"):
            continue
        nomes: list[str] = []
        for sub in el.iter():
            sublocal = sub.tag.rsplit("}", 1)[-1].lower()
            if sublocal in ("name", "wholename", "fullname", "firstname", "lastname"):
                texto = _xml_text(sub)
                if texto:
                    nomes.append(texto)
        nome = " ".join(nomes) if nomes else ""
        if not nome:
            continue
        registros.append({
            "nome": nome,
            "aliases": nomes[1:],
            "regime": _xml_find_text(el, "regulation", "legalbasis", "logicalId"),
            "fundamento": _xml_find_text(el, "remark", "reason", "justification"),
            "data_designacao": _xml_find_text(el, "designationdate", "date"),
        })
    return _ok("eu_fsd", total=len(registros), registros=registros)


def finint_eu_fsd_check(nome, xml_bytes=None, arquivo=None):
    """Busca nome na FSD da UE (a partir do XML já baixado do portal)."""
    nome = _require_str(nome, "nome")
    dados: bytes | None = None
    if xml_bytes is not None:
        dados = xml_bytes if isinstance(xml_bytes, (bytes, bytearray)) else str(xml_bytes).encode("utf-8")
    elif arquivo is not None:
        dados, erro = _read_local_bytes(arquivo, "eu_fsd")
        if erro is not None:
            return erro
    if dados is None:
        return _fail(
            "eu_fsd",
            "O download do XML da FSD exige token de sessão gerado no portal "
            "webgate.ec.europa.eu/fsd (sem cadastro): baixe o arquivo e passe "
            "como xml_bytes= ou arquivo=",
        )
    parsed = finint_eu_fsd_parse(dados)
    if not parsed["ok"]:
        return parsed
    achados = []
    for linha in parsed["registros"]:
        candidatos = [linha["nome"], *linha.get("aliases", [])]
        if any(_name_match(nome, c) for c in candidatos):
            linha["score"] = max(_score_match(nome, c) for c in candidatos)
            achados.append(linha)
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("eu_fsd", nome=nome, encontrados=len(achados), registros=achados)


def finint_fatf_jurisdiction_status(pais):
    """Classifica uma jurisdição: lista preta, lista cinzenta ou fora das listas.

    Usa o instantâneo curado do comunicado FATF de 2025-10-24; confira o
    comunicado oficial mais recente antes de decidir.
    """
    pais_txt = _require_str(pais, "país")
    chave = _norm(pais_txt)
    nome = _FATF_ALIASES.get(chave, pais_txt)
    if nome in _FATF_BLACK:
        status, lista = "lista_preta", "High-Risk Jurisdictions subject to a Call for Action"
    elif nome in _FATF_GREY:
        status, lista = "lista_cinzenta", "Jurisdictions under Increased Monitoring"
    else:
        status, lista = "fora_das_listas", ""
    return _ok(
        "fatf", pais=nome, status=status, lista=lista,
        data_comunicado=_FATF_SNAPSHOT_DATE,
        aviso="instantâneo curado de 2025-10-24; conferir o comunicado FATF mais recente",
    )


def finint_fatf_lists():
    """Listas FATF: jurisdições sob monitoramento e de alto risco (instantâneo)."""
    return _ok(
        "fatf", data_comunicado=_FATF_SNAPSHOT_DATE,
        lista_preta=list(_FATF_BLACK), lista_cinzenta=list(_FATF_GREY),
        aviso="instantâneo curado de 2025-10-24; conferir o comunicado FATF mais recente",
    )


def finint_fatf_lists_snapshot(html_comunicados):
    """Gera instantâneo local das listas do FATF a partir dos comunicados HTML."""
    if not html_comunicados:
        raise ValidationError("html_comunicados vazio")
    texto = html_comunicados if isinstance(html_comunicados, str) else str(html_comunicados)
    limpo = re.sub(r"<[^>]+>", " ", texto)
    limpo = re.sub(r"\s+", " ", limpo)
    preto: list[str] = []
    cinzento: list[str] = []
    norm_limpo = _norm(limpo)
    for secao, destino, outra in (
        ("call for action", preto, "increased monitoring"),
        ("increased monitoring", cinzento, "call for action"),
    ):
        idx = norm_limpo.find(secao)
        if idx < 0:
            continue
        fim = norm_limpo.find(outra, idx + len(secao))
        trecho_norm = norm_limpo[idx:idx + 4000] if fim < 0 else norm_limpo[idx:fim]
        for pais in list(_FATF_BLACK) + list(_FATF_GREY):
            if _norm(pais) in trecho_norm and pais not in destino:
                destino.append(pais)
    data = ""
    match = re.search(r"(20\d\d)[-/](0[1-9]|1[0-2])[-/](0[1-9]|[12]\d|3[01])", limpo)
    if match:
        data = match.group(0)
    return _ok(
        "fatf", data=data or _FATF_SNAPSHOT_DATE,
        lista_preta=preto or list(_FATF_BLACK),
        lista_cinzenta=cinzento or list(_FATF_GREY),
        fonte="comunicados HTML do FATF",
    )


def _csl_rows(csv_texto: str) -> list[dict[str, str]]:
    """Parse do CSV da Consolidated Screening List (trade.gov)."""
    linhas = _csv_rows(csv_texto)
    out: list[dict[str, str]] = []
    for linha in linhas:
        nome = _pick(linha, "name", "entity name", "nome")
        if not nome:
            continue
        out.append({
            "nome": nome,
            "lista_origem": _pick(linha, "source list", "source", "list"),
            "tipo": _pick(linha, "type", "entity type"),
            "motivo": _pick(linha, "reason", "remarks", "standard order"),
            "pais": _pick(linha, "country", "address"),
            "registro": linha,
        })
    return out


def finint_us_bis_csl_check(nome, csv_text=None, arquivo=None):
    """Busca nome na Consolidated Screening List dos EUA (Denied Persons, Entity List...)."""
    nome = _require_str(nome, "nome")
    texto, erro = _local_file_or_fetch(csv_text, arquivo, "us_bis_csl")
    if erro is not None:
        return erro
    if texto is None:
        texto, erro2 = _fetch_text(
            _CSL_CSV_URL, "us_bis_csl", ("data.trade.gov",), max_bytes=32 * 1024 * 1024,
        )
        if erro2 is not None:
            return erro2
    assert texto is not None
    achados = []
    for linha in _csl_rows(texto):
        if _name_match(nome, linha["nome"]):
            linha["score"] = _score_match(nome, linha["nome"])
            achados.append(linha)
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("us_bis_csl", nome=nome, encontrados=len(achados), registros=achados)


def finint_ddtc_debarred_check(nome, texto_lista=None, arquivo=None):
    """Busca nome/partido na lista de impedidos do DDTC (ITAR).

    A lista pública do DDTC é publicada como documento no portal
    pmddtc.state.gov; passe o texto/arquivo baixado, ou o CSV exportado.
    """
    nome = _require_str(nome, "nome")
    texto, erro = _local_file_or_fetch(texto_lista, arquivo, "ddtc")
    if erro is not None:
        return erro
    if texto is None:
        return _fail(
            "ddtc",
            "Lista do DDTC não fornecida: baixe a lista de Debarred Parties "
            "em pmddtc.state.gov e passe como texto_lista= ou arquivo=",
        )
    achados: list[dict[str, Any]] = []
    if texto.lstrip().startswith("<"):
        for linha in _seco_rows(texto):
            if _name_match(nome, linha["nome"]):
                linha["score"] = _score_match(nome, linha["nome"])
                achados.append(linha)
    else:
        for linha in _csv_rows(texto):
            candidato = _pick(linha, "name", "party", "nome", "entity")
            if candidato and _name_match(nome, candidato):
                achados.append({"nome": candidato, "score": _score_match(nome, candidato), "registro": linha})
        if not achados:
            for raw in texto.splitlines():
                if _name_match(nome, raw):
                    achados.append({"nome": raw.strip(), "score": _score_match(nome, raw)})
    achados.sort(key=lambda r: r.get("score", 0), reverse=True)
    return _ok("ddtc", nome=nome, encontrados=len(achados), registros=achados)


def finint_wb_debarred_check(nome, json_text=None, arquivo=None):
    """Busca empresa/pessoa nas firmas inidôneas do Banco Mundial."""
    nome = _require_str(nome, "nome")
    texto, erro = _local_file_or_fetch(json_text, arquivo, "wb_debarred")
    if erro is not None:
        return erro
    dados: Any = None
    if texto is None:
        dados, erro2 = _fetch_json(_WB_DEBARRED_URL, "wb_debarred", ("search.worldbank.org",))
        if erro2 is not None:
            return erro2
    else:
        try:
            dados = json.loads(texto)
        except json.JSONDecodeError as exc:
            return _fail("wb_debarred", f"JSON local inválido: {exc}")
    itens: list[Any] = []
    if isinstance(dados, dict):
        itens = dados.get("response") or dados.get("results") or dados.get("value") or []
        if isinstance(itens, dict):
            itens = itens.get("docs") or []
    elif isinstance(dados, list):
        itens = dados
    achados: list[dict[str, Any]] = []
    for item in itens:
        if not isinstance(item, dict):
            continue
        candidato = _pick(item, "firmName", "firm_name", "name", "nome", "entityName")
        if candidato and _name_match(nome, candidato):
            achados.append({
                "nome": candidato,
                "motivo": _pick(item, "grounds", "reason", "sanction", "motivo"),
                "periodo": _pick(item, "periodOfDebarment", "debarmentPeriod", "fromDate", "periodo"),
                "score": _score_match(nome, candidato),
                "registro": item,
            })
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("wb_debarred", nome=nome, encontrados=len(achados), registros=achados)


def finint_mdb_debarred_check(nome, dados_por_banco=None):
    """Busca nome nas listas de inidôneos dos bancos multilaterais (AfDB/ADB/IDB/EBRD).

    Cada banco publica sua lista em formato próprio (CSV/PDF); passe os
    conteúdos já baixados em ``dados_por_banco`` (``{"afdb": texto_csv, ...}``).
    """
    nome = _require_str(nome, "nome")
    if not dados_por_banco:
        return _fail(
            "mdb_debarred",
            "Listas dos MDBs não fornecidas: baixe as listas de inidôneos de "
            "AfDB, ADB, IDB e EBRD e passe em dados_por_banco={'afdb': csv, ...}",
        )
    achados: list[dict[str, Any]] = []
    for banco, conteudo in dados_por_banco.items():
        if not conteudo:
            continue
        for linha in _csv_rows(str(conteudo)):
            candidato = _pick(linha, "name", "firm", "entity", "nome", "company")
            if candidato and _name_match(nome, candidato):
                achados.append({
                    "nome": candidato, "banco": banco,
                    "motivo": _pick(linha, "reason", "grounds", "sanction"),
                    "score": _score_match(nome, candidato), "registro": linha,
                })
        if not achados:
            for raw in str(conteudo).splitlines():
                if _name_match(nome, raw) and not any(a["nome"] == raw.strip() for a in achados):
                    achados.append({"nome": raw.strip(), "banco": banco, "score": _score_match(nome, raw)})
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("mdb_debarred", nome=nome, encontrados=len(achados), registros=achados)


def _un_rows(xml_texto: str) -> list[dict[str, str]]:
    """Parse do XML consolidado do Conselho de Segurança da ONU."""
    try:
        raiz = ET.fromstring(xml_texto)
    except ET.ParseError:
        return []
    out: list[dict[str, str]] = []
    for el in raiz.iter():
        local = el.tag.rsplit("}", 1)[-1].lower()
        if local not in ("individual", "entity"):
            continue
        partes_nome = [
            _direct_text(el, "FIRST_NAME"), _direct_text(el, "SECOND_NAME"),
            _direct_text(el, "THIRD_NAME"), _direct_text(el, "FOURTH_NAME"),
        ]
        nome = " ".join(p for p in partes_nome if p).strip()
        if not nome:
            nome = _direct_text(el, "NAME")
        if not nome:
            continue
        out.append({
            "nome": nome.strip(),
            "tipo": local,
            "regime": _direct_text(el, "UN_LIST_TYPE"),
            "motivo": _direct_text(el, "COMMENTS1"),
            "registro": _xml_text(el)[:500],
        })
    return out


def finint_sanctions_multi_screen(nome):
    """Triagem única de um nome em OFAC, UK, UE, ONU, DFAT, SECO, Canadá e CSL.

    Cada lista é baixada do publicador oficial; se uma lista falhar, ela é
    registrada em ``falhas`` e as demais continuam.
    """
    nome = _require_str(nome, "nome")
    por_lista: dict[str, list[dict[str, Any]]] = {}
    falhas: dict[str, str] = {}
    total = 0

    def _coleta(chave: str, fn: Callable[[], dict[str, Any]]) -> None:
        nonlocal total
        try:
            out = fn()
        except ValidationError as exc:
            falhas[chave] = str(exc)
            return
        if out.get("ok"):
            registros = out.get("registros") or []
            por_lista[chave] = registros
            total += len(registros)
        else:
            falhas[chave] = out.get("error", "falha desconhecida")

    _coleta("ofac", lambda: finint_ofac_consolidated_check(nome))
    _coleta("uk", lambda: finint_uk_sanctions_check(nome))
    _coleta("dfat", lambda: finint_dfat_check(nome))
    _coleta("canada", lambda: finint_canada_sanctions_check(nome))
    _coleta("csl", lambda: finint_us_bis_csl_check(nome))

    def _un() -> dict[str, Any]:
        texto, erro = _fetch_text(_UN_XML_URL, "onu", ("scsanctions.un.org",), max_bytes=16 * 1024 * 1024)
        if erro is not None:
            return erro
        assert texto is not None
        achados = []
        for linha in _un_rows(texto):
            if _name_match(nome, linha["nome"]):
                linha["score"] = _score_match(nome, linha["nome"])
                achados.append(linha)
        return _ok("onu", nome=nome, encontrados=len(achados), registros=achados)

    _coleta("onu", _un)
    _coleta("ue_fsd", lambda: finint_eu_fsd_check(nome))
    _coleta("seco", lambda: finint_seco_check(nome))
    return _ok(
        "sanctions_multi", nome=nome, total=total, por_lista=por_lista,
        listas_consultadas=sorted(por_lista.keys()), falhas=falhas,
    )


def finint_sanctions_match_explain(nome_consultado, registro):
    """Explica um casamento de sanção: score, campos que casaram, aliases."""
    nome = _require_str(nome_consultado, "nome_consultado")
    if not isinstance(registro, dict):
        raise ValidationError("registro deve ser um dicionário")
    campos: list[str] = []
    melhor = 0.0
    melhor_campo = ""
    for chave, valor in registro.items():
        if isinstance(valor, str) and valor.strip():
            score = _score_match(nome, valor)
            if score > melhor:
                melhor, melhor_campo = score, chave
            if _name_match(nome, valor):
                campos.append(chave)
    aliases = registro.get("aliases") or registro.get("aka") or []
    if isinstance(aliases, str):
        aliases = [aliases]
    veredito = "provável casamento" if melhor >= 90 else ("casamento possível" if melhor >= 70 else "casamento fraco")
    return _ok(
        "sanctions_match", nome_consultado=nome, score=round(melhor, 1),
        campos=campos, campo_melhor=melhor_campo, aliases=list(aliases),
        veredito=veredito,
        aviso="confirme o casamento no documento oficial da lista antes de decidir",
    )


def finint_sanctions_list_freshness(metadados=None):
    """Verifica a idade de cada lista local e sinaliza as desatualizadas.

    ``metadados``: ``{"ofac": "2026-12-01", ...}`` com a data da cópia local.
    Sem metadados, devolve o guia de onde obter cada lista.
    """
    guias = {
        "ofac": _OFAC_BASE + "/SDN.CSV",
        "uk": _UK_CSV_URL,
        "dfat": _DFAT_XML_URL,
        "canada": _CANADA_XML_URL,
        "csl": _CSL_CSV_URL,
        "onu": _UN_XML_URL,
        "ue_fsd": _FSD_URL + " (token de sessão no portal)",
        "seco": "seco.admin.ch — busca SESAM",
    }
    hoje = date.today()
    out: dict[str, Any] = {}
    for lista, fonte in guias.items():
        data_txt = (metadados or {}).get(lista)
        if not data_txt:
            out[lista] = {"data": None, "idade_dias": None, "desatualizada": None, "fonte": fonte}
            continue
        try:
            data = datetime.strptime(str(data_txt)[:10], "%Y-%m-%d").date()
        except ValueError:
            out[lista] = {"data": data_txt, "idade_dias": None, "desatualizada": None, "fonte": fonte}
            continue
        idade = (hoje - data).days
        out[lista] = {"data": str(data), "idade_dias": idade, "desatualizada": idade > 30, "fonte": fonte}
    return _ok("sanctions_freshness", listas=out)


def finint_sanctions_alias_variants(nome):
    """Gera variantes de um nome para melhorar a triagem (ordem, acento, iniciais)."""
    nome = _require_str(nome, "nome")
    variantes: set[str] = {nome, _norm(nome)}
    partes = nome.replace(",", " ").split()
    if len(partes) >= 2:
        variantes.add(" ".join(reversed(partes)))
        variantes.add(f"{partes[-1]} {partes[0]}")
        variantes.add(f"{partes[0][0]}. {' '.join(partes[1:])}")
        variantes.add(" ".join(p[0] + "." for p in partes[:-1]) + " " + partes[-1])
    sem_acento = unicodedata.normalize("NFKD", nome).encode("ascii", "ignore").decode("ascii")
    variantes.add(sem_acento)
    variantes.discard("")
    return _ok("offline", nome=nome, variantes=sorted(variantes))


def finint_icij_pep_crosscheck(nome):
    """Cruza um nome entre ICIJ Offshore Leaks e sanções (OFAC): sinal de exposição.

    A busca do ICIJ é feita na página pública de resultados; PEP/sanções
    vêm da triagem OFAC. Resultado é sinal, nunca prova.
    """
    nome = _require_str(nome, "nome")
    em_offshore = False
    offshore: list[str] = []
    url = "https://offshoreleaks.icij.org/search?" + urlencode({"q": nome})
    texto, erro = _fetch_text(url, "icij", ("offshoreleaks.icij.org",))
    if erro is None and texto:
        limpo = re.sub(r"<[^>]+>", " ", texto)
        if _norm(nome).split() and all(t in _norm(limpo) for t in _norm(nome).split()[:2]):
            em_offshore = True
            offshore = [m.strip() for m in re.findall(r"[A-Z][A-Za-z .'-]{3,60}", limpo) if _name_match(nome, m)][:5]
    ofac = finint_ofac_consolidated_check(nome)
    em_sancoes = bool(ofac.get("ok") and ofac.get("encontrados"))
    return _ok(
        "icij_pep", nome=nome, em_offshore=em_offshore, em_sancoes=em_sancoes,
        em_pep=None, offshore=offshore,
        resumo="exposição offshore" if em_offshore else ("em sanções" if em_sancoes else "sem sinais nas fontes consultadas"),
        aviso="PEP (OpenSanctions) exige chave gratuita; confira PEP na base pública do provedor",
    )


# ---------------------------------------------------------------------------
# Empresas, registros e beneficiários
# ---------------------------------------------------------------------------

def finint_lei_validate(lei):
    """Valida a estrutura e o dígito verificador (ISO 17442) de um LEI, offline."""
    if not isinstance(lei, str) or not lei.strip():
        raise ValidationError("LEI vazio")
    codigo = lei.strip().upper()
    if not _LEI_RE.fullmatch(codigo):
        return _ok("offline", lei=codigo, valido=False, motivo="formato inválido: esperado 20 caracteres alfanuméricos (ISO 17442)")
    corpo, digitos = codigo[:18], codigo[18:]
    convertido = ""
    for char in corpo:
        convertido += str(int(char, 36)) if char.isdigit() else str(ord(char) - 55)
    resto = 0
    for digito in convertido:
        resto = (resto * 10 + int(digito)) % 97
    esperado = 98 - resto
    valido = f"{esperado:02d}" == digitos
    return _ok(
        "offline", lei=codigo, valido=valido,
        motivo="dígito verificador confere (ISO 17442 mod 97)" if valido else "dígito verificador não confere",
    )


def finint_gleif_search(nome, pais=None):
    """Busca empresas por nome na GLEIF (retorna LEI, razão social, país, status)."""
    nome = _require_str(nome, "nome")
    params = {"filter[entity.legalName]": nome, "page[size]": 10}
    if pais:
        params["filter[entity.legalAddress.country]"] = pais.strip().upper()
    url = "https://api.gleif.org/api/v1/lei-records?" + urlencode(params)
    dados, erro = _fetch_json(url, "gleif", ("api.gleif.org",))
    if erro is not None:
        return erro
    empresas: list[dict[str, Any]] = []
    for item in (dados or {}).get("data") or []:
        attrs = item.get("attributes") or {}
        entidade = attrs.get("entity") or {}
        empresas.append({
            "lei": attrs.get("lei"),
            "razao_social": (entidade.get("legalName") or {}).get("name"),
            "pais": (entidade.get("legalAddress") or {}).get("country"),
            "status": (attrs.get("registration") or {}).get("status"),
            "categoria": (entidade.get("category") or ""),
        })
    return _ok("gleif", nome=nome, encontrados=len(empresas), empresas=empresas)


def finint_lei_relationships(lei):
    """Consulta relações de uma entidade na GLEIF (matriz, filiais, controle)."""
    valido = finint_lei_validate(lei)
    if not valido.get("valido"):
        return _fail("gleif", f"LEI inválido: {valido.get('motivo')}")
    codigo = lei.strip().upper()
    url = f"https://api.gleif.org/api/v1/lei-records/{codigo}"
    dados, erro = _fetch_json(url, "gleif", ("api.gleif.org",))
    if erro is not None:
        return erro
    item = (dados or {}).get("data") or {}
    rels = item.get("relationships") or {}
    def _id(rel: Any) -> str:
        if isinstance(rel, dict):
            return str((rel.get("data") or {}).get("id") or "")
        return ""
    return _ok(
        "gleif", lei=codigo,
        matriz_direta=_id(rels.get("direct-parent")),
        matriz_final=_id(rels.get("ultimate-parent")),
        filiais_diretas=[str(c.get("id")) for c in ((rels.get("direct-children") or {}).get("data") or []) if isinstance(c, dict)],
        filiais_finais=[str(c.get("id")) for c in ((rels.get("ultimate-children") or {}).get("data") or []) if isinstance(c, dict)],
        registro=item.get("attributes") or {},
    )


def finint_company_vat_check(pais, numero_iva):
    """Valida número de IVA intracomunitário na UE (VIES, SOAP público)."""
    pais_txt = _require_str(pais, "país")
    if not _ISO2_RE.fullmatch(pais_txt):
        raise ValidationError("país inválido: esperado código ISO2 (ex.: DE)")
    numero = _require_str(numero_iva, "número de IVA")
    numero = re.sub(r"\s+", "", numero)
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soap:Body>"
        '<checkVat xmlns="urn:ec.europa.eu:taxud:vies:services:checkVat:types">'
        f"<countryCode>{pais_txt.upper()}</countryCode>"
        f"<vatNumber>{numero}</vatNumber>"
        "</checkVat></soap:Body></soap:Envelope>"
    )
    resultado, erro = _get(
        "https://ec.europa.eu/taxation_customs/vies/services/checkVatService",
        "vies", ("ec.europa.eu",), method="POST",
        headers={"Content-Type": "text/xml; charset=utf-8", "Accept": "text/xml"},
        body=envelope.encode("utf-8"),
    )
    if erro is not None:
        return erro
    assert resultado is not None
    try:
        raiz = ET.fromstring(resultado.body)
    except ET.ParseError as exc:
        return _fail("vies", f"VIES devolveu XML inválido: {exc}")
    texto = ET.tostring(raiz, encoding="unicode")
    valido_txt = _xml_find_text(raiz, "valid").lower()
    return _ok(
        "vies", pais=pais_txt.upper(), numero_iva=numero,
        valido=valido_txt == "true",
        nome=_xml_find_text(raiz, "name"),
        endereco=_xml_find_text(raiz, "address"),
        resposta=texto[:2000],
    )


def finint_company_registry_pl(nip_ou_krs):
    """Consulta empresa no registro polonês KRS por NIP (10 dígitos) ou KRS."""
    valor = _require_str(nip_ou_krs, "NIP ou KRS")
    digitos = re.sub(r"\D", "", valor)
    if len(digitos) == 10:
        url = "https://api-krs.ms.gov.pl/api/krs/OdpisAktualny?" + urlencode(
            {"rejestr": "P", "nip": digitos, "format": "json"}
        )
    else:
        url = "https://api-krs.ms.gov.pl/api/krs/OdpisAktualny/" + quote(digitos) + "?" + urlencode(
            {"rejestr": "P", "format": "json"}
        )
    dados, erro = _fetch_json(url, "krs", ("api-krs.ms.gov.pl",))
    if erro is not None:
        return erro
    odpis = (dados or {}).get("odpis") or dados or {}
    dados_empresa = odpis.get("dane") or {}
    return _ok(
        "krs", consulta=valor,
        razao_social=_pick(dados_empresa, "nazwa", "firma"),
        situacao=_pick(dados_empresa, "stan", "status"),
        endereco=_pick(dados_empresa, "adres", "siedziba"),
        registro=dados_empresa if isinstance(dados_empresa, dict) else {},
    )


def finint_company_registry_cz(ico):
    """Consulta empresa no registro checo ARES por IČO (8 dígitos)."""
    valor = _require_str(ico, "IČO")
    digitos = re.sub(r"\D", "", valor)
    if len(digitos) != 8:
        raise ValidationError("IČO inválido: esperado 8 dígitos")
    url = f"https://ares.gov.cz/ekonomicke-subjekty-v-be/rest/ekonomicke-subjekty/{digitos}"
    dados, erro = _fetch_json(url, "ares", ("ares.gov.cz",))
    if erro is not None:
        return erro
    return _ok(
        "ares", ico=digitos,
        razao_social=_pick(dados or {}, "obchodniJmeno"),
        orgaos=_pick(dados or {}, "pravniForma"),
        situacao=_pick(dados or {}, "stavZdroje"),
        endereco=str((dados or {}).get("sidlo") or ""),
        registro=dados or {},
    )


def finint_company_registry_hk(nome_ou_brn, dados=None, arquivo=None):
    """Consulta empresa no registro de Hong Kong por nome/BRN.

    O Companies Registry publica os dados via data.gov.hk; passe o JSON/CSV
    exportado (``dados``/``arquivo``) ou deixe a busca localizar o conjunto
    no portal de dados abertos.
    """
    consulta = _require_str(nome_ou_brn, "nome ou BRN")
    texto, erro = _local_file_or_fetch(dados, arquivo, "hk_companies")
    if erro is not None:
        return erro
    linhas: list[dict[str, str]] = []
    if texto is None:
        conjuntos, erro2 = _ckan_search("data.gov.hk", "hk_companies", "companies registry", linhas=5)
        if erro2 is not None:
            return erro2
        achado = False
        for conjunto in conjuntos:
            for recurso in conjunto.get("resources") or []:
                if str(recurso.get("format") or "").upper() not in ("CSV", "JSON"):
                    continue
                url = recurso.get("url") or ""
                if not url:
                    continue
                corpo, erro3 = _get(url, "hk_companies", ("data.gov.hk", "api.data.gov.hk"), max_bytes=32 * 1024 * 1024)
                if erro3 is not None:
                    continue
                assert corpo is not None
                corpo_txt = corpo.body.decode("utf-8", errors="replace")
                linhas = _csv_rows(corpo_txt) if corpo_txt.lstrip().startswith(('"',)) or "," in corpo_txt[:200] else []
                if not linhas:
                    try:
                        dados_json = json.loads(corpo_txt)
                        itens = dados_json if isinstance(dados_json, list) else dados_json.get("result") or dados_json.get("records") or []
                        linhas = [{str(k).lower(): str(v) for k, v in it.items()} for it in itens if isinstance(it, dict)]
                    except json.JSONDecodeError:
                        linhas = []
                achado = True
                break
            if achado:
                break
        if not linhas:
            return _fail(
                "hk_companies",
                "Nenhum recurso do Companies Registry localizado em data.gov.hk; "
                "baixe o export oficial e passe como dados= ou arquivo=",
            )
    else:
        try:
            dados_json = json.loads(texto)
            itens = dados_json if isinstance(dados_json, list) else dados_json.get("result") or dados_json.get("records") or []
            linhas = [{str(k).lower(): str(v) for k, v in it.items()} for it in itens if isinstance(it, dict)]
        except json.JSONDecodeError:
            linhas = _csv_rows(texto)
    achados: list[dict[str, Any]] = []
    for linha in linhas:
        candidato = _pick(linha, "company name", "name", "nome", "company_name", "eng company name")
        brn = _pick(linha, "brn", "business registration number", "cr no", "company number")
        if (candidato and _name_match(consulta, candidato)) or (brn and _norm(consulta) == _norm(brn)):
            achados.append({
                "nome": candidato, "brn": brn,
                "situacao": _pick(linha, "status", "company status", "remarks"),
                "tipo": _pick(linha, "type", "company type"),
                "score": _score_match(consulta, candidato) if candidato else 100.0,
                "registro": linha,
            })
    achados.sort(key=lambda r: r["score"], reverse=True)
    return _ok("hk_companies", consulta=consulta, encontrados=len(achados), empresas=achados)


def finint_receita_cnpj_bulk_lookup(cnpj, pasta_base):
    """Busca CNPJ na base em massa da Receita Federal (arquivos ZIP por UF, local)."""
    digitos = _cnpj_digits(cnpj)
    pasta = Path(pasta_base)
    if not pasta.is_dir():
        return _fail("receita_cnpj_bulk", f"pasta base inexistente: {pasta_base}")
    zips = sorted(pasta.rglob("*.zip")) + sorted(pasta.rglob("*.ZIP"))
    if not zips:
        return _fail("receita_cnpj_bulk", f"nenhum ZIP da base do CNPJ em {pasta_base}")
    for caminho in zips:
        try:
            with zipfile.ZipFile(caminho) as zf:
                for nome in zf.namelist():
                    if not nome.lower().endswith((".csv", ".txt")):
                        continue
                    with zf.open(nome) as fh:
                        conteudo = fh.read().decode("utf-8", errors="replace")
                    for linha in conteudo.splitlines():
                        if digitos in re.sub(r"\D", "", linha):
                            campos = [c.strip() for c in re.split(r"[;\t,]", linha)]
                            return _ok(
                                "receita_cnpj_bulk", cnpj=digitos, arquivo=str(caminho),
                                registro={"linha": linha.strip(), "campos": campos},
                            )
        except zipfile.BadZipFile:
            continue
    return _ok("receita_cnpj_bulk", cnpj=digitos, encontrado=False, registro=None)


def finint_bndes_financiamento_search(nome_ou_cnpj, arquivo_csv=None):
    """Busca financiamentos do BNDES por beneficiário/CNPJ (dados abertos, CKAN)."""
    consulta = _require_str(nome_ou_cnpj, "nome ou CNPJ")
    linhas: list[dict[str, str]] | None = None
    if arquivo_csv is not None:
        texto, erro = _read_local(arquivo_csv, "bndes")
        if erro is not None:
            return erro
        linhas = _csv_rows(texto or "")
    else:
        linhas, erro = _ckan_csv_resource("dadosabertos.bndes.gov.br", "bndes", "Operações de Financiamento")
        if erro is not None:
            return erro
    assert linhas is not None
    achados: list[dict[str, Any]] = []
    for linha in linhas:
        texto_linha = " ".join(linha.values())
        digitos = re.sub(r"\D", "", consulta)
        if _name_match(consulta, texto_linha) or (digitos and _norm(digitos) in _norm(texto_linha)):
            achados.append({
                "beneficiario": _pick(linha, "cliente", "beneficiário", "beneficiario", "nome"),
                "valor": _pick_num(linha, "valor", "valor contratado", "valor financiado"),
                "programa": _pick(linha, "produto", "programa", "modalidade"),
                "ano": _pick(linha, "ano", "ano contratação", "data contratação"),
                "registro": linha,
            })
    return _ok("bndes", consulta=consulta, encontrados=len(achados), operacoes=achados)


def finint_susep_insurer_profile(nome_ou_cnpj, arquivo_csv=None):
    """Perfil de uma seguradora nos dados abertos da SUSEP."""
    consulta = _require_str(nome_ou_cnpj, "nome ou CNPJ")
    linhas: list[dict[str, str]] | None = None
    if arquivo_csv is not None:
        texto, erro = _read_local(arquivo_csv, "susep")
        if erro is not None:
            return erro
        linhas = _csv_rows(texto or "")
    else:
        linhas, erro = _ckan_csv_resource("dados.gov.br", "susep", "SUSEP cadastro seguradoras")
        if erro is not None:
            return erro
    assert linhas is not None
    for linha in linhas:
        texto_linha = " ".join(linha.values())
        if _name_match(consulta, texto_linha):
            return _ok(
                "susep", consulta=consulta,
                nome=_pick(linha, "nome", "seguradora", "razão social", "razao social"),
                ramos=_pick(linha, "ramos", "ramo"),
                situacao=_pick(linha, "situação", "situacao", "status"),
                premios=_pick_num(linha, "prêmios", "premios", "prêmio emitido"),
                registro=linha,
            )
    return _ok("susep", consulta=consulta, encontrado=False, registro=None)


def finint_susep_open_data_summary(arquivo_csv, ramo=None, uf=None):
    """Resume bases anonimizadas de seguros (auto/rural/compreensivo) por ramo e UF."""
    texto, erro = _read_local(arquivo_csv, "susep")
    if erro is not None:
        return erro
    linhas = _csv_rows(texto or "")
    total_premio = 0.0
    total_sinistro = 0.0
    por_uf: dict[str, dict[str, float]] = {}
    por_ramo: dict[str, dict[str, float]] = {}
    contagem = 0
    for linha in linhas:
        ramo_linha = _pick(linha, "ramo", "grupo")
        uf_linha = _pick(linha, "uf", "estado").upper()
        if ramo and _norm(ramo) not in _norm(ramo_linha):
            continue
        if uf and uf.strip().upper() != uf_linha:
            continue
        premio = _pick_num(linha, "prêmio", "premio", "prêmios emitidos", "premio emitido") or 0.0
        sinistro = _pick_num(linha, "sinistro", "sinistros", "sinistros ocorridos") or 0.0
        total_premio += premio
        total_sinistro += sinistro
        contagem += 1
        for chave, alvo in ((uf_linha, por_uf), (ramo_linha or "sem ramo", por_ramo)):
            slot = alvo.setdefault(chave, {"premio": 0.0, "sinistro": 0.0, "registros": 0})
            slot["premio"] += premio
            slot["sinistro"] += sinistro
            slot["registros"] += 1
    sinistralidade = (total_sinistro / total_premio) if total_premio else None
    return _ok(
        "susep", registros=contagem, total_premio=round(total_premio, 2),
        total_sinistro=round(total_sinistro, 2),
        sinistralidade=round(sinistralidade, 4) if sinistralidade is not None else None,
        por_uf=por_uf, por_ramo=por_ramo,
    )


def _ifdata_fetch(recurso, filtro=None):
    """Consulta OData do IF.data (Olinda) e devolve a lista ``value``."""
    base = "https://olinda.bcb.gov.br/olinda/servico/IFDATA/versao/v1/odata"
    params = {"$format": "json", "$top": 100}
    if filtro:
        params["$filter"] = filtro
    url = f"{base}/{recurso}?{urlencode(params)}"
    dados, erro = _fetch_json(url, "bcb_ifdata", ("olinda.bcb.gov.br",))
    if erro is not None:
        return None, erro
    if not isinstance(dados, dict):
        return None, _fail("bcb_ifdata", "IF.data devolveu resposta inesperada")
    return dados.get("value") or [], None


def finint_bcb_ifdata_bank_profile(codigo_banco):
    """Perfil contábil de um banco no IF.data (ativo, patrimônio, carteira)."""
    codigo = _require_str(codigo_banco, "código do banco")
    cadastro, erro = _ifdata_fetch("IfDataCadastro")
    if erro is not None:
        return erro
    perfil: dict[str, Any] | None = None
    for item in cadastro or []:
        texto_item = " ".join(str(v) for v in item.values())
        if codigo.strip().lower() in texto_item.lower():
            perfil = item
            break
    if perfil is None:
        return _ok("bcb_ifdata", codigo_banco=codigo, encontrado=False, perfil=None)
    valores, erro2 = _ifdata_fetch("IfDataValores")
    if erro2 is not None:
        return erro2
    indicadores: list[dict[str, Any]] = []
    codigo_norm = _norm(codigo)
    for item in valores or []:
        texto_item = " ".join(str(v) for v in item.values())
        if codigo_norm in _norm(texto_item):
            indicadores.append(item)
    return _ok(
        "bcb_ifdata", codigo_banco=codigo, encontrado=True, perfil=perfil,
        indicadores=indicadores[:50], total_indicadores=len(indicadores),
    )


def finint_bcb_ifdata_bank_compare(codigos):
    """Compara indicadores de dois ou mais bancos no IF.data."""
    if not codigos or len(codigos) < 2:
        raise ValidationError("informe ao menos dois códigos de banco")
    tabela: list[dict[str, Any]] = []
    for codigo in codigos:
        out = finint_bcb_ifdata_bank_profile(codigo)
        if not out.get("ok"):
            return out
        tabela.append({
            "codigo_banco": codigo,
            "encontrado": out.get("encontrado"),
            "perfil": out.get("perfil"),
            "total_indicadores": out.get("total_indicadores", 0),
        })
    return _ok("bcb_ifdata", bancos=tabela)


def finint_ubo_graph(empresa, dados_bods=None, arquivo_bods=None):
    """Monta grafo de beneficiário final combinando OpenOwnership + relações GLEIF.

    ``dados_bods``/``arquivo_bods``: JSON BODS (Beneficial Ownership Data
    Standard) baixado do OpenOwnership; sem ele, o grafo usa só a GLEIF.
    """
    empresa_txt = _require_str(empresa, "empresa")
    gleif = finint_gleif_search(empresa_txt)
    nos: list[dict[str, Any]] = []
    arestas: list[dict[str, Any]] = []
    if gleif.get("ok"):
        for emp in gleif.get("empresas") or []:
            nos.append({"id": emp.get("lei") or emp.get("razao_social"), "tipo": "empresa", "nome": emp.get("razao_social"), "lei": emp.get("lei"), "pais": emp.get("pais")})
            if emp.get("lei"):
                rels = finint_lei_relationships(emp["lei"])
                if rels.get("ok"):
                    for alvo, tipo in ((rels.get("matriz_direta"), "controlada_por"), (rels.get("matriz_final"), "controlada_por_final")):
                        if alvo:
                            arestas.append({"de": emp.get("lei"), "para": alvo, "tipo": tipo})
                    for filho in rels.get("filiais_diretas") or []:
                        arestas.append({"de": emp.get("lei"), "para": filho, "tipo": "controla"})
    beneficiarios: list[dict[str, Any]] = []
    texto_bods = dados_bods
    if texto_bods is None and arquivo_bods is not None:
        texto_bods, erro = _read_local(arquivo_bods, "openownership")
        if erro is not None:
            return erro
    if texto_bods:
        try:
            bods = json.loads(texto_bods)
        except json.JSONDecodeError as exc:
            return _fail("openownership", f"JSON BODS inválido: {exc}")
        declaracoes = bods if isinstance(bods, list) else bods.get("statements") or []
        for dec in declaracoes:
            if not isinstance(dec, dict):
                continue
            sujeito = (dec.get("subject") or {}).get("name") or (dec.get("subject") or {}).get("id") or ""
            interessado = (dec.get("interestedParty") or {}).get("name") or ""
            if _name_match(empresa_txt, str(sujeito)) or _name_match(empresa_txt, str(interessado)):
                beneficiarios.append({
                    "empresa": sujeito, "beneficiario": interessado,
                    "participacao": (dec.get("interest") or {}).get("share"),
                    "tipo": dec.get("statementType"),
                })
                nos.append({"id": interessado, "tipo": "pessoa", "nome": interessado})
                arestas.append({"de": sujeito, "para": interessado, "tipo": "beneficiario_final"})
    return _ok(
        "ubo", empresa=empresa_txt, nos=nos, arestas=arestas,
        beneficiarios=beneficiarios,
        aviso="beneficiário final só aparece com dados BODS do OpenOwnership ou relações GLEIF",
    )


def finint_company_timeline(cnpj_ou_ticker):
    """Linha do tempo de eventos de uma empresa a partir de documentos CVM/SEC.

    CNPJ (14 dígitos) usa a CVM; ticker (letras) usa a SEC.
    """
    alvo = _require_str(cnpj_ou_ticker, "CNPJ ou ticker")
    eventos: list[dict[str, Any]] = []
    if re.fullmatch(r"\d{14}", re.sub(r"\D", "", alvo)):
        cvm = finint_cvm_company_filings(alvo)
        if not cvm.get("ok"):
            return cvm
        for doc in cvm.get("documentos") or []:
            eventos.append({"data": doc.get("data"), "tipo": doc.get("tipo"), "fonte": "CVM", "detalhe": doc})
    else:
        sec = finint_sec_submissions(alvo)
        if not sec.get("ok"):
            return sec
        for envio in sec.get("envios") or []:
            eventos.append({"data": envio.get("data"), "tipo": envio.get("formulario"), "fonte": "SEC", "detalhe": envio})
    eventos.sort(key=lambda e: str(e.get("data") or ""))
    return _ok("company_timeline", alvo=alvo, eventos=eventos)


def finint_due_diligence_report(nome_ou_cnpj):
    """Relatório de due diligence com fontes públicas: sanções, inidôneos, offshore, CVM."""
    alvo = _require_str(nome_ou_cnpj, "nome ou CNPJ")
    ofac = finint_ofac_consolidated_check(alvo)
    uk = finint_uk_sanctions_check(alvo)
    wb = finint_wb_debarred_check(alvo)
    secoes: dict[str, Any] = {
        "ofac": {"encontrados": ofac.get("encontrados") if ofac.get("ok") else None, "erro": None if ofac.get("ok") else ofac.get("error")},
        "uk": {"encontrados": uk.get("encontrados") if uk.get("ok") else None, "erro": None if uk.get("ok") else uk.get("error")},
        "banco_mundial_inidoneos": {"encontrados": wb.get("encontrados") if wb.get("ok") else None, "erro": None if wb.get("ok") else wb.get("error")},
    }
    if re.fullmatch(r"\d{14}", re.sub(r"\D", "", alvo)):
        cvm = finint_cvm_sanctioned_search(alvo)
        secoes["cvm_sancionadores"] = {"encontrados": cvm.get("encontrados") if cvm.get("ok") else None, "erro": None if cvm.get("ok") else cvm.get("error")}
        gleif = {"encontrados": None}
    else:
        gleif = finint_gleif_search(alvo)
        secoes["gleif"] = {"encontrados": gleif.get("encontrados") if gleif.get("ok") else None, "erro": None if gleif.get("ok") else gleif.get("error")}
    sinais = sum(1 for s in secoes.values() if isinstance(s.get("encontrados"), int) and s["encontrados"] > 0)
    return _ok(
        "due_diligence", alvo=alvo, secoes=secoes, sinais_encontrados=sinais,
        veredito="sinais encontrados — confirmar em cada documento oficial" if sinais else "nenhum sinal nas fontes consultadas",
        aviso="relatório de indícios com dados públicos; não é prova nem parecer jurídico",
    )


# ---------------------------------------------------------------------------
# CVM e SEC — mercado de capitais
# ---------------------------------------------------------------------------

_CVM_HOST = "dados.cvm.gov.br"


def _cvm_rows(termo_busca, source="cvm"):
    """Localiza um conjunto CVM no CKAN e devolve suas linhas CSV."""
    return _ckan_csv_resource(_CVM_HOST, source, termo_busca)


def finint_cvm_company_profile(cnpj_ou_nome):
    """Dados cadastrais de companhia aberta (CNPJ, situação, setor, códigos)."""
    alvo = _require_str(cnpj_ou_nome, "CNPJ ou nome")
    linhas, erro = _cvm_rows("companhias abertas cadastro")
    if erro is not None:
        return erro
    assert linhas is not None
    digitos = re.sub(r"\D", "", alvo)
    for linha in linhas:
        texto_linha = " ".join(linha.values())
        if (digitos and digitos in re.sub(r"\D", "", texto_linha)) or _name_match(alvo, texto_linha):
            return _ok(
                "cvm", consulta=alvo,
                cnpj=_pick(linha, "cnpj_cia", "cnpj"),
                denominacao=_pick(linha, "denom_social", "denominação social", "nome"),
                situacao=_pick(linha, "sit", "situação"),
                setor=_pick(linha, "setor_ativ", "setor"),
                perfil=linha,
            )
    return _ok("cvm", consulta=alvo, encontrado=False, perfil=None)


def finint_cvm_company_filings(cnpj, tipo=None, ano=None):
    """Lista documentos entregues (DFP, ITR, FRE, FCA, IPE) de uma companhia."""
    digitos = _cnpj_digits(cnpj)
    tipos = [tipo.strip().upper()] if tipo else ["DFP", "ITR", "FRE", "FCA", "IPE"]
    documentos: list[dict[str, Any]] = []
    for tipo_doc in tipos:
        linhas, erro = _cvm_rows(f"{tipo_doc} companhias abertas")
        if erro is not None:
            return erro
        assert linhas is not None
        for linha in linhas:
            if digitos not in re.sub(r"\D", "", " ".join(linha.values())):
                continue
            data_doc = _pick(linha, "data_doc", "dt_doc", "data", "data_entrega")
            if ano and str(ano) not in data_doc:
                continue
            documentos.append({
                "tipo": tipo_doc,
                "data": data_doc,
                "versao": _pick(linha, "versao", "versão"),
                "link": _pick(linha, "link", "url"),
                "registro": linha,
            })
    documentos.sort(key=lambda d: str(d.get("data") or ""), reverse=True)
    return _ok("cvm", cnpj=digitos, documentos=documentos)


def finint_cvm_sanctioned_search(nome):
    """Busca pessoas/empresas em atos declaratórios e processos sancionadores da CVM."""
    alvo = _require_str(nome, "nome")
    linhas, erro = _cvm_rows("processos sancionadores atos declaratórios")
    if erro is not None:
        return erro
    assert linhas is not None
    achados: list[dict[str, Any]] = []
    for linha in linhas:
        texto_linha = " ".join(linha.values())
        if _name_match(alvo, texto_linha):
            achados.append({
                "nome": _pick(linha, "nome", "acusado", "interessado"),
                "tipo": _pick(linha, "tipo", "tipo processo"),
                "data": _pick(linha, "data", "data julgamento"),
                "penalidade": _pick(linha, "penalidade", "decisão", "decisao"),
                "registro": linha,
            })
    return _ok("cvm", nome=alvo, encontrados=len(achados), processos=achados)


def finint_cvm_recompra_check(cnpj):
    """Programas de recompra de ações em andamento/encerrados de uma companhia."""
    digitos = _cnpj_digits(cnpj)
    linhas, erro = _cvm_rows("recompra ações companhias abertas")
    if erro is not None:
        return erro
    assert linhas is not None
    programas: list[dict[str, Any]] = []
    for linha in linhas:
        if digitos not in re.sub(r"\D", "", " ".join(linha.values())):
            continue
        programas.append({
            "quantidade": _pick_num(linha, "quantidade", "qtd"),
            "prazo": _pick(linha, "prazo", "data fim", "data_fim"),
            "status": _pick(linha, "status", "situação"),
            "registro": linha,
        })
    return _ok("cvm", cnpj=digitos, programas=programas)


def finint_cvm_valores_negociados(cnpj, periodo=None):
    """Valores mobiliários negociados/detidos por administradores (Res. CVM 44, art. 11)."""
    digitos = _cnpj_digits(cnpj)
    linhas, erro = _cvm_rows("valores mobiliários negociados administradores")
    if erro is not None:
        return erro
    assert linhas is not None
    operacoes: list[dict[str, Any]] = []
    for linha in linhas:
        if digitos not in re.sub(r"\D", "", " ".join(linha.values())):
            continue
        data_op = _pick(linha, "data", "data operação", "data operacao")
        if periodo and str(periodo) not in data_op:
            continue
        operacoes.append({
            "data": data_op,
            "administrador": _pick(linha, "administrador", "nome"),
            "tipo": _pick(linha, "tipo", "tipo operação"),
            "quantidade": _pick_num(linha, "quantidade", "qtd"),
            "registro": linha,
        })
    return _ok("cvm", cnpj=digitos, operacoes=operacoes)


def finint_cvm_fund_daily(cnpj_fundo, data=None):
    """Informe diário de um fundo (cota, PL, captação/resgate)."""
    digitos = _cnpj_digits(cnpj_fundo)
    linhas, erro = _cvm_rows("informe diário fundos investimento")
    if erro is not None:
        return erro
    assert linhas is not None
    for linha in linhas:
        if digitos not in re.sub(r"\D", "", " ".join(linha.values())):
            continue
        data_linha = _pick(linha, "dt_comptc", "data", "dt_comptc")
        if data and str(data) not in data_linha:
            continue
        return _ok(
            "cvm", cnpj_fundo=digitos, data=data_linha,
            cota=_pick_num(linha, "vl_quota", "cota", "vl_cota"),
            pl=_pick_num(linha, "vl_patrim_liq", "patrimônio líquido", "pl"),
            captacao=_pick_num(linha, "captc_dia", "captação", "captacao"),
            resgate=_pick_num(linha, "resg_dia", "resgate"),
            registro=linha,
        )
    return _ok("cvm", cnpj_fundo=digitos, encontrado=False)


def finint_cvm_fund_profile(cnpj_fundo):
    """Perfil mensal de um fundo (classe, administrador, taxas, público)."""
    digitos = _cnpj_digits(cnpj_fundo)
    linhas, erro = _cvm_rows("fundos investimento cadastro informe mensal")
    if erro is not None:
        return erro
    assert linhas is not None
    for linha in linhas:
        if digitos not in re.sub(r"\D", "", " ".join(linha.values())):
            continue
        return _ok(
            "cvm", cnpj_fundo=digitos,
            classe=_pick(linha, "classe", "classe fundo"),
            administrador=_pick(linha, "administrador", "adm"),
            taxas=_pick(linha, "taxa adm", "taxa administração", "taxa"),
            publico=_pick(linha, "público alvo", "publico alvo", "condomínio"),
            perfil=linha,
        )
    return _ok("cvm", cnpj_fundo=digitos, encontrado=False, perfil=None)


def finint_cvm_fund_portfolio(cnpj_fundo, data=None):
    """Composição da carteira de um fundo (CDA, ativo por ativo)."""
    digitos = _cnpj_digits(cnpj_fundo)
    linhas, erro = _cvm_rows("composição carteira fundos CDA")
    if erro is not None:
        return erro
    assert linhas is not None
    ativos: list[dict[str, Any]] = []
    for linha in linhas:
        if digitos not in re.sub(r"\D", "", " ".join(linha.values())):
            continue
        data_linha = _pick(linha, "dt_comptc", "data")
        if data and str(data) not in data_linha:
            continue
        ativos.append({
            "tipo": _pick(linha, "tp_aplic", "tipo", "tipo ativo"),
            "emissor": _pick(linha, "emissor", "nome emissor"),
            "percentual": _pick_num(linha, "perc", "percentual", "%"),
            "valor": _pick_num(linha, "vl_mercado", "valor"),
            "data": data_linha,
            "registro": linha,
        })
    return _ok("cvm", cnpj_fundo=digitos, ativos=ativos)


def finint_cvm_fii_report(cnpj_fii, periodo=None):
    """Informe mensal/trimestral/anual de um FII (imóveis, CRIs, rendimentos)."""
    digitos = _cnpj_digits(cnpj_fii)
    linhas, erro = _cvm_rows("informe FII fundos imobiliários")
    if erro is not None:
        return erro
    assert linhas is not None
    informes: list[dict[str, Any]] = []
    for linha in linhas:
        if digitos not in re.sub(r"\D", "", " ".join(linha.values())):
            continue
        data_linha = _pick(linha, "dt_comptc", "data", "período")
        if periodo and str(periodo) not in data_linha:
            continue
        informes.append({
            "data": data_linha,
            "patrimonio": _pick_num(linha, "vl_patrim_liq", "patrimônio"),
            "rendimento": _pick_num(linha, "rendimento", "vl_rendimento"),
            "imoveis": _pick(linha, "imóveis", "imoveis"),
            "registro": linha,
        })
    return _ok("cvm", cnpj_fii=digitos, informes=informes)


def _sec_cik(cik_ou_ticker):
    """Resolve ticker ou CIK para o CIK de 10 dígitos da SEC."""
    alvo = _require_str(cik_ou_ticker, "CIK ou ticker")
    digitos = re.sub(r"\D", "", alvo)
    if digitos and len(digitos) <= 10 and alvo.strip().isdigit():
        return digitos.zfill(10), None
    url = "https://www.sec.gov/files/company_tickers.json"
    dados, erro = _fetch_json(url, "sec", ("www.sec.gov",))
    if erro is not None:
        return None, erro
    alvo_norm = _norm(alvo)
    if isinstance(dados, dict):
        for item in dados.values():
            if isinstance(item, dict) and _norm(str(item.get("ticker") or "")) == alvo_norm:
                return str(item.get("cik_str", "")).zfill(10), None
    return None, _fail("sec", f"ticker '{alvo}' não encontrado na SEC")


def _sec_headers():
    return {"Accept": "application/json", "User-Agent": "GARBAGE-intel/0.1 (+local analyst workstation)"}


def finint_sec_companyfacts(cik_ou_ticker, conceitos=None):
    """Fatos XBRL de uma empresa na SEC (receita, lucro, ativos por conceito e período)."""
    cik, erro = _sec_cik(cik_ou_ticker)
    if erro is not None:
        return erro
    assert cik is not None
    url = f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik}.json"
    dados, erro2 = _fetch_json(url, "sec", ("data.sec.gov",), headers=_sec_headers())
    if erro2 is not None:
        return erro2
    fatos: dict[str, list[dict[str, Any]]] = {}
    for taxonomia in ("us-gaap", "dei", "ifrs-full"):
        grupo = (dados or {}).get("facts", {}).get(taxonomia) or {}
        for conceito, detalhe in grupo.items():
            if conceitos and conceito not in conceitos:
                continue
            unidades = detalhe.get("units") or {}
            valores: list[dict[str, Any]] = []
            for unidade, serie in unidades.items():
                for ponto in serie or []:
                    valores.append({
                        "valor": ponto.get("val"), "data": ponto.get("end"),
                        "formulario": ponto.get("form"), "unidade": unidade,
                    })
            valores.sort(key=lambda p: str(p.get("data") or ""))
            fatos[f"{taxonomia}:{conceito}"] = valores
    return _ok("sec", cik=cik, empresa=(dados or {}).get("entityName"), fatos=fatos)


def finint_sec_submissions(cik_ou_ticker):
    """Histórico de envios de uma empresa na SEC (formulários, datas, links)."""
    cik, erro = _sec_cik(cik_ou_ticker)
    if erro is not None:
        return erro
    assert cik is not None
    url = f"https://data.sec.gov/submissions/CIK{cik}.json"
    dados, erro2 = _fetch_json(url, "sec", ("data.sec.gov",), headers=_sec_headers())
    if erro2 is not None:
        return erro2
    recentes = (dados or {}).get("filings", {}).get("recent") or {}
    envios: list[dict[str, Any]] = []
    formularios = recentes.get("form") or []
    for i, formulario in enumerate(formularios):
        def _campo(chave: str) -> str:
            valores = recentes.get(chave) or []
            return str(valores[i]) if i < len(valores) else ""
        acesso = _campo("accessionNumber")
        envios.append({
            "formulario": formulario,
            "data": _campo("filingDate"),
            "documento": _campo("primaryDocument"),
            "link": f"https://www.sec.gov/Archives/edgar/data/{int(cik)}/{acesso.replace('-', '')}/{_campo('primaryDocument')}" if acesso else "",
        })
    return _ok("sec", cik=cik, empresa=(dados or {}).get("name"), envios=envios)


def finint_sec_fulltext_search(termo, form=None, periodo=None):
    """Busca textual em documentos da SEC (EDGAR full-text search)."""
    termo_txt = _require_str(termo, "termo")
    params = {"q": f'"{termo_txt}"', "dateRange": "custom"}
    if form:
        params["forms"] = form
    if periodo:
        partes = str(periodo).split(":")
        if len(partes) == 2:
            params["startdt"] = partes[0]
            params["enddt"] = partes[1]
    url = "https://efts.sec.gov/LATEST/search-index?" + urlencode(params)
    dados, erro = _fetch_json(url, "sec", ("efts.sec.gov",), headers=_sec_headers())
    if erro is not None:
        return erro
    documentos: list[dict[str, Any]] = []
    for hit in ((dados or {}).get("hits") or {}).get("hits") or []:
        fonte = hit.get("_source") or {}
        documentos.append({
            "empresa": fonte.get("display_names"),
            "formulario": fonte.get("form"),
            "data": fonte.get("file_date"),
            "documento": fonte.get("file_name"),
            "link": "https://www.sec.gov/Archives/" + str(fonte.get("file_name") or "") if fonte.get("file_name") else "",
        })
    return _ok("sec", termo=termo_txt, documentos=documentos)


def finint_sec_insider_filings(cik_ou_ticker):
    """Operações de insiders (Form 4) de uma empresa."""
    out = finint_sec_submissions(cik_ou_ticker)
    if not out.get("ok"):
        return out
    form4 = [e for e in out.get("envios") or [] if e.get("formulario") == "4"]
    return _ok("sec", cik=out.get("cik"), empresa=out.get("empresa"), operacoes=form4)


def finint_sec_8k_events(cik_ou_ticker):
    """Eventos materiais (Form 8-K) de uma empresa."""
    out = finint_sec_submissions(cik_ou_ticker)
    if not out.get("ok"):
        return out
    eventos = [e for e in out.get("envios") or [] if e.get("formulario") == "8-K"]
    for evento in eventos:
        evento["item"] = ""
        evento["resumo"] = "Form 8-K — evento material; ver documento no link"
    return _ok("sec", cik=out.get("cik"), empresa=out.get("empresa"), eventos=eventos)


# ---------------------------------------------------------------------------
# Banco Central, Tesouro e comércio exterior
# ---------------------------------------------------------------------------

_OLINDA = "https://olinda.bcb.gov.br/olinda/servico"


def _br_data_para_olinda(data_iso: str) -> str:
    """AAAA-MM-DD -> MM-DD-AAAA (formato da API Olinda)."""
    ano, mes, dia = data_iso.split("-")
    return f"{mes}-{dia}-{ano}"


def finint_bcb_ptax(moeda, data):
    """PTAX de fechamento de uma moeda num dia."""
    moeda_txt = _require_str(moeda, "moeda")
    if not _MOEDA_RE.fullmatch(moeda_txt):
        raise ValidationError("moeda inválida: esperado código de 3 letras (ex.: USD)")
    data_txt = _require_data(data, "data")
    url = (
        f"{_OLINDA}/PTAX/versao/v1/odata/CotacaoMoedaDia(moeda=@moeda,dataCotacao=@dataCotacao)"
        f"?@moeda='{moeda_txt.upper()}'&@dataCotacao='{_br_data_para_olinda(data_txt)}'&$format=json"
    )
    dados, erro = _fetch_json(url, "bcb_ptax", ("olinda.bcb.gov.br",))
    if erro is not None:
        return erro
    valores = (dados or {}).get("value") or []
    if not valores:
        return _fail("bcb_ptax", f"sem PTAX de {moeda_txt.upper()} em {data_txt} (dia sem cotação?)")
    item = valores[0]
    return _ok(
        "bcb_ptax", moeda=moeda_txt.upper(), data=data_txt,
        compra=_to_float(item.get("cotacaoCompra")), venda=_to_float(item.get("cotacaoVenda")),
        boletim=item.get("tipoBoletim"), data_hora=item.get("dataHoraCotacao"),
    )


def finint_bcb_ptax_period(moeda, inicio, fim):
    """Série da PTAX de uma moeda num período."""
    moeda_txt = _require_str(moeda, "moeda")
    if not _MOEDA_RE.fullmatch(moeda_txt):
        raise ValidationError("moeda inválida: esperado código de 3 letras (ex.: USD)")
    inicio_txt = _require_data(inicio, "início")
    fim_txt = _require_data(fim, "fim")
    url = (
        f"{_OLINDA}/PTAX/versao/v1/odata/CotacaoMoedaPeriodo(moeda=@moeda,dataInicial=@dataInicial,dataFinalCotacao=@dataFinalCotacao)"
        f"?@moeda='{moeda_txt.upper()}'&@dataInicial='{_br_data_para_olinda(inicio_txt)}'"
        f"&@dataFinalCotacao='{_br_data_para_olinda(fim_txt)}'&$format=json&$top=1000"
    )
    dados, erro = _fetch_json(url, "bcb_ptax", ("olinda.bcb.gov.br",))
    if erro is not None:
        return erro
    cotacoes = [
        {"data": item.get("dataHoraCotacao"), "compra": _to_float(item.get("cotacaoCompra")),
         "venda": _to_float(item.get("cotacaoVenda")), "boletim": item.get("tipoBoletim")}
        for item in (dados or {}).get("value") or []
    ]
    return _ok("bcb_ptax", moeda=moeda_txt.upper(), inicio=inicio_txt, fim=fim_txt, cotacoes=cotacoes)


def finint_bcb_ptax_currency_list():
    """Lista moedas com PTAX publicada pelo BCB."""
    url = f"{_OLINDA}/PTAX/versao/v1/odata/Moedas?$format=json&$top=100"
    dados, erro = _fetch_json(url, "bcb_ptax", ("olinda.bcb.gov.br",))
    if erro is not None:
        return erro
    moedas = [
        {"codigo": item.get("simbolo"), "nome": item.get("nomeFormatado"), "tipo": item.get("tipoMoeda")}
        for item in (dados or {}).get("value") or []
    ]
    return _ok("bcb_ptax", moedas=moedas)


def _focus(recurso, indicador, extra=None):
    """Consulta genérica às expectativas Focus (Olinda)."""
    indicador_txt = _require_str(indicador, "indicador")
    params = {"$format": "json", "$top": 100, "$filter": f"Indicador eq '{indicador_txt}'"}
    if extra:
        params.update(extra)
    url = f"{_OLINDA}/Expectativas/versao/v1/odata/{recurso}?{urlencode(params)}"
    dados, erro = _fetch_json(url, "bcb_focus", ("olinda.bcb.gov.br",))
    if erro is not None:
        return None, erro
    expectativas = [
        {"indicador": item.get("Indicador"), "data": item.get("Data"),
         "mediana": _to_float(item.get("Mediana")), "media": _to_float(item.get("Media")),
         "respondentes": item.get("numeroRespondentes"),
         "desvio_padrao": _to_float(item.get("DesvioPadrao")),
         "minimo": _to_float(item.get("Minimo")), "maximo": _to_float(item.get("Maximo"))}
        for item in (dados or {}).get("value") or []
    ]
    return expectativas, None


def finint_bcb_focus_annual(indicador, ano=None):
    """Expectativas Focus anuais de um indicador (mediana, média, nº de respondentes)."""
    expectativas, erro = _focus("ExpectativasMercadoAnuais", indicador)
    if erro is not None:
        return erro
    assert expectativas is not None
    if ano is not None:
        expectativas = [e for e in expectativas if str(ano) in str(e.get("data") or "")]
    return _ok("bcb_focus", indicador=indicador, expectativas=expectativas)


def finint_bcb_focus_monthly(indicador):
    """Expectativas Focus mensais de um indicador."""
    expectativas, erro = _focus("ExpectativasMercadoMensais", indicador)
    if erro is not None:
        return erro
    return _ok("bcb_focus", indicador=indicador, expectativas=expectativas or [])


def finint_bcb_focus_selic_meeting():
    """Expectativa de Selic por reunião do Copom."""
    expectativas, erro = _focus("ExpectativasMercadoSelic", "Selic")
    if erro is not None:
        return erro
    reunioes = [
        {"data": e.get("data"), "mediana": e.get("mediana"), "media": e.get("media"),
         "respondentes": e.get("respondentes")}
        for e in (expectativas or [])
    ]
    return _ok("bcb_focus", indicador="Selic", reunioes=reunioes)


def finint_bcb_dadosabertos_search(termo):
    """Busca conjuntos no catálogo de dados abertos do BCB."""
    termo_txt = _require_str(termo, "termo")
    conjuntos, erro = _ckan_search("dadosabertos.bcb.gov.br", "bcb_dadosabertos", termo_txt)
    if erro is not None:
        return erro
    achados = [
        {"nome": c.get("title") or c.get("name"), "id": c.get("id"),
         "formatos": sorted({str(r.get("format") or "") for r in c.get("resources") or [] if r.get("format")}),
         "link": f"https://dadosabertos.bcb.gov.br/dataset/{c.get('name')}"}
        for c in conjuntos
    ]
    return _ok("bcb_dadosabertos", termo=termo_txt, datasets=achados)


def finint_tesouro_direto_rates(titulo=None, vencimento=None, arquivo_csv=None):
    """Taxas e preços dos títulos do Tesouro Direto no último dia divulgado."""
    linhas: list[dict[str, str]] | None = None
    if arquivo_csv is not None:
        texto, erro = _read_local(arquivo_csv, "tesouro_direto")
        if erro is not None:
            return erro
        linhas = _csv_rows(texto or "")
    else:
        linhas, erro = _ckan_csv_resource(
            "tesourotransparente.gov.br", "tesouro_direto", "Tesouro Direto taxas preços"
        )
        if erro is not None:
            return erro
    assert linhas is not None
    titulos: list[dict[str, Any]] = []
    for linha in linhas:
        nome = _pick(linha, "título", "titulo", "nome", "tipo título")
        venc = _pick(linha, "vencimento", "data vencimento")
        if titulo and _norm(titulo) not in _norm(nome):
            continue
        if vencimento and str(vencimento) not in venc:
            continue
        titulos.append({
            "titulo": nome, "vencimento": venc,
            "taxa_compra": _pick_num(linha, "taxa compra", "tx compra"),
            "taxa_venda": _pick_num(linha, "taxa venda", "tx venda"),
            "pu_compra": _pick_num(linha, "pu compra", "preço unitário compra"),
            "pu_venda": _pick_num(linha, "pu venda", "preço unitário venda"),
            "data": _pick(linha, "data", "data base"),
            "registro": linha,
        })
    return _ok("tesouro_direto", titulos=titulos)


def finint_tesouro_direto_stock(data=None, arquivo_csv=None):
    """Estoque do Tesouro Direto (volume aplicado por título)."""
    linhas: list[dict[str, str]] | None = None
    if arquivo_csv is not None:
        texto, erro = _read_local(arquivo_csv, "tesouro_direto")
        if erro is not None:
            return erro
        linhas = _csv_rows(texto or "")
    else:
        linhas, erro = _ckan_csv_resource(
            "tesourotransparente.gov.br", "tesouro_direto", "Tesouro Direto estoque"
        )
        if erro is not None:
            return erro
    assert linhas is not None
    por_titulo: dict[str, float] = {}
    total = 0.0
    for linha in linhas:
        if data and str(data) not in _pick(linha, "data", "data base", "mês"):
            continue
        nome = _pick(linha, "título", "titulo", "nome", "tipo título") or "sem título"
        valor = _pick_num(linha, "estoque", "volume", "valor", "saldo") or 0.0
        por_titulo[nome] = por_titulo.get(nome, 0.0) + valor
        total += valor
    return _ok("tesouro_direto", total=round(total, 2), por_titulo={k: round(v, 2) for k, v in por_titulo.items()})


def finint_tesouro_transparente_dataset(id_dataset):
    """Consulta genérica a um conjunto do Tesouro Transparente via CKAN."""
    id_txt = _require_str(id_dataset, "id do dataset")
    conjunto, erro = _ckan_package("tesourotransparente.gov.br", "tesouro_transparente", id_txt)
    if erro is not None:
        return erro
    assert conjunto is not None
    recursos = [
        {"nome": r.get("name"), "formato": r.get("format"), "url": r.get("url")}
        for r in conjunto.get("resources") or []
    ]
    return _ok(
        "tesouro_transparente", id=id_txt, titulo=conjunto.get("title"),
        descricao=conjunto.get("notes"), recursos=recursos,
    )


def finint_tesouro_resultado(periodo=None, arquivo_csv=None):
    """Série histórica do Resultado do Tesouro Nacional (receitas/despesas do Governo Central)."""
    linhas: list[dict[str, str]] | None = None
    if arquivo_csv is not None:
        texto, erro = _read_local(arquivo_csv, "tesouro_resultado")
        if erro is not None:
            return erro
        linhas = _csv_rows(texto or "")
    else:
        linhas, erro = _ckan_csv_resource(
            "tesourotransparente.gov.br", "tesouro_resultado", "Resultado do Tesouro Nacional"
        )
        if erro is not None:
            return erro
    assert linhas is not None
    serie: list[dict[str, Any]] = []
    for linha in linhas:
        data_linha = _pick(linha, "data", "mês", "mes", "período")
        if periodo and str(periodo) not in data_linha:
            continue
        serie.append({
            "data": data_linha,
            "receita": _pick_num(linha, "receita", "receita total", "receitas"),
            "despesa": _pick_num(linha, "despesa", "despesa total", "despesas"),
            "resultado": _pick_num(linha, "resultado", "resultado primário"),
            "registro": linha,
        })
    return _ok("tesouro_resultado", serie=serie)


def _comex_post(payload):
    """POST na API Comex Stat; devolve a lista de registros ou erro."""
    dados, erro = _post_json(
        "https://api-comexstat.mdic.gov.br/general", "comex", ("api-comexstat.mdic.gov.br",), payload
    )
    if erro is not None:
        return None, erro
    if isinstance(dados, dict):
        interno = dados.get("data") or {}
        if isinstance(interno, dict):
            return interno.get("list") or [], None
        if isinstance(interno, list):
            return interno, None
    if isinstance(dados, list):
        return dados, None
    return None, _fail("comex", "Comex Stat devolveu resposta inesperada")


def _comex_payload(direcao, inicio, fim, filtros=None, detalhes=None):
    """Monta o corpo da API Comex Stat."""
    direcao_txt = _require_str(direcao, "direção").lower()
    if direcao_txt not in ("export", "import", "exportacao", "importacao"):
        raise ValidationError("direção inválida: use 'export' ou 'import'")
    fluxo = "export" if direcao_txt.startswith("export") else "import"
    inicio_txt = _require_str(inicio, "início")
    fim_txt = _require_str(fim, "fim")
    filtros_lista: list[dict[str, Any]] = []
    for chave, valor in (filtros or {}).items():
        if valor is None:
            continue
        filtros_lista.append({"filter": chave, "values": [valor] if not isinstance(valor, list) else valor})
    return {
        "flow": fluxo, "monthDetail": True,
        "period": {"from": inicio_txt[:7], "to": fim_txt[:7]},
        "filters": filtros_lista, "details": detalhes or ["country"],
    }


def _comex_norm(registro):
    """Normaliza um registro do Comex Stat."""
    if not isinstance(registro, dict):
        return {}
    return {
        "ano": _pick(registro, "year", "ano"),
        "mes": _pick(registro, "month", "mes"),
        "pais": _pick(registro, "country", "pais", "nome_pais"),
        "uf": _pick(registro, "state", "uf"),
        "municipio": _pick(registro, "city", "municipio"),
        "produto": _pick(registro, "product", "produto", "ncm"),
        "valor_fob": _pick_num(registro, "metricFOB", "valor_fob", "fob"),
        "peso_kg": _pick_num(registro, "metricKG", "peso_kg", "kg"),
        "registro": registro,
    }


def finint_comex_flow(direcao, inicio, fim, filtros=None):
    """Fluxo de comércio exterior do Brasil (exp./imp. por período, produto, país, UF)."""
    payload = _comex_payload(direcao, inicio, fim, filtros=filtros, detalhes=["country", "state", "product"])
    lista, erro = _comex_post(payload)
    if erro is not None:
        return erro
    return _ok("comex", direcao=direcao, registros=[_comex_norm(r) for r in lista or []])


def _comex_rank(direcao, ano, por, filtro_chave=None, filtro_valor=None):
    """Ranking agregado do Comex Stat por país ou produto."""
    ano_int = _require_ano(ano)
    filtros = {filtro_chave: filtro_valor} if filtro_chave and filtro_valor else None
    payload = _comex_payload(direcao, f"{ano_int}-01", f"{ano_int}-12", filtros=filtros, detalhes=[por])
    lista, erro = _comex_post(payload)
    if erro is not None:
        return erro
    agregado: dict[str, float] = {}
    for registro in lista or []:
        norm = _comex_norm(registro)
        chave = norm.get("pais") if por == "country" else norm.get("produto")
        if not chave:
            continue
        agregado[chave] = agregado.get(chave, 0.0) + (norm.get("valor_fob") or 0.0)
    total = sum(agregado.values())
    ranking = [
        {"nome": k, "valor_fob": round(v, 2), "participacao": round(v / total, 4) if total else 0.0}
        for k, v in sorted(agregado.items(), key=lambda i: -i[1])
    ]
    return _ok("comex", direcao=direcao, ano=ano_int, ranking=ranking, total_fob=round(total, 2))


def finint_comex_partner_rank(produto=None, ano=None):
    """Ranking de parceiros comerciais do Brasil por produto/período."""
    ano_int = _require_ano(ano) if ano is not None else date.today().year - 1
    return _comex_rank("export", ano_int, "country", "product", produto)


def finint_comex_product_rank(pais=None, ano=None):
    """Ranking de produtos (NCM) por parceiro/período."""
    ano_int = _require_ano(ano) if ano is not None else date.today().year - 1
    return _comex_rank("export", ano_int, "product", "country", pais)


def finint_comex_state_flow(uf, direcao, inicio, fim):
    """Fluxo de comércio por UF de origem/destino."""
    uf_txt = _require_str(uf, "UF")
    if not re.fullmatch(r"[A-Za-z]{2}", uf_txt):
        raise ValidationError("UF inválida: esperado 2 letras")
    payload = _comex_payload(direcao, inicio, fim, filtros={"state": uf_txt.upper()}, detalhes=["state", "country"])
    lista, erro = _comex_post(payload)
    if erro is not None:
        return erro
    return _ok("comex", uf=uf_txt.upper(), registros=[_comex_norm(r) for r in lista or []])


def finint_comex_city_flow(municipio, direcao, inicio, fim):
    """Fluxo de comércio por município."""
    municipio_txt = _require_str(municipio, "município")
    payload = _comex_payload(direcao, inicio, fim, filtros={"city": municipio_txt}, detalhes=["city", "country"])
    lista, erro = _comex_post(payload)
    if erro is not None:
        return erro
    return _ok("comex", municipio=municipio_txt, registros=[_comex_norm(r) for r in lista or []])


def finint_comex_ncm_search(texto, arquivo=None):
    """Busca códigos NCM/SH por descrição do produto.

    Usa o endpoint de metadados da API Comex Stat; se ele mudar, passe um
    CSV oficial (colunas código/descrição) em ``arquivo``.
    """
    texto_txt = _require_str(texto, "texto")
    if arquivo is not None:
        conteudo, erro = _read_local(arquivo, "comex")
        if erro is not None:
            return erro
        linhas = _csv_rows(conteudo or "")
        achados = []
        for linha in linhas:
            descricao = _pick(linha, "descrição", "descricao", "description")
            codigo = _pick(linha, "ncm", "código", "codigo", "code")
            if codigo and _norm(texto_txt) in _norm(descricao):
                achados.append({"ncm": codigo, "descricao": descricao})
        return _ok("comex", texto=texto_txt, codigos=achados)
    url = "https://api-comexstat.mdic.gov.br/ncm?" + urlencode({"search": texto_txt})
    dados, erro = _fetch_json(url, "comex", ("api-comexstat.mdic.gov.br",))
    if erro is not None:
        return erro
    itens = dados if isinstance(dados, list) else (dados or {}).get("data") or (dados or {}).get("list") or []
    codigos = [
        {"ncm": _pick(it, "ncm", "code", "codigo"), "descricao": _pick(it, "description", "descricao")}
        for it in itens if isinstance(it, dict)
    ]
    return _ok("comex", texto=texto_txt, codigos=codigos)


def finint_comex_country_search(texto, arquivo=None):
    """Busca códigos de países e blocos econômicos do Comex."""
    texto_txt = _require_str(texto, "texto")
    if arquivo is not None:
        conteudo, erro = _read_local(arquivo, "comex")
        if erro is not None:
            return erro
        linhas = _csv_rows(conteudo or "")
        achados = []
        for linha in linhas:
            nome = _pick(linha, "país", "pais", "nome", "name")
            codigo = _pick(linha, "código", "codigo", "code")
            if nome and _norm(texto_txt) in _norm(nome):
                achados.append({"codigo": codigo, "pais": nome})
        return _ok("comex", texto=texto_txt, paises=achados)
    url = "https://api-comexstat.mdic.gov.br/country?" + urlencode({"search": texto_txt})
    dados, erro = _fetch_json(url, "comex", ("api-comexstat.mdic.gov.br",))
    if erro is not None:
        return erro
    itens = dados if isinstance(dados, list) else (dados or {}).get("data") or (dados or {}).get("list") or []
    paises = [
        {"codigo": _pick(it, "code", "codigo"), "pais": _pick(it, "name", "pais")}
        for it in itens if isinstance(it, dict)
    ]
    return _ok("comex", texto=texto_txt, paises=paises)


def _importyeti_parse(html):
    """Parse heurístico da página de resultados do ImportYeti."""
    texto = re.sub(r"<script[^>]*>.*?</script>", " ", html, flags=re.S | re.I)
    texto = re.sub(r"<style[^>]*>.*?</style>", " ", texto, flags=re.S | re.I)
    blocos = re.split(r"<article|<div[^>]*shipment|<tr", texto, flags=re.I)
    embarques: list[dict[str, Any]] = []
    for bloco in blocos[1:]:
        limpo = re.sub(r"<[^>]+>", " ", bloco)
        limpo = re.sub(r"\s+", " ", limpo).strip()
        if len(limpo) < 20:
            continue
        embarques.append({
            "descricao": limpo[:400],
            "empresa": limpo.split("  ")[0][:120] if limpo else "",
            "origem": (re.search(r"[Ff]rom ([A-Z][A-Za-z ,]+)", limpo) or [None, ""])[1].strip(),
            "data": (re.search(r"(20\d\d[-/]\d\d[-/]\d\d|\d\d?[-/]\d\d?[-/]20\d\d)", limpo) or [None, ""])[1],
        })
    return embarques


def finint_importyeti_search(empresa_ou_produto):
    """Busca registros de importação dos EUA por empresa ou produto (ImportYeti).

    Sem API oficial: faz parse da página pública de busca (conhecimentos
    de embarque: empresa, produto, origem).
    """
    consulta = _require_str(empresa_ou_produto, "empresa ou produto")
    url = "https://www.importyeti.com/search?" + urlencode({"query": consulta})
    texto, erro = _fetch_text(url, "importyeti", ("www.importyeti.com",), max_bytes=4 * 1024 * 1024)
    if erro is not None:
        return erro
    assert texto is not None
    embarques = _importyeti_parse(texto)
    return _ok("importyeti", consulta=consulta, embarques=embarques)


def finint_importyeti_shipment_summary(empresa):
    """Resume embarques de uma empresa importadora (fornecedores, rotas, volume)."""
    out = finint_importyeti_search(empresa)
    if not out.get("ok"):
        return out
    embarques = out.get("embarques") or []
    fornecedores: dict[str, int] = {}
    rotas: dict[str, int] = {}
    for emb in embarques:
        if emb.get("empresa"):
            fornecedores[emb["empresa"]] = fornecedores.get(emb["empresa"], 0) + 1
        if emb.get("origem"):
            rotas[emb["origem"]] = rotas.get(emb["origem"], 0) + 1
    return _ok(
        "importyeti", empresa=empresa, total=len(embarques),
        fornecedores=[{"nome": k, "embarques": v} for k, v in sorted(fornecedores.items(), key=lambda i: -i[1])],
        rotas=[{"origem": k, "embarques": v} for k, v in sorted(rotas.items(), key=lambda i: -i[1])],
    )


# ---------------------------------------------------------------------------
# Cotações, câmbio e instrumentos
# ---------------------------------------------------------------------------

def _stooq_rows(simbolo, url, source="stooq"):
    """Baixa o CSV do Stooq e devolve as linhas."""
    texto, erro = _fetch_text(url, source, ("stooq.com",), max_bytes=8 * 1024 * 1024)
    if erro is not None:
        return None, erro
    assert texto is not None
    return _csv_rows(texto), None


def finint_stooq_quote(simbolo):
    """Cotação atual de ação/índice/moeda (inclui B3 com sufixo .SA)."""
    simbolo_txt = _require_str(simbolo, "símbolo").lower()
    url = "https://stooq.com/q/l/?" + urlencode({"s": simbolo_txt, "f": "sd2t2ohlcv", "h": "", "e": "csv"})
    linhas, erro = _stooq_rows(simbolo_txt, url)
    if erro is not None:
        return erro
    if not linhas:
        return _fail("stooq", f"sem cotação para '{simbolo_txt}' no Stooq")
    linha = linhas[0]
    return _ok(
        "stooq", simbolo=simbolo_txt, data=_pick(linha, "date"),
        preco=_pick_num(linha, "close"), abertura=_pick_num(linha, "open"),
        maxima=_pick_num(linha, "high"), minima=_pick_num(linha, "low"),
        volume=_pick_num(linha, "volume"),
    )


def finint_stooq_history(simbolo, inicio=None, fim=None):
    """Histórico diário de um símbolo (OHLCV)."""
    simbolo_txt = _require_str(simbolo, "símbolo").lower()
    url = "https://stooq.com/q/d/l/?" + urlencode({"s": simbolo_txt, "i": "d"})
    linhas, erro = _stooq_rows(simbolo_txt, url)
    if erro is not None:
        return erro
    velas: list[dict[str, Any]] = []
    for linha in linhas or []:
        data_v = _pick(linha, "date")
        if inicio and data_v < str(inicio):
            continue
        if fim and data_v > str(fim):
            continue
        velas.append({
            "data": data_v, "abertura": _pick_num(linha, "open"),
            "maxima": _pick_num(linha, "high"), "minima": _pick_num(linha, "low"),
            "fechamento": _pick_num(linha, "close"), "volume": _pick_num(linha, "volume"),
        })
    velas.sort(key=lambda v: str(v.get("data") or ""))
    return _ok("stooq", simbolo=simbolo_txt, velas=velas)


def finint_stooq_index(indice):
    """Cotação de índice (ex.: ^BVSP, ^GSPC, ^IXIC)."""
    indice_txt = _require_str(indice, "índice")
    out = finint_stooq_quote(indice_txt)
    if not out.get("ok"):
        return out
    return _ok(
        "stooq", indice=indice_txt, valor=out.get("preco"), data=out.get("data"),
        volume=out.get("volume"),
    )


def finint_awesomeapi_quote(par):
    """Cotação de moeda/cripto em BRL (USD, EUR, BTC...)."""
    par_txt = _require_str(par, "par").upper().replace("/", "-")
    if "-" not in par_txt:
        par_txt = f"{par_txt}-BRL"
    url = f"https://economia.awesomeapi.com.br/json/last/{par_txt}"
    dados, erro = _fetch_json(url, "awesomeapi", ("economia.awesomeapi.com.br",))
    if erro is not None:
        return erro
    chave = par_txt.replace("-", "")
    item = (dados or {}).get(chave) or {}
    if not item:
        return _fail("awesomeapi", f"par '{par_txt}' não encontrado na AwesomeAPI")
    return _ok(
        "awesomeapi", par=par_txt, bid=_to_float(item.get("bid")), ask=_to_float(item.get("ask")),
        variacao=_to_float(item.get("varBid")), variacao_pct=_to_float(item.get("pctChange")),
        data=item.get("create_date"),
    )


def finint_awesomeapi_convert(valor, de, para):
    """Converte valor entre moedas com a cotação do dia."""
    try:
        quantia = float(valor)
    except (TypeError, ValueError):
        raise ValidationError("valor inválido: esperado número") from None
    de_txt = _require_str(de, "moeda de origem").upper()
    para_txt = _require_str(para, "moeda de destino").upper()
    if de_txt == para_txt:
        return _ok("awesomeapi", valor=quantia, de=de_txt, para=para_txt, convertido=quantia, taxa=1.0)
    direto = finint_awesomeapi_quote(f"{de_txt}-{para_txt}")
    if direto.get("ok") and direto.get("bid"):
        taxa = direto["bid"]
        return _ok("awesomeapi", valor=quantia, de=de_txt, para=para_txt, convertido=round(quantia * taxa, 6), taxa=taxa, data=direto.get("data"))
    origem = finint_awesomeapi_quote(f"{de_txt}-USD")
    destino = finint_awesomeapi_quote(f"{para_txt}-USD")
    if not origem.get("ok") or not destino.get("ok") or not origem.get("bid") or not destino.get("bid"):
        return _fail("awesomeapi", f"não foi possível converter {de_txt} para {para_txt}")
    taxa = origem["bid"] / destino["bid"]
    return _ok("awesomeapi", valor=quantia, de=de_txt, para=para_txt, convertido=round(quantia * taxa, 6), taxa=round(taxa, 6), via="USD")


def finint_frankfurter_rates(base=None, simbolos=None):
    """Taxas de câmbio do dia (base BCE) para uma moeda-base."""
    base_txt = (base or "EUR").strip().upper()
    if not _MOEDA_RE.fullmatch(base_txt):
        raise ValidationError("moeda-base inválida: esperado código de 3 letras")
    params = {"from": base_txt}
    if simbolos:
        params["to"] = ",".join(s.strip().upper() for s in simbolos)
    url = "https://api.frankfurter.app/latest?" + urlencode(params)
    dados, erro = _fetch_json(url, "frankfurter", ("api.frankfurter.app",))
    if erro is not None:
        return erro
    return _ok("frankfurter", base=(dados or {}).get("base"), data=(dados or {}).get("date"), taxas=(dados or {}).get("rates") or {})


def finint_frankfurter_history(de, para, inicio, fim):
    """Série histórica de câmbio entre duas moedas."""
    de_txt = _require_str(de, "moeda de origem").upper()
    para_txt = _require_str(para, "moeda de destino").upper()
    inicio_txt = _require_data(inicio, "início")
    fim_txt = _require_data(fim, "fim")
    url = f"https://api.frankfurter.app/{inicio_txt}..{fim_txt}?" + urlencode({"from": de_txt, "to": para_txt})
    dados, erro = _fetch_json(url, "frankfurter", ("api.frankfurter.app",))
    if erro is not None:
        return erro
    serie = [
        {"data": data_v, "taxa": (valores or {}).get(para_txt)}
        for data_v, valores in sorted(((dados or {}).get("rates") or {}).items())
    ]
    return _ok("frankfurter", de=de_txt, para=para_txt, serie=serie)


def finint_exchangerate_convert(valor, de, para):
    """Conversão de moeda com taxa do dia e série curta."""
    try:
        quantia = float(valor)
    except (TypeError, ValueError):
        raise ValidationError("valor inválido: esperado número") from None
    de_txt = _require_str(de, "moeda de origem").upper()
    para_txt = _require_str(para, "moeda de destino").upper()
    url = "https://api.exchangerate.host/convert?" + urlencode({"from": de_txt, "to": para_txt, "amount": quantia})
    dados, erro = _fetch_json(url, "exchangerate", ("api.exchangerate.host",))
    if erro is not None:
        return erro
    resultado = (dados or {}).get("result")
    info = (dados or {}).get("info") or {}
    if resultado is None:
        return _fail("exchangerate", "exchangerate.host não devolveu conversão (a API pode exigir chave)")
    return _ok(
        "exchangerate", valor=quantia, de=de_txt, para=para_txt,
        convertido=resultado, taxa=info.get("rate"), data=(dados or {}).get("date"),
    )


# ---------------------------------------------------------------------------
# Cripto e DeFi
# ---------------------------------------------------------------------------

def finint_coinlore_ticker(id_ou_simbolo):
    """Preço e mercado de uma criptomoeda."""
    alvo = _require_str(id_ou_simbolo, "id ou símbolo")
    if alvo.strip().isdigit():
        url = f"https://api.coinlore.net/api/ticker/?id={alvo.strip()}"
        dados, erro = _fetch_json(url, "coinlore", ("api.coinlore.net",))
        if erro is not None:
            return erro
        itens = dados if isinstance(dados, list) else []
        if not itens:
            return _fail("coinlore", f"criptomoeda id '{alvo}' não encontrada")
        item = itens[0]
    else:
        url = "https://api.coinlore.net/api/tickers/?start=0&limit=100"
        dados, erro = _fetch_json(url, "coinlore", ("api.coinlore.net",))
        if erro is not None:
            return erro
        item = None
        for candidato in (dados or {}).get("data") or []:
            if _norm(str(candidato.get("symbol") or "")) == _norm(alvo):
                item = candidato
                break
        if item is None:
            return _fail("coinlore", f"criptomoeda '{alvo}' não encontrada nos 100 primeiros tickers")
    return _ok(
        "coinlore", id=item.get("id"), simbolo=item.get("symbol"), nome=item.get("name"),
        preco=_to_float(item.get("price_usd")), capitalizacao=_to_float(item.get("market_cap_usd")),
        volume_24h=_to_float(item.get("volume24")), variacao_24h=_to_float(item.get("percent_change_24h")),
    )


def finint_coinlore_markets(id_moeda):
    """Mercados (exchanges) de uma criptomoeda."""
    id_txt = _require_str(id_moeda, "id da moeda")
    url = f"https://api.coinlore.net/api/coin/markets/?id={quote(id_txt)}"
    dados, erro = _fetch_json(url, "coinlore", ("api.coinlore.net",))
    if erro is not None:
        return erro
    mercados = [
        {"exchange": item.get("name"), "par": item.get("pair"), "preco": _to_float(item.get("price_usd")),
         "volume_24h": _to_float(item.get("volume_usd"))}
        for item in (dados or []) if isinstance(item, dict)
    ]
    return _ok("coinlore", id=id_txt, mercados=mercados)


def finint_coinlore_global():
    """Panorama global do mercado cripto (cap total, dominância BTC)."""
    dados, erro = _fetch_json("https://api.coinlore.net/api/global/", "coinlore", ("api.coinlore.net",))
    if erro is not None:
        return erro
    itens = dados if isinstance(dados, list) else []
    item = itens[0] if itens else {}
    return _ok(
        "coinlore", cap_total=_to_float(item.get("total_mcap")),
        btc_dominancia=_to_float(item.get("btc_d")), n_moedas=item.get("coins_count"),
        volume_total=_to_float(item.get("total_volume")),
    )


def finint_defillama_protocol_tvl(slug):
    """TVL atual e histórico de um protocolo DeFi."""
    slug_txt = _require_str(slug, "slug do protocolo")
    url = f"https://api.llama.fi/protocol/{quote(slug_txt)}"
    dados, erro = _fetch_json(url, "defillama", ("api.llama.fi",))
    if erro is not None:
        return erro
    serie = [
        {"data": datetime.fromtimestamp(p.get("date", 0)).strftime("%Y-%m-%d") if p.get("date") else "", "tvl": p.get("totalLiquidityUSD")}
        for p in (dados or {}).get("tvl") or []
    ]
    return _ok(
        "defillama", protocolo=(dados or {}).get("name"), slug=slug_txt,
        tvl_atual=(dados or {}).get("tvl", [{}])[-1:][0].get("totalLiquidityUSD") if (dados or {}).get("tvl") else None,
        historico=serie, cadeias=list(((dados or {}).get("chainTvls") or {}).keys()),
    )


def finint_defillama_chain_tvl(cadeia=None):
    """TVL por cadeia e ranking de cadeias."""
    dados, erro = _fetch_json("https://api.llama.fi/v2/chains", "defillama", ("api.llama.fi",))
    if erro is not None:
        return erro
    cadeias = [
        {"cadeia": item.get("name"), "tvl": item.get("tvl")}
        for item in (dados or []) if isinstance(item, dict)
    ]
    cadeias.sort(key=lambda c: -(c["tvl"] or 0))
    total = sum(c["tvl"] or 0 for c in cadeias)
    for item in cadeias:
        item["participacao"] = round((item["tvl"] or 0) / total, 4) if total else 0.0
    if cadeia:
        cadeias = [c for c in cadeias if _norm(cadeia) in _norm(c["cadeia"])]
    return _ok("defillama", cadeias=cadeias)


def finint_defillama_stablecoins(stablecoin=None, cadeia=None):
    """Oferta de stablecoins por moeda e por cadeia."""
    url = "https://stablecoins.llama.fi/stablecoins?includePrices=true"
    dados, erro = _fetch_json(url, "defillama", ("stablecoins.llama.fi",))
    if erro is not None:
        return erro
    oferta: list[dict[str, Any]] = []
    for item in (dados or {}).get("peggedAssets") or []:
        if stablecoin and _norm(stablecoin) not in _norm(str(item.get("name") or "") + str(item.get("symbol") or "")):
            continue
        circulante = item.get("circulating") or {}
        por_cadeia = circulante.get("peggedUSD") if isinstance(circulante.get("peggedUSD"), dict) else {}
        if cadeia and isinstance(por_cadeia, dict):
            por_cadeia = {k: v for k, v in por_cadeia.items() if _norm(cadeia) in _norm(k)}
        oferta.append({
            "nome": item.get("name"), "simbolo": item.get("symbol"),
            "oferta_total": circulante.get("peggedUSD") if not isinstance(circulante.get("peggedUSD"), dict) else sum(por_cadeia.values()) if por_cadeia else None,
            "por_cadeia": por_cadeia,
        })
    return _ok("defillama", stablecoins=oferta)


def finint_defillama_yields(protocolo=None, cadeia=None):
    """Pools de rendimento (APY) por protocolo/cadeia."""
    dados, erro = _fetch_json("https://yields.llama.fi/pools", "defillama", ("yields.llama.fi",))
    if erro is not None:
        return erro
    pools: list[dict[str, Any]] = []
    for item in (dados or {}).get("data") or []:
        if protocolo and _norm(protocolo) not in _norm(str(item.get("project") or "")):
            continue
        if cadeia and _norm(cadeia) not in _norm(str(item.get("chain") or "")):
            continue
        pools.append({
            "pool": item.get("pool"), "cadeia": item.get("chain"), "protocolo": item.get("project"),
            "simbolo": item.get("symbol"), "apy": item.get("apy"), "tvl": item.get("tvlUsd"),
        })
    pools.sort(key=lambda p: -(p["apy"] or 0))
    return _ok("defillama", pools=pools[:100], total=len(pools))


def finint_defillama_fees(cadeia_ou_protocolo):
    """Taxas e receita de protocolos/cadeias por dia."""
    alvo = _require_str(cadeia_ou_protocolo, "cadeia ou protocolo")
    url = f"https://api.llama.fi/overview/fees/{quote(alvo)}?dataType=dailyFees"
    dados, erro = _fetch_json(url, "defillama", ("api.llama.fi",))
    if erro is not None:
        return erro
    serie = [
        {"data": datetime.fromtimestamp(p[0]).strftime("%Y-%m-%d") if p and p[0] else "", "taxas": p[1] if len(p) > 1 else None}
        for p in ((dados or {}).get("totalDataChart") or [])
    ]
    return _ok("defillama", alvo=alvo, taxas=serie)


def finint_defillama_dex_volume(cadeia=None, periodo=None):
    """Volume de DEX por cadeia/protocolo."""
    alvo = (cadeia or "all").strip()
    url = f"https://api.llama.fi/overview/dexs/{quote(alvo)}?dataType=dailyVolume"
    dados, erro = _fetch_json(url, "defillama", ("api.llama.fi",))
    if erro is not None:
        return erro
    serie = [
        {"data": datetime.fromtimestamp(p[0]).strftime("%Y-%m-%d") if p and p[0] else "", "volume": p[1] if len(p) > 1 else None}
        for p in ((dados or {}).get("totalDataChart") or [])
    ]
    if periodo:
        serie = [s for s in serie if str(periodo) in s["data"]]
    return _ok("defillama", cadeia=alvo, volumes=serie)


def finint_defillama_hacks(protocolo=None, ano=None):
    """Histórico de hacks/exploits DeFi (valor perdido, protocolo, data)."""
    dados, erro = _fetch_json("https://api.llama.fi/hacks", "defillama", ("api.llama.fi",))
    if erro is not None:
        return erro
    incidentes: list[dict[str, Any]] = []
    for item in (dados or []) if isinstance(dados, list) else []:
        if protocolo and _norm(protocolo) not in _norm(str(item.get("name") or "")):
            continue
        data_inc = str(item.get("date") or "")
        if ano and str(ano) not in data_inc:
            continue
        incidentes.append({
            "protocolo": item.get("name"), "data": data_inc,
            "valor_perdido": item.get("amount"), "tecnica": item.get("technique"),
            "cadeia": item.get("chain"),
        })
    return _ok("defillama", incidentes=incidentes)


def finint_coinmetrics_asset_metrics(ativo, metricas=None, periodo=None):
    """Métricas on-chain de um ativo (endereços ativos, txs, MVRV, hash rate)."""
    ativo_txt = _require_str(ativo, "ativo").lower()
    lista_metricas = metricas or ["AdrActCnt", "TxCnt", "MVRV", "HashRate"]
    params = {
        "assets": ativo_txt, "metrics": ",".join(lista_metricas),
        "frequency": "1d", "pretty": "true",
    }
    if periodo:
        partes = str(periodo).split(":")
        if len(partes) == 2:
            params["start_time"] = partes[0]
            params["end_time"] = partes[1]
    url = "https://community-api.coinmetrics.io/v4/timeseries/asset-metrics?" + urlencode(params)
    dados, erro = _fetch_json(url, "coinmetrics", ("community-api.coinmetrics.io",))
    if erro is not None:
        return erro
    serie = [
        {"ativo": item.get("asset"), "data": item.get("time"),
         **{m: item.get(m) for m in lista_metricas}}
        for item in (dados or {}).get("data") or []
    ]
    return _ok("coinmetrics", ativo=ativo_txt, metricas=lista_metricas, serie=serie)


def finint_coinmetrics_exchange_flows(ativo, periodo=None):
    """Fluxos de entrada/saída de exchanges de BTC/ETH (USD)."""
    return finint_coinmetrics_asset_metrics(ativo, metricas=["FlowInUSD", "FlowOutUSD"], periodo=periodo)


# ---------------------------------------------------------------------------
# Análise de padrões — AML e fraude (offline sobre dados públicos)
# ---------------------------------------------------------------------------

def finint_aml_benford_test(valores):
    """Teste de Benford sobre uma lista de valores (desvio dos dígitos líderes)."""
    if not valores or len(valores) < 10:
        raise ValidationError("informe ao menos 10 valores")
    primeiros: dict[int, int] = {d: 0 for d in range(1, 10)}
    total = 0
    for valor in valores:
        numero = _to_float(valor)
        if numero is None or numero <= 0:
            continue
        digito = int(str(numero).lstrip("0.")[0]) if str(numero).lstrip("0.") else 0
        if 1 <= digito <= 9:
            primeiros[digito] += 1
            total += 1
    if total < 10:
        raise ValidationError("poucos valores positivos para o teste")
    esperado = {d: math.log10(1 + 1 / d) for d in range(1, 10)}
    chi2 = sum((primeiros[d] - total * esperado[d]) ** 2 / (total * esperado[d]) for d in range(1, 10))
    desvio = {str(d): round(primeiros[d] / total - esperado[d], 4) for d in range(1, 10)}
    return _ok(
        "offline", n=total, chi2=round(chi2, 2), desvio=desvio,
        suspeito=chi2 > 15.51,
        aviso="chi² acima de 15,51 (p<0,05) sugere desvio de Benford; é sinal, não prova",
    )


def finint_aml_round_amount_flag(valores):
    """Sinaliza valores redondos/suspeitos numa lista de transações."""
    if not valores:
        raise ValidationError("lista de valores vazia")
    redondos: list[float] = []
    total = 0
    for valor in valores:
        numero = _to_float(valor)
        if numero is None:
            continue
        total += 1
        if numero > 0 and (numero % 1000 == 0 or numero % 500 == 0 or (numero % 100 == 0 and numero >= 1000)):
            redondos.append(numero)
    return _ok(
        "offline", total=total, redondos=redondos,
        proporcao=round(len(redondos) / total, 4) if total else 0.0,
        suspeito=len(redondos) / total > 0.3 if total else False,
    )


def finint_aml_structuring_flag(transacoes, limiar=10000.0):
    """Detecta padrão de fracionamento (várias operações logo abaixo de um limiar)."""
    if not transacoes:
        raise ValidationError("lista de transações vazia")
    try:
        limite = float(limiar)
    except (TypeError, ValueError):
        raise ValidationError("limiar inválido") from None
    proximas: list[dict[str, Any]] = []
    for tx in transacoes:
        if isinstance(tx, dict):
            valor = _to_float(tx.get("valor"))
            data_tx = str(tx.get("data") or "")
        else:
            valor = _to_float(tx)
            data_tx = ""
        if valor is None:
            continue
        if limite * 0.8 <= valor < limite:
            proximas.append({"valor": valor, "data": data_tx})
    padrao = len(proximas) >= 3
    return _ok(
        "offline", limiar=limite, operacoes_abaixo_limiar=len(proximas),
        operacoes=proximas, padrao=padrao,
        aviso="fracionamento é sinal de estruturação; confirme a origem dos dados",
    )


def finint_aml_velocity_score(transacoes):
    """Escore de velocidade/volume de uma carteira ou conta a partir de lista pública de txs."""
    if not transacoes:
        raise ValidationError("lista de transações vazia")
    valores: list[float] = []
    datas: list[str] = []
    for tx in transacoes:
        if isinstance(tx, dict):
            valor = _to_float(tx.get("valor"))
            if tx.get("data"):
                datas.append(str(tx["data"])[:10])
        else:
            valor = _to_float(tx)
        if valor is not None:
            valores.append(valor)
    if not valores:
        raise ValidationError("nenhum valor válido nas transações")
    dias = len(set(datas)) if datas else 1
    giro = sum(valores)
    txs_dia = len(valores) / dias
    media = giro / len(valores)
    score = min(100.0, (txs_dia * 2) + (math.log10(giro + 1) * 8))
    return _ok(
        "offline", transacoes=len(valores), dias=dias, txs_por_dia=round(txs_dia, 2),
        giro=round(giro, 2), valor_medio=round(media, 2), score=round(score, 1),
    )


def finint_aml_trade_mispricing_flag(ncm, valor, kg, preco_ref):
    """Compara preço unitário de uma operação com preço de referência (Comex/mundo)."""
    ncm_txt = _require_str(ncm, "NCM")
    valor_f = _to_float(valor)
    kg_f = _to_float(kg)
    ref = _to_float(preco_ref)
    if valor_f is None or kg_f is None or ref is None or kg_f <= 0 or ref <= 0:
        raise ValidationError("valor, kg e preco_ref devem ser números positivos")
    unitario = valor_f / kg_f
    desvio = (unitario - ref) / ref
    return _ok(
        "offline", ncm=ncm_txt, preco_unitario=round(unitario, 4), preco_referencia=ref,
        desvio_pct=round(desvio * 100, 2), suspeito=abs(desvio) > 0.5,
        aviso="desvio acima de 50% do preço de referência é sinal de sub/superfaturamento",
    )


def finint_aml_shell_signals(cnpj_ou_empresa, dados=None):
    """Sinais de empresa de fachada a partir de registros públicos."""
    alvo = _require_str(cnpj_ou_empresa, "CNPJ ou empresa")
    dados = dados or {}
    sinais: list[str] = []
    score = 0
    idade = _to_float(dados.get("idade_anos"))
    if idade is not None and idade < 1:
        sinais.append("empresa com menos de 1 ano")
        score += 20
    n_socios = _to_float(dados.get("n_socios"))
    if n_socios is not None and n_socios <= 1:
        sinais.append("sócio único ou sem sócios identificados")
        score += 10
    if dados.get("endereco_compartilhado"):
        sinais.append("endereço compartilhado com muitas empresas")
        score += 20
    capital = _to_float(dados.get("capital_social"))
    faturamento = _to_float(dados.get("faturamento_estimado"))
    if capital is not None and faturamento is not None and capital > 0 and faturamento / capital > 100:
        sinais.append("faturamento muito acima do capital social")
        score += 25
    if dados.get("sem_empregados"):
        sinais.append("sem empregados registrados")
        score += 15
    if dados.get("sem_site_ou_atividade"):
        sinais.append("sem atividade operacional identificável")
        score += 10
    return _ok(
        "offline", alvo=alvo, sinais=sinais, score=min(score, 100),
        risco="alto" if score >= 50 else ("médio" if score >= 25 else "baixo"),
    )


def finint_aml_risk_score(nome_ou_cnpj, pais=None, dados_empresa=None):
    """Escore composto de risco AML de uma contraparte (sanções, FATF, offshore, inidôneos)."""
    alvo = _require_str(nome_ou_cnpj, "nome ou CNPJ")
    fatores: list[dict[str, Any]] = []
    score = 0
    ofac = finint_ofac_consolidated_check(alvo)
    if ofac.get("ok") and ofac.get("encontrados"):
        fatores.append({"fator": "em lista OFAC", "peso": 50})
        score += 50
    uk = finint_uk_sanctions_check(alvo)
    if uk.get("ok") and uk.get("encontrados"):
        fatores.append({"fator": "em lista do Reino Unido", "peso": 40})
        score += 40
    wb = finint_wb_debarred_check(alvo)
    if wb.get("ok") and wb.get("encontrados"):
        fatores.append({"fator": "inidôneo no Banco Mundial", "peso": 25})
        score += 25
    if pais:
        fatf = finint_fatf_jurisdiction_status(pais)
        if fatf.get("status") == "lista_preta":
            fatores.append({"fator": "jurisdição em lista preta do FATF", "peso": 30})
            score += 30
        elif fatf.get("status") == "lista_cinzenta":
            fatores.append({"fator": "jurisdição em lista cinzenta do FATF", "peso": 15})
            score += 15
    if dados_empresa:
        fachada = finint_aml_shell_signals(alvo, dados=dados_empresa)
        if fachada.get("score", 0) >= 25:
            fatores.append({"fator": "sinais de empresa de fachada", "peso": fachada["score"] // 2})
            score += fachada["score"] // 2
    score = min(score, 100)
    return _ok(
        "aml_risk", alvo=alvo, score=score,
        risco="alto" if score >= 50 else ("médio" if score >= 20 else "baixo"),
        fatores=fatores,
        fontes=["OFAC", "UK Sanctions List", "Banco Mundial", "FATF", "registros públicos"],
        aviso="escore de indícios; não é prova nem parecer jurídico",
    )


def finint_aml_network_exposure(empresa, relacoes=None):
    """Exposição de uma empresa na rede de contrapartes públicas (sócios, administradores)."""
    empresa_txt = _require_str(empresa, "empresa")
    relacoes = relacoes or []
    nos: list[dict[str, Any]] = [{"id": empresa_txt, "tipo": "empresa", "risco": 0}]
    arestas: list[dict[str, Any]] = []
    nos_risco: list[dict[str, Any]] = []
    for rel in relacoes:
        if not isinstance(rel, dict):
            continue
        nome_rel = str(rel.get("nome") or "")
        tipo = str(rel.get("tipo") or "relacionado")
        risco = int(rel.get("risco") or 0)
        nos.append({"id": nome_rel, "tipo": tipo, "risco": risco})
        arestas.append({"de": empresa_txt, "para": nome_rel, "tipo": tipo})
        if risco > 0:
            nos_risco.append({"nome": nome_rel, "tipo": tipo, "risco": risco, "motivo": rel.get("motivo")})
    caminhos = [f"{empresa_txt} -> {n['nome']}" for n in nos_risco]
    return _ok(
        "offline", empresa=empresa_txt, nos=nos, arestas=arestas,
        nos_de_risco=nos_risco, caminhos=caminhos,
    )


def finint_aml_crypto_mixer_flag(endereco):
    """Verifica endereço cripto contra endereços de mixers designados (OFAC)."""
    endereco_txt = _require_str(endereco, "endereço")
    out = finint_ofac_crypto_addresses(endereco=endereco_txt)
    sinalizado = bool(out.get("ok") and out.get("encontrados"))
    fonte = "OFAC (SDN)" if sinalizado else None
    programa = ""
    if sinalizado and out.get("enderecos"):
        programa = out["enderecos"][0].get("programa", "")
    return _ok(
        "aml_mixer", endereco=endereco_txt, sinalizado=sinalizado,
        fonte=fonte, programa=programa,
        aviso="endereço designado pela OFAC indica mixer sancionado; confirme na lista oficial",
    )


def finint_fraud_ponzi_return_flag(retorno_prometido, prazo_meses=None, taxa_referencia=None):
    """Sinaliza promessa de retorno incompatível com o mercado (vs. Selic/Tesouro)."""
    retorno = _to_float(retorno_prometido)
    if retorno is None:
        raise ValidationError("retorno_prometido inválido: esperado número (ex.: 0.05 = 5% ao mês)")
    taxa = _to_float(taxa_referencia) if taxa_referencia is not None else None
    fonte_taxa = "informada"
    if taxa is None:
        focus = finint_bcb_focus_annual("Selic")
        if focus.get("ok") and focus.get("expectativas"):
            mediana = focus["expectativas"][0].get("mediana")
            if mediana is not None:
                taxa = mediana / 100.0
                fonte_taxa = "Focus/BCB (Selic anual esperada)"
        if taxa is None:
            return _fail(
                "fraud_ponzi",
                "não foi possível obter a Selic esperada (Focus); informe taxa_referencia=",
            )
    prazo = int(prazo_meses) if prazo_meses else 12
    retorno_anual = ((1 + retorno) ** (12 if retorno < 1 and prazo <= 12 else 1) - 1) if retorno < 1 else retorno
    if retorno >= 1:
        retorno_anual = retorno
    desvio = retorno_anual / taxa if taxa else 0.0
    return _ok(
        "fraud_ponzi", retorno_prometido=retorno, prazo_meses=prazo,
        taxa_referencia=taxa, fonte_taxa=fonte_taxa,
        retorno_anualizado=round(retorno_anual, 4), multiplo_da_selic=round(desvio, 2),
        suspeito=desvio > 2.0,
        aviso="retorno acima de 2x a Selic é sinal clássico de fraude; investigue antes de investir",
    )


def finint_fraud_redflags_report(empresa_ou_pessoa, retorno_prometido=None, dados_empresa=None):
    """Relatório de red flags de fraude de investimento (sanções, offshore, retorno)."""
    alvo = _require_str(empresa_ou_pessoa, "empresa ou pessoa")
    redflags: list[dict[str, Any]] = []
    ofac = finint_ofac_consolidated_check(alvo)
    if ofac.get("ok") and ofac.get("encontrados"):
        redflags.append({"flag": "em lista de sanções OFAC", "fonte": "OFAC"})
    icij = finint_icij_pep_crosscheck(alvo)
    if icij.get("ok") and icij.get("em_offshore"):
        redflags.append({"flag": "exposição offshore (ICIJ)", "fonte": "ICIJ Offshore Leaks"})
    if retorno_prometido is not None:
        ponzi = finint_fraud_ponzi_return_flag(retorno_prometido)
        if ponzi.get("ok") and ponzi.get("suspeito"):
            redflags.append({"flag": "retorno prometido incompatível com o mercado", "fonte": "Focus/BCB"})
    if dados_empresa:
        fachada = finint_aml_shell_signals(alvo, dados=dados_empresa)
        if fachada.get("score", 0) >= 25:
            redflags.append({"flag": "sinais de empresa de fachada", "fonte": "registros públicos"})
    return _ok(
        "fraud_redflags", alvo=alvo, redflags=redflags, total=len(redflags),
        veredito="red flags encontradas — investigar antes de qualquer aporte" if redflags else "nenhuma red flag nas fontes consultadas",
    )


# ---------------------------------------------------------------------------
# Macro extra (Banco Mundial, FMI, BIS, BCE, Eurostat, FRED, Tesouro dos EUA)
# ---------------------------------------------------------------------------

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
                    dims[dimensoes_serie[i].get("id") or str(i)] = str(valores[int(parte)].get("name") or valores[int(parte)].get("id") or parte)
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


def finint_worldbank_indicator(indicador, pais, inicio=None, fim=None):
    """Série de um indicador do Banco Mundial por país."""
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


def finint_worldbank_country(pais):
    """Indicadores-chave de um país (PIB, inflação, desemprego)."""
    pais_txt = _require_str(pais, "país")
    mapa = {
        "pib_usd": "NY.GDP.MKTP.CD",
        "pib_per_capita_usd": "NY.GDP.PCAP.CD",
        "inflacao_pct": "FP.CPI.TOTL.ZG",
        "desemprego_pct": "SL.UEM.TOTL.ZS",
        "comercio_pct_pib": "NE.TRD.GNFS.ZS",
    }
    indicadores: dict[str, Any] = {}
    for chave, codigo in mapa.items():
        out = finint_worldbank_indicator(codigo, pais_txt)
        if not out.get("ok"):
            return out
        serie = out.get("serie") or []
        indicadores[chave] = serie[-1] if serie else None
    return _ok("worldbank", pais=pais_txt, indicadores=indicadores)


def finint_imf_indicator(indicador, pais, dataset="WEO"):
    """Série de um indicador do FMI por país (SDMX, Data API)."""
    ind = _require_str(indicador, "indicador")
    pais_txt = _require_str(pais, "país").upper()
    ds = _require_str(dataset, "dataset").upper()
    url = f"https://api.imf.org/external/sdmx/2.1/data/{ds}/{pais_txt}.{ind}?format=jsondata"
    dados, erro = _fetch_json(url, "imf", ("api.imf.org",))
    if erro is not None:
        return erro
    return _ok("imf", indicador=ind, pais=pais_txt, dataset=ds, serie=_sdmx_series(dados))


def finint_bis_policy_rates(pais):
    """Taxas de política monetária por país (BIS, WS_CBPOL)."""
    pais_txt = _require_str(pais, "país").upper()
    if not _ISO2_RE.fullmatch(pais_txt):
        raise ValidationError("país inválido: esperado código ISO2")
    url = f"https://stats.bis.org/api/v1/data/WS_CBPOL,1.0/{pais_txt}.M.?format=jsondata"
    dados, erro = _fetch_json(url, "bis", ("stats.bis.org",))
    if erro is not None:
        return erro
    return _ok("bis", pais=pais_txt, serie=_sdmx_series(dados))


def finint_ecb_exchange_rates(data=None):
    """Câmbio de referência do euro por moeda e data (BCE, SDW/EXR)."""
    params = {"format": "jsondata"}
    if data:
        params["startPeriod"] = _require_data(data, "data")
    url = "https://data-api.ecb.europa.eu/service/data/EXR/M..EUR.SP00.A?" + urlencode(params)
    dados, erro = _fetch_json(url, "ecb", ("data-api.ecb.europa.eu",))
    if erro is not None:
        return erro
    return _ok("ecb", serie=_sdmx_series(dados))


def finint_ecb_interest_rates(chave=None):
    """Taxas de juro do BCE por período (SDW; passe a chave SDW da série)."""
    chave_txt = chave or "M.U2.EUR.RT.MM.EURIBOR3TD_.HSTA"
    url = f"https://data-api.ecb.europa.eu/service/data/FM/{quote(chave_txt)}?format=jsondata"
    dados, erro = _fetch_json(url, "ecb", ("data-api.ecb.europa.eu",))
    if erro is not None:
        return erro
    return _ok("ecb", chave=chave_txt, serie=_sdmx_series(dados))


def finint_eurostat_indicator(indicador, pais):
    """Série de um indicador do Eurostat por país."""
    ind = _require_str(indicador, "indicador").lower()
    pais_txt = _require_str(pais, "país").upper()
    mapa = {
        "pib": "nama_10_gdp", "hicp": "prc_hicp_manr",
        "desemprego": "une_rt_a", "inflacao": "prc_hicp_manr",
    }
    codigo = mapa.get(ind, ind)
    url = (
        f"https://ec.europa.eu/eurostat/api/dissemination/statistics/1.0/data/{quote(codigo)}"
        f"?format=JSON&lang=EN&geo={pais_txt}"
    )
    dados, erro = _fetch_json(url, "eurostat", ("ec.europa.eu",))
    if erro is not None:
        return erro
    serie: list[dict[str, Any]] = []
    try:
        dimensao = (dados or {}).get("dimension") or {}
        tempos = dimensao.get("time", {}).get("category", {}).get("index") or {}
        valores = (dados or {}).get("value") or {}
        geo_idx = (dimensao.get("geo", {}).get("category", {}).get("index") or {}).get(pais_txt, 0)
        n_tempos = len(tempos)
        for tempo, idx_t in tempos.items():
            chave = str(geo_idx * n_tempos + idx_t)
            if chave in valores:
                serie.append({"periodo": tempo, "valor": valores[chave]})
    except (AttributeError, TypeError, KeyError):
        serie = []
    serie.sort(key=lambda s: str(s.get("periodo") or ""))
    return _ok("eurostat", indicador=ind, dataset=codigo, pais=pais_txt, serie=serie)


def finint_fred_series_csv(serie):
    """Série econômica do FRED via CSV público (sem chave)."""
    serie_txt = _require_str(serie, "série").upper()
    url = "https://fred.stlouisfed.org/graph/fredgraph.csv?" + urlencode({"id": serie_txt})
    texto, erro = _fetch_text(url, "fred", ("fred.stlouisfed.org",), max_bytes=8 * 1024 * 1024)
    if erro is not None:
        return erro
    assert texto is not None
    linhas = _csv_rows(texto)
    serie_out = [
        {"data": _pick(l, "date"), "valor": _pick_num(l, "value")}
        for l in linhas if _pick(l, "date")
    ]
    return _ok("fred", serie=serie_txt, valores=serie_out)


def finint_treasury_debt(data):
    """Dívida pública dos EUA por data (dívida ao centavo, FiscalData API)."""
    data_txt = _require_data(data, "data")
    url = (
        "https://api.fiscaldata.treasury.gov/services/api/fiscal_service/v2/accounting/od/debt_to_penny?"
        + urlencode({"filter": f"record_date:eq:{data_txt}", "page[size]": 5})
    )
    dados, erro = _fetch_json(url, "treasury_fiscaldata", ("api.fiscaldata.treasury.gov",))
    if erro is not None:
        return erro
    itens = (dados or {}).get("data") or []
    if not itens:
        return _fail("treasury_fiscaldata", f"sem registro de dívida em {data_txt}")
    item = itens[0]
    return _ok(
        "treasury_fiscaldata", data=data_txt,
        divida_total=_to_float(item.get("tot_pub_debt_out_amt")),
        divida_publico=_to_float(item.get("debt_held_by_public_amt")),
        divida_intragovernamental=_to_float(item.get("intragov_hold_amt")),
    )
