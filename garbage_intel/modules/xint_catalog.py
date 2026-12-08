"""Catálogo central das funções *INT (mega-expansão 2026-12-07).

Ponto único de entrada para as 1081 funções implementadas dos 29
módulos ``xint_*`` (manifesto ``xint-manifest.json``: 1086 funções,
454 fontes; 5 funções não foram implementadas e NÃO estão aqui —
ver ``SKIPPED_FUNCTIONS``). Não faz rede e não registra conectores:
só expõe as funções para o fan-out do ``intel.py``, a investigação
e a interface usarem quando quiserem. Ver o relatório em
``workspace/garbeige-funcoes/implementacao-xint.md``.

Este arquivo foi GERADO por script a partir do AST dos módulos
``xint_*`` (não escreva a lista à mão): regenere-o se um módulo
``xint_*`` ganhar ou perder funções públicas.

Totais por disciplina: acint 31, comint 33, cybint 66, econint 83, elint 35, finint 112, geoint 117, humint 33, imint 67, irint 2, legint 17, masint 62, medint 18, nucint 5, osint 85, polint 4, radint 3, sigint 82, socmint 130, techint 60, webint 36.

Limitação LGPD: as funções aqui listadas só consultam fontes públicas
ou dados fornecidos pelo operador; nada de doxxing nem dado restrito.
"""

from __future__ import annotations

from typing import Any, Callable

from . import xint_acint
from . import xint_comint
from . import xint_cybint
from . import xint_econint
from . import xint_elint
from . import xint_finint
from . import xint_geoint
from . import xint_humint
from . import xint_imint
from . import xint_irint
from . import xint_masint
from . import xint_medint
from . import xint_nucint
from . import xint_osint_culture
from . import xint_osint_energy
from . import xint_osint_env
from . import xint_osint_legal
from . import xint_osint_patents
from . import xint_osint_research
from . import xint_osint_space
from . import xint_osint_sports
from . import xint_osint_transport
from . import xint_osint_weather
from . import xint_polint
from . import xint_radint
from . import xint_sigint
from . import xint_socmint
from . import xint_techint
from . import xint_webint

__all__ = ["GROUPS", "XINT_FUNCTIONS", "SKIPPED_FUNCTIONS", "list_all", "get_function"]

# Funções do manifesto que NÃO foram implementadas (e por quê).
# Não entram no catálogo: a fonte exige credencial/chave ou conta.
SKIPPED_FUNCTIONS: dict[str, str] = {
    "cybint_fetch_vulnesis_vdb": "Vulnesis VDB API v2 exige credencial (Authorization: ApiKey); a oferta 'sem chave, 50/dia' do manifesto refere-se a v1, descontinuada",
    "econint_wto_indicator": "API da OMC exige chave gratuita obrigatória",
    "econint_wto_services_trade": "API da OMC exige chave gratuita obrigatória",
    "webint_http_archive_query": "exige BigQuery com conta Google",
    "webint_mlab_data": "exige BigQuery com conta Google",
}

# disciplina -> módulo -> (módulo, [nomes das funções públicas, na ordem de definição])
GROUPS: dict[str, dict[str, tuple[Any, list[str]]]] = {
    "acint": {
        "acint": (xint_acint, [
            "acint_usgs_earthquakes_recent", "acint_usgs_earthquakes_near", "acint_usgs_earthquake_by_id", "acint_usgs_earthquake_count", "acint_usgs_earthquake_magnitude_stats", "acint_emsc_earthquakes_recent",
            "acint_emsc_earthquakes_near", "acint_geofon_earthquakes_recent", "acint_iris_station_list", "acint_iris_station_near", "acint_raspberry_shake_stations_near", "acint_seismic_magnitude_energy",
            "acint_seismic_intensity_estimate", "acint_volcano_eruptions_recent", "acint_volcano_by_name", "acint_ndbc_buoy_parse", "acint_ndbc_buoy_latest", "acint_ndbc_buoy_list_active",
            "acint_ndbc_buoy_wave_summary", "acint_noaa_tide_predictions", "acint_noaa_water_level", "acint_noaa_tide_stations_near", "acint_noaa_currents_predictions", "acint_sea_level_trend",
            "acint_noaa_marine_conditions", "acint_openmeteo_marine_forecast", "acint_ioos_station_search", "acint_argo_float_search", "acint_lightning_maps_url", "acint_gnss_cors_station_search",
            "acint_gnss_igs_station_search",
        ]),
    },
    "comint": {
        "comint": (xint_comint, [
            "comint_aprs_callsign_validate", "comint_aprs_maidenhead_encode", "comint_aprs_maidenhead_decode", "comint_aprs_symbol_decode", "comint_aprs_packet_parse", "comint_callsign_lookup_callook",
            "comint_callsign_lookup_hamqth", "comint_callsign_country_decode", "comint_dmr_id_lookup_radioid", "comint_dmr_id_validate", "comint_brandmeister_lastheard", "comint_brandmeister_talkgroup_list",
            "comint_repeaterbook_repeaters_near", "comint_repeaterbook_repeater_search", "comint_pskreporter_spots_by_callsign", "comint_pskreporter_band_activity_summary", "comint_rbn_spot_parse", "comint_rbn_spots_by_callsign",
            "comint_wspr_spots_by_callsign", "comint_wspr_propagation_summary", "comint_dxcluster_spots_recent", "comint_hf_band_plan_lookup", "comint_ncdxf_beacon_schedule", "comint_voacap_prediction_url",
            "comint_shortwave_station_by_frequency", "comint_shortwave_schedule_parse_eibi", "comint_shortwave_schedule_parse_hfcc", "comint_shortwave_broadcast_now", "comint_time_signal_stations", "comint_priyom_station_lookup",
            "comint_kiwisdr_receivers_near", "comint_websdr_receivers_list", "comint_sdr_receiver_by_frequency",
        ]),
    },
    "cybint": {
        "cybint": (xint_cybint, [
            "cybint_check_ioc_threatminer", "cybint_check_ip_stopforumspam", "cybint_check_domain_surbl", "cybint_check_domain_uribl", "cybint_check_domain_spamhaus_dbl", "cybint_check_ip_spamhaus_zen",
            "cybint_check_hash_cymru_mhr", "cybint_check_url_talos_reputation", "cybint_check_indicator_filescan", "cybint_check_ip_firehol", "cybint_check_ip_ipsum", "cybint_check_ip_blocklistde",
            "cybint_check_ip_cins_army", "cybint_aggregate_ioc_verdict", "cybint_submit_filescan", "cybint_sync_phishing_database", "cybint_sync_firehol_lists", "cybint_sync_ipsum_lists",
            "cybint_sync_blocklistde", "cybint_sync_cins_army", "cybint_sync_etopen_rules", "cybint_sync_misp_warninglists", "cybint_sync_misp_galaxy", "cybint_match_ioc_against_feeds",
            "cybint_fetch_cve_org_record", "cybint_search_cve_org", "cybint_search_cvefeed", "cybint_fetch_project_zero_itw", "cybint_fetch_debian_tracker", "cybint_fetch_arch_tracker",
            "cybint_fetch_gentoo_glsa", "cybint_fetch_alpine_secdb", "cybint_fetch_msrc_cvrf", "cybint_fetch_msrc_sug", "cybint_fetch_mozilla_mfsa", "cybint_fetch_cisa_advisories_rss",
            "cybint_fetch_cisa_ics_advisories_rss", "cybint_fetch_owasp_top10", "cybint_check_product_eol", "cybint_score_cve_priority", "cybint_fetch_ssvc_models", "cybint_fetch_veris_vocab",
            "cybint_fetch_safety_db", "cybint_fetch_ruby_advisory_db", "cybint_fetch_friends_of_php_advisories", "cybint_fetch_rustsec_db", "cybint_fetch_go_vulndb", "cybint_search_packetstorm",
            "cybint_search_cxsecurity", "cybint_sync_attack_stix", "cybint_sync_capec", "cybint_sync_cwe", "cybint_sync_d3fend", "cybint_sync_car_analytics",
            "cybint_sync_atlas_stix", "cybint_sync_sigma_rules", "cybint_sync_yara_forge", "cybint_sync_signature_base", "cybint_sync_nuclei_templates", "cybint_sync_elastic_detection_rules",
            "cybint_sync_atomic_red_team", "cybint_lookup_lolbas", "cybint_lookup_gtfobins", "cybint_lookup_loldrivers", "cybint_search_metasploit_modules", "cybint_sigma_rule_match_log",
        ]),
    },
    "econint": {
        "econint": (xint_econint, [
            "econint_wb_indicator", "econint_wb_country_profile", "econint_wb_indicator_compare", "econint_wb_projects", "econint_wits_tariff", "econint_imf_weo",
            "econint_imf_country", "econint_imf_sdr_rate", "econint_oecd_indicator", "econint_oecd_dataset_list", "econint_eurostat_dataset", "econint_eurostat_indicator",
            "econint_ecb_exchange_rates", "econint_ecb_interest_rates", "econint_ecb_dataset", "econint_bis_dataset", "econint_bis_credit_gap", "econint_bis_exchange_rate",
            "econint_bls_series", "econint_bls_cpi", "econint_bls_unemployment", "econint_census_acs", "econint_owid_indicator", "econint_comtrade_flow",
            "econint_comtrade_partner_share", "econint_comtrade_top_products", "econint_comtrade_balance", "econint_comtrade_availability", "econint_oec_bilateral_trade", "econint_oec_country_profile",
            "econint_oec_complexity", "econint_oec_tariffs", "econint_unctad_indicator", "econint_unctad_fdi", "econint_unctad_trade", "econint_cepii_baci_flow",
            "econint_sidra_table", "econint_sidra_metadata", "econint_sidra_ipca", "econint_sidra_pnad_unemployment", "econint_sidra_pib_municipio", "econint_ipeadata_serie",
            "econint_ipeadata_search", "econint_ipeadata_ultimo_valor", "econint_fgv_indicator", "econint_caged_saldo", "econint_cepal_indicator", "econint_ilo_indicator",
            "econint_ilo_unemployment", "econint_labor_productivity", "econint_informality_rate", "econint_usaspending_recipient", "econint_usaspending_awards", "econint_usaspending_agency_totals",
            "econint_ted_awards", "econint_ted_tenders_open", "econint_eu_fts_beneficiary", "econint_eu_fts_program_totals", "econint_cordis_project", "econint_cordis_participant",
            "econint_unodc_indicator", "econint_ti_cpi_country", "econint_ti_cpi_compare", "econint_basel_aml_score", "econint_basel_aml_compare", "econint_undp_hdi",
            "econint_undp_hdi_compare", "econint_kof_globalisation", "econint_heritage_freedom", "econint_fraser_freedom", "econint_wipo_gii", "econint_faostat_price",
            "econint_opec_production", "econint_gioc_score", "econint_fragile_states_score", "econint_tjn_secrecy_score", "econint_country_risk_profile", "econint_trade_dependency",
            "econint_fx_volatility", "econint_inflation_compare", "econint_gdp_compare", "econint_ppp_compare", "econint_tax_revenue_compare",
        ]),
    },
    "elint": {
        "elint": (xint_elint, [
            "elint_fcc_license_by_callsign", "elint_fcc_license_search", "elint_fcc_license_by_frequency", "elint_fcc_tower_by_asr", "elint_fcc_tower_near", "elint_fcc_id_lookup",
            "elint_anatel_mosaico_product_search", "elint_anatel_coverage_by_municipality", "elint_anatel_frequency_plan_lookup", "elint_ofcom_license_search", "elint_ofcom_allocation_lookup", "elint_efis_allocation_search",
            "elint_efis_compare_allocations", "elint_acma_license_search", "elint_ised_license_search", "elint_bnetza_frequency_plan_lookup", "elint_traficom_allocation_lookup", "elint_cartoradio_stations_near",
            "elint_antennasearch_towers_near", "elint_sigidwiki_signal_search", "elint_sigidwiki_signal_by_frequency", "elint_sigidwiki_unidentified_list", "elint_signal_band_classify", "elint_frequency_wavelength_convert",
            "elint_frequency_band_allocate", "elint_mcc_mnc_lookup", "elint_cell_id_decode", "elint_radioreference_frequency_search", "elint_beacondb_network_search", "elint_cellmapper_tower_url",
            "elint_radiocells_cell_lookup", "elint_satellite_transponder_search", "elint_satellite_transponder_by_frequency", "elint_satbeams_footprint_url", "elint_lyngsat_satellite_search",
        ]),
    },
    "finint": {
        "finint": (xint_finint, [
            "finint_ofac_consolidated_check", "finint_ofac_crypto_addresses", "finint_ofac_program_summary", "finint_uk_sanctions_check", "finint_uk_sanctions_diff", "finint_dfat_check",
            "finint_seco_check", "finint_canada_sanctions_check", "finint_eu_fsd_parse", "finint_eu_fsd_check", "finint_fatf_jurisdiction_status", "finint_fatf_lists",
            "finint_fatf_lists_snapshot", "finint_us_bis_csl_check", "finint_ddtc_debarred_check", "finint_wb_debarred_check", "finint_mdb_debarred_check", "finint_sanctions_multi_screen",
            "finint_sanctions_match_explain", "finint_sanctions_list_freshness", "finint_sanctions_alias_variants", "finint_icij_pep_crosscheck", "finint_lei_validate", "finint_gleif_search",
            "finint_lei_relationships", "finint_company_vat_check", "finint_company_registry_pl", "finint_company_registry_cz", "finint_company_registry_hk", "finint_receita_cnpj_bulk_lookup",
            "finint_bndes_financiamento_search", "finint_susep_insurer_profile", "finint_susep_open_data_summary", "finint_bcb_ifdata_bank_profile", "finint_bcb_ifdata_bank_compare", "finint_ubo_graph",
            "finint_company_timeline", "finint_due_diligence_report", "finint_cvm_company_profile", "finint_cvm_company_filings", "finint_cvm_sanctioned_search", "finint_cvm_recompra_check",
            "finint_cvm_valores_negociados", "finint_cvm_fund_daily", "finint_cvm_fund_profile", "finint_cvm_fund_portfolio", "finint_cvm_fii_report", "finint_sec_companyfacts",
            "finint_sec_submissions", "finint_sec_fulltext_search", "finint_sec_insider_filings", "finint_sec_8k_events", "finint_bcb_ptax", "finint_bcb_ptax_period",
            "finint_bcb_ptax_currency_list", "finint_bcb_focus_annual", "finint_bcb_focus_monthly", "finint_bcb_focus_selic_meeting", "finint_bcb_dadosabertos_search", "finint_tesouro_direto_rates",
            "finint_tesouro_direto_stock", "finint_tesouro_transparente_dataset", "finint_tesouro_resultado", "finint_comex_flow", "finint_comex_partner_rank", "finint_comex_product_rank",
            "finint_comex_state_flow", "finint_comex_city_flow", "finint_comex_ncm_search", "finint_comex_country_search", "finint_importyeti_search", "finint_importyeti_shipment_summary",
            "finint_stooq_quote", "finint_stooq_history", "finint_stooq_index", "finint_awesomeapi_quote", "finint_awesomeapi_convert", "finint_frankfurter_rates",
            "finint_frankfurter_history", "finint_exchangerate_convert", "finint_coinlore_ticker", "finint_coinlore_markets", "finint_coinlore_global", "finint_defillama_protocol_tvl",
            "finint_defillama_chain_tvl", "finint_defillama_stablecoins", "finint_defillama_yields", "finint_defillama_fees", "finint_defillama_dex_volume", "finint_defillama_hacks",
            "finint_coinmetrics_asset_metrics", "finint_coinmetrics_exchange_flows", "finint_aml_benford_test", "finint_aml_round_amount_flag", "finint_aml_structuring_flag", "finint_aml_velocity_score",
            "finint_aml_trade_mispricing_flag", "finint_aml_shell_signals", "finint_aml_risk_score", "finint_aml_network_exposure", "finint_aml_crypto_mixer_flag", "finint_fraud_ponzi_return_flag",
            "finint_fraud_redflags_report", "finint_worldbank_indicator", "finint_worldbank_country", "finint_imf_indicator", "finint_bis_policy_rates", "finint_ecb_exchange_rates",
            "finint_ecb_interest_rates", "finint_eurostat_indicator", "finint_fred_series_csv", "finint_treasury_debt",
        ]),
    },
    "geoint": {
        "geoint": (xint_geoint, [
            "geoint_geocode_photon", "geoint_reverse_geocode_photon", "geoint_geocode_structured_photon", "geoint_reverse_geocode_bigdatacloud", "geoint_gadm_boundary_url", "geoint_naturalearth_dataset_url",
            "geoint_openaddresses_dataset_url", "geoint_geofabrik_extract_url", "geoint_bbbike_extract_url", "geoint_overture_release_url", "geoint_elevation_opentopodata", "geoint_elevation_openmeteo",
            "geoint_elevation_usgs_epqs", "geoint_elevation_profile", "geoint_elevation_consensus", "geoint_slope_aspect_from_grid", "geoint_hillshade_from_grid", "geoint_terrain_ruggedness_index",
            "geoint_viewshed_simple", "geoint_line_of_sight_check", "geoint_copernicus_dem_url", "geoint_dem_tile_index", "geoint_bathymetry_etopo1", "geoint_route_osrm",
            "geoint_route_osrm_alternatives", "geoint_distance_matrix_osrm", "geoint_nearest_road_osrm", "geoint_match_track_osrm", "geoint_trip_route_osrm", "geoint_isochrone_valhalla",
            "geoint_route_valhalla", "geoint_admin_boundary_overpass", "geoint_overpass_buildings_in_bbox", "geoint_overpass_roads_in_bbox", "geoint_overpass_waterways_in_bbox", "geoint_overpass_amenities_near",
            "geoint_overpass_power_infrastructure", "geoint_overpass_railways_in_bbox", "geoint_overpass_airports_near", "geoint_overpass_coastline_near", "geoint_overpass_historic_sites_near", "geoint_overpass_change_since",
            "geoint_point_in_polygon", "geoint_polygon_area", "geoint_bbox_from_radius", "geoint_bearing_between_points", "geoint_destination_point", "geoint_cross_track_distance",
            "geoint_tile_xyz_from_latlon", "geoint_latlon_from_tile_xyz", "geoint_tile_bbox", "geoint_tiles_covering_bbox", "geoint_geohash_neighbors", "geoint_pluscode_encode",
            "geoint_pluscode_decode", "geoint_maidenhead_encode", "geoint_maidenhead_decode", "geoint_mgrs_encode", "geoint_mgrs_decode", "geoint_wgs84_to_web_mercator",
            "geoint_web_mercator_to_wgs84", "geoint_geojson_validate", "geoint_geojson_bbox", "geoint_geojson_simplify", "geoint_kml_to_geojson", "geoint_gpx_track_parse",
            "geoint_gpx_track_stats", "geoint_track_speed_profile", "geoint_track_simplify", "geoint_closest_point_on_segment", "geoint_route_elevation_profile", "geoint_emodnet_bathymetry_url",
            "geoint_worldcover_url", "geoint_night_lights_black_marble_tile_url", "geoint_population_worldpop_url", "geoint_population_ghsl_url", "geoint_population_kontur_url", "geoint_air_quality_openmeteo",
            "geoint_air_quality_history_openmeteo", "geoint_marine_forecast_openmeteo", "geoint_flood_forecast_openmeteo", "geoint_solar_radiation_openmeteo", "geoint_nasa_power_point", "geoint_nasa_power_regional",
            "geoint_tides_noaa", "geoint_tide_station_near_noaa", "geoint_water_flow_usgs", "geoint_water_level_usgs", "geoint_earthquake_usgs_near", "geoint_earthquake_usgs_feed",
            "geoint_earthquake_emsc_near", "geoint_volcano_gvp_near", "geoint_volcano_gvp_eruptions", "geoint_eonet_events_near", "geoint_eonet_event_by_id", "geoint_eonet_categories",
            "geoint_gdacs_events", "geoint_gdacs_event_detail", "geoint_gdacs_event_geometry", "geoint_inpe_focos_br", "geoint_inpe_focos_near", "geoint_hdx_dataset_search",
            "geoint_hdx_resource_url", "geoint_reliefweb_disasters_near", "geoint_reliefweb_reports_search", "geoint_marine_regions_at_point", "geoint_marine_regions_search", "geoint_inaturalist_observations_near",
            "geoint_gbif_occurrences_near", "geoint_wikimedia_commons_geoimages", "geoint_wikimedia_commons_image_info", "geoint_iss_position_now", "geoint_iss_pass_times", "geoint_tle_parse",
            "geoint_tle_checksum_validate", "geoint_satellite_footprint", "geoint_orbit_propagate_keplerian",
        ]),
    },
    "humint": {
        "humint": (xint_humint, [
            "humint_sessionize_endpoint_url", "humint_sessionize_speaker_profile_url", "humint_sessionize_event_all", "humint_sessionize_event_speakers", "humint_sessionize_event_sessions", "humint_sessionize_event_schedule_grid",
            "humint_joindin_events_list", "humint_joindin_event_detail", "humint_joindin_event_talks", "humint_joindin_talk_detail", "humint_joindin_talk_comments", "humint_joindin_user_talks",
            "humint_joindin_user_events_hosted", "humint_mobilizon_events_search", "humint_mobilizon_event_detail", "humint_mobilizon_groups_search", "humint_mobilizon_instances_list", "humint_speakerdeck_profile_decks",
            "humint_speakerdeck_deck_oembed", "humint_papercall_cfps_open", "humint_ror_organization_search", "humint_ror_organization_detail", "humint_ror_affiliation_match", "humint_hal_author_search",
            "humint_hal_author_documents", "humint_hal_document_by_id", "humint_theorg_profile_url", "humint_theorg_org_chart_url", "humint_wellfound_company_url", "humint_jusbrasil_search_url",
            "humint_cnj_process_url", "humint_reclameaqui_company_url", "humint_event_actor_overlap",
        ]),
    },
    "imint": {
        "imint": (xint_imint, [
            "imint_earth_search_sentinel2", "imint_earth_search_landsat", "imint_earth_search_sentinel1", "imint_earthsearch_stac_search", "imint_planetary_computer_search", "imint_planetary_stac_search",
            "imint_planetary_stac_collections", "imint_landsatlook_stac_search", "imint_nasa_cmr_search", "imint_cbers_bdc_search", "imint_openaerialmap_search", "imint_umbra_open_data_search",
            "imint_iceye_open_data_search", "imint_stac_item_assets", "imint_stac_best_scene", "imint_maxar_open_data_events", "imint_maxar_open_data_items", "imint_maxar_open_data_footprints",
            "imint_gibs_tile_url", "imint_gibs_layers_list", "imint_gibs_wms_snapshot_url", "imint_gibs_layer_dates", "imint_esri_imagery_tile_url", "imint_esri_wayback_tile_url",
            "imint_esri_wayback_app_url", "imint_openaerialmap_tile_url", "imint_landsat_aws_scene_url", "imint_sentinel2_aws_tile_url", "imint_usgs_earthexplorer_url", "imint_png_pixels_read",
            "imint_ndvi_from_bands", "imint_ndwi_from_bands", "imint_nbr_from_bands", "imint_ndbi_from_bands", "imint_evi_from_bands", "imint_savi_from_bands",
            "imint_ndsi_from_bands", "imint_change_detect_grids", "imint_change_map_stats", "imint_cloud_fraction_estimate", "imint_image_histogram", "imint_image_sharpness_estimate",
            "imint_image_brightness_stats", "imint_water_mask_from_ndwi", "imint_burn_scar_mask_from_nbr", "imint_grid_zonal_stats", "imint_tile_mosaic_grid", "imint_scene_footprint_overlap",
            "imint_before_after_pair", "imint_sentinel2_band_index", "imint_kartaview_photos_near", "imint_kartaview_photo_by_id", "imint_kartaview_sequence_photos", "imint_kartaview_coverage_tile_url",
            "imint_panoramax_photos_near", "imint_panoramax_photo_by_id", "imint_panoramax_instances_list", "imint_streetlevel_coverage_compare", "imint_photo_heading_check", "imint_photo_shadow_length_estimate",
            "imint_timeseries_ndvi", "imint_deforestation_signal", "imint_fire_scar_detect", "imint_flood_extent_estimate", "imint_urban_growth_signal", "imint_coastline_change_estimate",
            "imint_snow_cover_estimate",
        ]),
    },
    "irint": {
        "irint": (xint_irint, [
            "irint_firms_hotspot_series", "irint_landsat_thermal_scenes",
        ]),
    },
    "masint": {
        "masint": (xint_masint, [
            "masint_recent_earthquakes_region", "masint_earthquake_by_id", "masint_earthquake_search_window", "masint_earthquake_count_window", "masint_earthquake_nearest_place", "masint_earthquake_significant_list",
            "masint_earthquake_shakemap_summary", "masint_earthquake_compare_sources", "masint_earthquake_aftershock_window", "masint_seismic_station_inventory", "masint_volcano_catalog_search", "masint_volcano_eruptions_by_number",
            "masint_volcano_recent_eruptions", "masint_volcano_active_status", "masint_volcano_alert_level_us", "masint_radiation_nearby_safecast", "masint_radiation_anomaly_flag", "masint_radiation_radnet_station",
            "masint_radiation_radnet_latest", "masint_air_quality_aqi_compute", "masint_air_quality_pollutant_threshold", "masint_air_quality_purpleair_epa_correction", "masint_tide_predictions_station", "masint_tide_high_low_today",
            "masint_tide_station_search", "masint_buoy_latest_reading", "masint_marine_wave_forecast", "masint_streamflow_current", "masint_streamflow_daily_history", "masint_streamflow_site_search",
            "masint_hidroweb_station_search", "masint_hidroweb_rainfall_series", "masint_natural_event_list", "masint_disaster_alert_list", "masint_space_weather_kp_index", "masint_space_weather_solar_wind",
            "masint_space_weather_aurora_forecast", "masint_space_weather_alerts", "masint_donki_cme_list", "masint_donki_flare_list", "masint_donki_geomagnetic_storm", "masint_donki_sep_events",
            "masint_weather_station_history", "masint_weather_station_nearby", "masint_weather_climate_normals", "masint_inmet_forecast_city", "masint_inmet_station_list", "masint_inmet_historical_year",
            "masint_nasa_power_daily", "masint_lightning_daily_tiles", "masint_cemaden_rain_gauge", "masint_fire_hotspot_inpe_day", "masint_fire_hotspot_inpe_month", "masint_fire_hotspot_frp_rank",
            "masint_deforestation_prodes_year", "masint_deforestation_deter_alerts", "masint_event_correlation_matrix", "masint_hazard_brief_region", "masint_measurement_outlier_detect", "masint_usgs_earthquakes",
            "masint_usgs_earthquake_detail", "masint_emsc_earthquakes",
        ]),
    },
    "medint": {
        "medint": (xint_medint, [
            "medint_openfda_drug_label", "medint_openfda_drug_adverse_events", "medint_openfda_drug_recalls", "medint_openfda_device_events", "medint_rxnorm_drug_lookup", "medint_rxnorm_drug_interactions",
            "medint_clinicaltrials_search", "medint_clinicaltrials_study", "medint_clinicaltrials_by_sponsor", "medint_who_gho_indicator", "medint_cdc_dataset_search", "medint_ukhsa_indicator",
            "medint_opendatasus_catalog", "medint_infogripe_series", "medint_cnes_establishment_search", "medint_outbreak_info_variant", "medint_promed_rss", "medint_owid_grapher_series",
        ]),
    },
    "nucint": {
        "nucint": (xint_nucint, [
            "nucint_inis_search", "nucint_inis_record", "nucint_pris_reactors", "nucint_safecast_measurements", "nucint_safecast_near",
        ]),
    },
    "osint": {
        "osint_culture": (xint_osint_culture, [
            "osint_culture_met_search", "osint_culture_met_object", "osint_culture_aic_search", "osint_culture_aic_artwork", "osint_culture_cleveland_search", "osint_culture_rijksmuseum_search",
            "osint_culture_commons_search", "osint_culture_tvmaze_search", "osint_culture_tvmaze_show", "osint_culture_anilist_search", "osint_culture_anilist_media", "osint_culture_jikan_anime_search",
        ]),
        "osint_energy": (xint_osint_energy, [
            "osint_energy_pvgis_monthly", "osint_energy_pvgis_hourly", "osint_energy_ons_carga", "osint_energy_ons_geracao_usina", "osint_energy_aneel_continuidade", "osint_energy_ccee_pld",
            "osint_energy_uk_carbon_intensity", "osint_energy_energy_charts_generation", "osint_energy_eia930_balance",
        ]),
        "osint_env": (xint_osint_env, [
            "osint_env_gbif_species_match", "osint_env_gbif_occurrences", "osint_env_inat_observations", "osint_env_inat_taxa", "osint_env_obis_occurrences", "osint_env_worms_taxon",
            "osint_env_itis_taxon", "osint_env_col_search", "osint_env_eonet_events", "osint_env_epa_echo_facility", "osint_env_ibama_infracao_search", "osint_env_terrabrasilis_deter",
            "osint_env_terrabrasilis_prodes", "osint_env_queimadas_focos",
        ]),
        "osint_patents": (xint_osint_patents, [
            "osint_patent_wipo_brand_search", "osint_patent_euipo_tm_search", "osint_patent_inpi_br_dataset",
        ]),
        "osint_research": (xint_osint_research, [
            "osint_research_dblp_author", "osint_research_dblp_venue", "osint_research_hal_search", "osint_research_doab_search", "osint_research_medrxiv_by_date", "osint_research_osf_preprint_search",
            "osint_research_pwc_papers", "osint_research_ror_search", "osint_research_ror_by_id", "osint_research_inep_ideb",
        ]),
        "osint_space": (xint_osint_space, [
            "osint_space_launch_library_upcoming", "osint_space_launch_library_detail", "osint_space_spacex_launches", "osint_space_spacex_rocket", "osint_space_spacex_starlink", "osint_space_iss_position",
            "osint_space_iss_people", "osint_space_asteroid_sbdb", "osint_space_asteroid_close_approach", "osint_space_satnogs_observations",
        ]),
        "osint_sports": (xint_osint_sports, [
            "osint_sports_espn_scoreboard", "osint_sports_nhl_standings", "osint_sports_nhl_schedule", "osint_sports_mlb_standings", "osint_sports_mlb_schedule", "osint_sports_nba_scoreboard",
            "osint_sports_balldontlie_games", "osint_sports_lichess_games", "osint_sports_lichess_puzzle_daily",
        ]),
        "osint_transport": (xint_osint_transport, [
            "osint_transport_digitraffic_trains", "osint_transport_digitraffic_train", "osint_transport_digitraffic_marine_vessels", "osint_transport_tfl_line_status", "osint_transport_tfl_arrivals", "osint_transport_tfl_journey",
            "osint_transport_mbta_predictions", "osint_transport_irail_connections", "osint_transport_dbrest_departures", "osint_transport_valhalla_route", "osint_transport_anac_vra",
        ]),
        "osint_weather": (xint_osint_weather, [
            "osint_weather_openmeteo_air_quality", "osint_weather_brightsky_forecast", "osint_weather_nasa_power", "osint_weather_cptec_city", "osint_weather_swpc_kp", "osint_weather_swpc_aurora",
            "osint_weather_tides_predictions",
        ]),
    },
    "legint": {
        "osint_legal": (xint_osint_legal, [
            "osint_legal_querido_diario_search", "osint_legal_querido_diario_territory", "osint_legal_datajud_search", "osint_legal_datajud_process", "osint_legal_stj_acordao_search", "osint_legal_tst_acordao_search",
            "osint_legal_tcu_acordao_search", "osint_legal_normas_search", "osint_legal_norma_text", "osint_legal_cnj_number_validate", "osint_legal_cnj_number_parse", "osint_legal_courtlistener_search",
            "osint_legal_courtlistener_opinion", "osint_legal_eurlex_search", "osint_legal_uk_legislation_search", "osint_legal_federal_register_search", "osint_legal_ecfr_section",
        ]),
    },
    "polint": {
        "polint": (xint_polint, [
            "polint_openparliament_bill", "polint_openparliament_mp", "polint_ipu_parline_chamber", "polint_vdem_indicators",
        ]),
    },
    "radint": {
        "radint": (xint_radint, [
            "radint_nexrad_stations", "radint_nexrad_scan_list", "radint_rainviewer_radar",
        ]),
    },
    "sigint": {
        "sigint": (xint_sigint, [
            "sigint_adsbone_aircraft_near", "sigint_adsbone_aircraft_by_hex", "sigint_adsbone_aircraft_by_callsign", "sigint_adsbone_military_aircraft", "sigint_adsbone_squawk_emergency", "sigint_adsb_cross_source_compare",
            "sigint_adsb_track_parse", "sigint_adsb_squawk_decode", "sigint_adsb_callsign_parse", "sigint_adsb_emergency_scan", "sigint_adsb_altitude_profile", "sigint_adsb_speed_heading_summary",
            "sigint_adsb_nearest_aircraft", "sigint_adsb_hex_country_decode", "sigint_adsb_military_flag_signals", "sigint_adsb_aircraft_type_decode", "sigint_acars_message_search", "sigint_acars_message_by_flight",
            "sigint_acars_label_decode", "sigint_acars_position_extract", "sigint_acars_aircraft_lookup", "sigint_acars_message_classify", "sigint_vdlm2_message_search", "sigint_hfdl_message_search",
            "sigint_ais_openwaters_vessels_in_area", "sigint_ais_openwaters_vessel_track", "sigint_ais_friends_vessels_in_area", "sigint_ais_kystverket_vessels_in_area", "sigint_ais_mmsi_validate", "sigint_ais_mmsi_country_decode",
            "sigint_ais_imo_validate", "sigint_ais_vessel_type_decode", "sigint_ais_cruise_vessel_search", "sigint_ais_tradlinx_vessel_lookup", "sigint_ais_track_parse", "sigint_ais_dark_vessel_signals",
            "sigint_satnogs_satellite_search", "sigint_satnogs_transmitters_by_norad", "sigint_satnogs_transmitters", "sigint_satnogs_tle_by_norad", "sigint_satnogs_observations_by_satellite", "sigint_satnogs_stations_near",
            "sigint_ucs_satellite_search", "sigint_ucs_satellite_by_norad", "sigint_ucs_satellite_purpose_stats", "sigint_iss_position_now", "sigint_iss_crew_now", "sigint_tle_parse",
            "sigint_tle_orbit_summary", "sigint_tle_checksum_validate", "sigint_tle_epoch_age", "sigint_satellite_heavens_above_url", "sigint_amsat_status_list", "sigint_ariss_iss_frequencies",
            "sigint_jpl_horizons_ephemeris", "sigint_hfcc_schedule", "sigint_swpc_kp_index_now", "sigint_swpc_kp_forecast", "sigint_swpc_solar_wind_now", "sigint_swpc_noaa_scales",
            "sigint_swpc_alerts", "sigint_swpc_aurora_probability_at", "sigint_swpc_goes_xray_flux", "sigint_swpc_dst_index", "sigint_hf_propagation_assessment", "sigint_metar_fetch",
            "sigint_taf_fetch", "sigint_sigmet_fetch", "sigint_pirep_fetch", "sigint_ogimet_metar_history", "sigint_rainviewer_radar_url", "sigint_notam_parse",
            "sigint_metar_decode", "sigint_taf_decode", "sigint_faa_airport_data", "sigint_faa_aircraft_registry_search", "sigint_faa_obstacle_near", "sigint_faa_comm_frequency_search",
            "sigint_signal_table", "sigint_band_plan", "sigint_sigidwiki_search_url", "sigint_fcc_uls_search",
        ]),
    },
    "socmint": {
        "socmint": (xint_socmint, [
            "socmint_mastodon_trending_tags", "socmint_mastodon_trending_statuses", "socmint_mastodon_trending_links", "socmint_mastodon_tag_timeline", "socmint_mastodon_public_timeline", "socmint_mastodon_instance_info",
            "socmint_mastodon_instance_activity", "socmint_mastodon_instance_peers", "socmint_mastodon_instance_rules", "socmint_mastodon_account_lookup", "socmint_mastodon_account_statuses", "socmint_mastodon_status_context",
            "socmint_joinmastodon_servers_list", "socmint_fedidb_network_stats", "socmint_fedidb_software_list", "socmint_fedidb_server_detail", "socmint_fediverse_nodeinfo", "socmint_fediverse_webfinger_resolve",
            "socmint_bluesky_profile_batch", "socmint_bluesky_author_feed_filtered", "socmint_bluesky_actor_likes", "socmint_bluesky_post_thread", "socmint_bluesky_post_likes", "socmint_bluesky_post_reposted_by",
            "socmint_bluesky_followers_public", "socmint_bluesky_follows_public", "socmint_bluesky_search_actors", "socmint_bluesky_popular_feed_generators", "socmint_bluesky_trending_topics", "socmint_bluesky_handle_resolve",
            "socmint_bluesky_did_document", "socmint_bluesky_jetstream_subscribe_url", "socmint_bluesky_jetstream_event_parse", "socmint_nostr_nip05_resolve", "socmint_nostr_nip05_verify", "socmint_nostr_relay_info",
            "socmint_nostr_npub_decode", "socmint_nostr_nprofile_decode", "socmint_nostr_trending", "socmint_farcaster_hub_info", "socmint_farcaster_casts_by_fid", "socmint_farcaster_user_data_by_fid",
            "socmint_farcaster_verifications_by_fid", "socmint_farcaster_links_by_fid", "socmint_farcaster_cast_replies", "socmint_farcaster_cast_reactions", "socmint_telegram_channel_preview_paged", "socmint_telegram_channel_views_series",
            "socmint_telegram_post_forward_origin", "socmint_telegram_combot_group_stats", "socmint_lobsters_hottest", "socmint_lobsters_newest", "socmint_lobsters_active", "socmint_lobsters_tag_stories",
            "socmint_lobsters_story_comments", "socmint_lobsters_user_public", "socmint_lobsters_user_submissions", "socmint_discourse_site_info", "socmint_discourse_latest_topics", "socmint_discourse_top_topics",
            "socmint_discourse_topic_posts", "socmint_discourse_category_topics", "socmint_discourse_user_summary", "socmint_discourse_search_public", "socmint_nodebb_recent_topics", "socmint_nodebb_categories",
            "socmint_nodebb_topic_posts", "socmint_nodebb_category_topics", "socmint_nodebb_user_public", "socmint_nodebb_search_public", "socmint_slashdot_section_feed", "socmint_slashdot_feed_parse",
            "socmint_invidious_instances_list", "socmint_invidious_search", "socmint_invidious_video_metadata", "socmint_invidious_channel_videos", "socmint_invidious_trending", "socmint_invidious_comments_public",
            "socmint_piped_search", "socmint_piped_video_metadata", "socmint_piped_channel_info", "socmint_piped_trending", "socmint_piped_comments", "socmint_piped_playlist_videos",
            "socmint_dailymotion_search", "socmint_dailymotion_video_metadata", "socmint_dailymotion_user_videos", "socmint_dailymotion_channels_list", "socmint_dailymotion_playlist_videos", "socmint_dailymotion_trending",
            "socmint_odysee_search_url", "socmint_odysee_channel_url", "socmint_odysee_claim_resolve", "socmint_odysee_channel_rss_url", "socmint_rumble_channel_feed_url", "socmint_rumble_channel_videos_openrss",
            "socmint_vimeo_oembed_video", "socmint_socialblade_profile_url", "socmint_socialblade_top_list_url", "socmint_socialblade_creator_compare", "socmint_trends24_country_url", "socmint_trends24_parse_page",
            "socmint_getdaytrends_country_url", "socmint_getdaytrends_parse_page", "socmint_google_trends_daily_url", "socmint_cross_trend_compare", "socmint_itunes_podcast_search", "socmint_itunes_podcast_lookup",
            "socmint_itunes_podcast_episodes", "socmint_itunes_podcast_charts", "socmint_itunes_podcast_reviews", "socmint_podcast_guest_appearances", "socmint_podcast_feed_episodes", "socmint_podcast_activity_signals",
            "socmint_ghost_site_posts_rss", "socmint_ghost_content_posts", "socmint_ghost_content_authors", "socmint_hashnode_user_posts", "socmint_hashnode_publication_posts", "socmint_hashnode_post_engagement",
            "socmint_newsletter_rss_url", "socmint_cross_platform_handle_map", "socmint_profile_bio_link_graph", "socmint_engagement_velocity", "socmint_content_reuse_detect", "socmint_quote_network",
            "socmint_post_burst_timeline", "socmint_trend_hashtag_window", "socmint_arcticshift_trending", "socmint_arcticshift_subreddit_activity",
        ]),
    },
    "techint": {
        "techint": (xint_techint, [
            "techint_cve_record_fetch", "techint_cwe_lookup", "techint_cwe_top25", "techint_cwe_ancestors", "techint_capec_attack_pattern", "techint_attack_technique_lookup",
            "techint_attack_tactic_list", "techint_deps_package_lookup", "techint_deps_dependencies", "techint_deps_advisory_impact", "techint_deps_hash_lookup", "techint_pypi_package_info",
            "techint_npm_package_info", "techint_crates_package_info", "techint_maven_artifact_search", "techint_rustsec_advisory_lookup", "techint_rustsec_advisory_search", "techint_go_vuln_check",
            "techint_debian_cve_status", "techint_debian_package_cves", "techint_spdx_license_lookup", "techint_spdx_license_compatibility", "techint_iana_port_lookup", "techint_iana_protocol_number",
            "techint_iana_tls_cipher_lookup", "techint_iana_media_type_lookup", "techint_iana_http_status_lookup", "techint_iana_pen_lookup", "techint_rfc_lookup", "techint_rfc_status_check",
            "techint_oui_lookup", "techint_tranco_rank_lookup", "techint_tranco_list_download", "techint_public_suffix_parse", "techint_public_suffix_registrable", "techint_observatory_scan",
            "techint_ssllabs_scan", "techint_csp_policy_parse", "techint_banner_service_identify", "techint_jarm_fingerprint_compute", "techint_jarm_fingerprint_compare", "techint_ja4_lookup_database",
            "techint_ja4h_fingerprint", "techint_ja4s_fingerprint", "techint_tls_clienthello_parse", "techint_tls_cipher_suite_rank", "techint_cert_sct_verify", "techint_file_signature_identify",
            "techint_file_extension_mismatch", "techint_hash_format_detect", "techint_peeringdb_ix_search", "techint_peeringdb_network_search", "techint_wappalyzer_technology_lookup", "techint_wappalyzer_technology_detect",
            "techint_http_archive_technology_trend", "techint_sbom_package_inventory", "techint_sbom_vuln_correlate", "techint_license_inventory_scan", "techint_supply_chain_risk_score", "techint_technology_fingerprint_cluster",
        ]),
    },
    "webint": {
        "webint": (xint_webint, [
            "webint_lookup_deps_dev", "webint_lookup_ecosystems", "webint_check_scorecard", "webint_sync_malicious_packages", "webint_lookup_rekor", "webint_pypi_download_stats",
            "webint_npm_search_scores", "webint_npm_download_stats", "webint_rubygems_lookup", "webint_packagist_lookup", "webint_maven_central_search", "webint_nuget_lookup",
            "webint_go_proxy_lookup", "webint_hex_lookup", "webint_crates_lookup", "webint_dockerhub_image_tags", "webint_quay_repo_lookup", "webint_check_package_typosquat",
            "webint_sync_gh_archive_hour", "webint_gh_archive_repo_events", "webint_check_zonemaster", "webint_check_ssllabs", "webint_check_observatory", "webint_check_w3c_validator",
            "webint_check_google_ct_logs", "webint_ioda_alerts", "webint_ioda_signals", "webint_ripe_atlas_measurement", "webint_tranco_rank", "webint_tranco_top_list",
            "webint_wayback_cdx_search", "webint_wayback_available", "webint_ukgwa_cdx_search", "webint_ooni_measurements", "webint_censored_planet_query", "webint_voidly_atlas_query",
        ]),
    },
}


def _build() -> dict[str, Callable[..., Any]]:
    """Monta o índice nome -> função a partir de GROUPS."""
    index: dict[str, Callable[..., Any]] = {}
    for discipline, modules in GROUPS.items():
        for module, (mod, names) in modules.items():
            for name in names:
                func = getattr(mod, name)
                if name in index:
                    raise ValueError(f"função duplicada no catálogo: {name}")
                index[name] = func
    return index


#: Nome da função -> função (1081 entradas).
XINT_FUNCTIONS: dict[str, Callable[..., Any]] = _build()


def list_all() -> list[tuple[str, str, str]]:
    """Devolve (disciplina, módulo, função) de todas as funções do catálogo."""
    out: list[tuple[str, str, str]] = []
    for discipline in sorted(GROUPS):
        for module in sorted(GROUPS[discipline]):
            _, funcs = GROUPS[discipline][module]
            for func in funcs:
                out.append((discipline, module, func))
    return out


def get_function(name: str) -> Callable[..., Any] | None:
    """Devolve a função pública ``name`` do catálogo, ou None se não existir."""
    return XINT_FUNCTIONS.get(name)
