"""Catálogo das funções candidatas implementadas (expansão 2026-12-07).

Ponto único de entrada para as 2947 funções novas dos 190 módulos
criados a partir do catálogo ``milhares-funcoes-candidatas.md`` (lotes
A01–J05). Não faz rede e não registra conectores: só expõe as funções
para o fan-out do ``intel.py``, a investigação e a interface usarem
quando quiserem. Ver o relatório em
``workspace/garbeige-funcoes/implementacao-todas-funcoes.md``.

Totais por grupo: A 300, B 300, C 350, D 300, E 300, F 299, G 249, H 249, I 250, J 350.

Limitação LGPD: as funções aqui listadas só consultam fontes públicas ou
dados fornecidos pelo operador; nada de doxxing nem dado restrito.
"""

from __future__ import annotations

from typing import Any, Callable

from . import osint_breaches_cand_a1
from . import osint_email_cand_a1
from . import osint_identity
from . import osint_people
from . import osint_phone_cand_a1
from . import osint_social_cand_a1
from . import osint_social_cand_a2
from . import osint_username_cand_a1
from . import osint_asn
from . import osint_certs_cand_b1
from . import osint_dns_cand_b1
from . import osint_domain
from . import osint_network_cand_b1
from . import osint_passive
from . import osint_subdomains_cand_b1
from . import osint_breaches_cand_c1
from . import osint_code_cand_c1
from . import osint_corporate_cand_c1
from . import osint_crypto_cand_c1
from . import osint_documents_cand_c1
from . import osint_graph_cand_c1
from . import osint_media_cand_c1
from . import osint_social_cand_c1
from . import antiforensics
from . import carving_cand_d1
from . import database_forensics
from . import filesystem_layout_cand_d1
from . import forensic_timeline
from . import fs_structures_cand_d1
from . import local_app_artifacts_cand_d1
from . import macos_artifacts_cand_d1
from . import macos_inventory_cand_d1
from . import memory_forensics
from . import mobile_artifacts_cand_d1
from . import mobile_backup_cand_d1
from . import mobile_diagnostics_cand_d1
from . import unix_artifacts_cand_d1
from . import unix_artifacts_ext_cand_d1
from . import windows_artifacts_cand_d1
from . import windows_artifacts_ext_cand_d1
from . import windows_memory
from . import windows_registry
from . import anti_analysis
from . import attack_mapping
from . import carving_cand_e1
from . import compiler_id
from . import config_extract
from . import crypto_detect
from . import deep_static_cand_e1
from . import dex_android
from . import disassembly
from . import document_containers_cand_e1
from . import dotnet_deep
from . import dynamic_behavior
from . import elf_deep
from . import family_detect
from . import file_intel_cand_e1
from . import fuzzy_hash_cand_e1
from . import indicator_tools_cand_e1
from . import legacy_formats_cand_e1
from . import macho_deep
from . import pe_deep
from . import reverse_static_cand_e1
from . import sandbox_import
from . import script_analysis
from . import static_triage_cand_e1
from . import unpacking
from . import yara_engine_cand_e1
from . import yara_rules_cand_e1
from . import cti_attack_coverage
from . import cti_bundle_compare_cand_f1
from . import cti_bundle_integrity_cand_f1
from . import cti_bundle_model_cand_f1
from . import cti_bundle_reader_cand_f1
from . import cti_bundle_reporting_cand_f1
from . import cti_cve_feed
from . import cti_decay
from . import cti_dissemination
from . import cti_export_cand_f1
from . import cti_feeds
from . import cti_hunt
from . import cti_ioc_lifecycle
from . import cti_misp_galaxy
from . import cti_opencti
from . import cti_scoring
from . import cti_sigma_convert
from . import cti_stix_patterns
from . import cti_yara
from . import detection_lifecycle_cand_f1
from . import modules_actors
from . import modules_attack
from . import modules_cisa_kev
from . import modules_correlation
from . import modules_indicator_tools
from . import modules_indicators
from . import modules_sigma
from . import sigma_validator_cand_f1
from . import vuln_context_cand_f1
from . import vuln_lifecycle_cand_f1
from . import vuln_remediation
from . import custody_cand_g1
from . import detection_lifecycle_cand_g1
from . import hunt_anomaly
from . import hunt_baseline
from . import hunt_correlation
from . import hunt_hypothesis
from . import hunt_monitor
from . import hunt_timeline_cand_g1
from . import hunt_workbench_cand_g1
from . import incident_ops_cand_g1
from . import ir_dossier_cand_g1
from . import ir_metrics
from . import ir_playbook
from . import ir_triage
from . import reporting_cand_g1
from . import sigma_validator_cand_g1
from . import capture_review_cand_h1
from . import credential_audit
from . import dns_audit
from . import firewall_config
from . import industrial_net_cand_h1
from . import local_network
from . import net_protocol_forensics_cand_h1
from . import network_packets_cand_h1
from . import network_posture
from . import nmap_offline_cand_h1
from . import osint_dns_cand_h1
from . import pcap_offline_cand_h1
from . import router_audit
from . import secure_config_cand_h1
from . import service_audit
from . import vpn_audit
from . import wifi_audit
from . import cicd_audit_cand_i1
from . import cloud_native_audit_cand_i1
from . import cloud_posture_cand_i1
from . import code_iac_audit_cand_i1
from . import iac_code_audit_cand_i1
from . import industrial_net_cand_i1
from . import industrial_protocols_cand_i1
from . import k8s_audit_cand_i1
from . import multi_cloud_audit
from . import sbom_cand_i1
from . import supply_chain_cand_i1
from . import acquisition_cand_j1
from . import acquisition_ops_cand_j1
from . import acquisition_workflow_cand_j1
from . import ai_agent_cand_j1
from . import ai_security_cand_j1
from . import anonymization
from . import assistant_cand_j1
from . import assistant_memory
from . import assistant_prompts
from . import assistant_tools
from . import automation
from . import bagit_cand_j1
from . import boards_cand_j1
from . import breach_register
from . import briefing
from . import chain_of_custody
from . import consent_registry
from . import custody_cand_j1
from . import custody_transfer
from . import dashboards
from . import data_governance_cand_j1
from . import deletion_audit_cand_j1
from . import dossier_builder
from . import dsar
from . import evidence_cand_j1
from . import forensic_acquisition_cand_j1
from . import lgpd_records
from . import llm_cand_j1
from . import operator_workbench_cand_j1
from . import orchestration
from . import playbooks
from . import plugin_api
from . import plugin_hooks
from . import plugin_registry
from . import plugin_runner_cand_j1
from . import plugin_sandbox
from . import plugins_cand_j1
from . import preservation_cand_j1
from . import privacy_impact
from . import report_templates
from . import reporting_cand_j1
from . import rules_engine
from . import scheduler
from . import task_queue
from . import visualizations
from . import workspace_cand_j1

__all__ = ["GROUPS", "list_all", "get_function"]

# grupo -> módulo -> [nomes das funções públicas, na ordem do catálogo]
GROUPS: dict[str, dict[str, tuple[Any, list[str]]]] = {
    "A": {
        "osint_breaches_cand_a1": (osint_breaches_cand_a1, [
        "breach_username_check_local", "breach_phone_check_local",
        ]),
        "osint_email_cand_a1": (osint_email_cand_a1, [
        "email_local_part_analysis", "email_provider_classify", "email_provider_country", "email_role_account_detect", "email_plus_address_parse", "email_plus_address_strip",
        "email_dots_variants", "email_gmail_normalize", "email_domain_typo_detect", "email_domain_reputation_local", "email_addresses_extract", "email_obfuscation_detect",
        "email_deobfuscate", "email_header_auth_results_parse", "email_received_hop_parse", "email_header_client_fingerprint", "email_header_timezone_infer", "email_header_delay_anomaly",
        "email_header_ip_extract", "email_header_spoof_signals", "email_header_date_validate", "email_thread_reconstruct", "email_message_id_parse", "email_attachment_risk_notes",
        "email_list_unsubscribe_parse", "email_dkim_selector_extract", "email_x_originating_ip", "email_user_agent_parse", "email_language_guess", "email_signature_extract",
        "email_quoted_text_strip", "email_forward_chain_detect", "email_alias_candidates", "email_department_guess", "email_domain_mx_provider_identify", "email_domain_free_provider_check",
        "email_breach_reuse_risk", "email_username_overlap_score", "email_creation_hint_from_username", "email_gravatar_avatar_check", "email_search_urls", "email_addresses_from_html",
        "email_bounce_risk_signals", "email_domain_age_band", "email_header_subject_decode", "email_body_encoding_detect", "email_header_missing_check", "email_sender_domain_match",
        "email_return_path_parse", "email_received_spf_status", "email_auth_dmarc_status", "email_auth_dkim_status", "email_header_order_fingerprint", "email_text_plain_extract",
        "email_html_links_extract", "email_tracking_pixel_detect", "email_url_shortener_expand",
        ]),
        "osint_identity": (osint_identity, [
        "identity_correlate_username_email", "identity_correlate_email_phone", "identity_correlate_phone_username", "identity_correlate_avatar", "identity_correlate_writing_style", "identity_correlate_timezone",
        "identity_correlate_language", "identity_correlate_location", "identity_evidence_collect", "identity_evidence_weight", "identity_link_score", "identity_link_explain",
        "identity_cluster_profiles", "identity_cluster_merge_suggest", "identity_disambiguate", "identity_homonym_risk", "identity_confidence_report", "identity_inconsistency_detect",
        "identity_inconsistency_explain", "identity_event_dedupe", "identity_first_seen", "identity_last_seen", "identity_activity_span", "identity_dormancy_detect",
        "identity_reactivation_detect", "identity_handle_migration", "identity_platform_overlap_matrix", "identity_cross_platform_summary", "identity_report_build", "identity_report_redact",
        "identity_pii_scan_text", "identity_pii_classify", "identity_data_minimization_check", "identity_source_reliability", "identity_finding_provenance", "identity_finding_freshness",
        "identity_duplicate_person_detect", "identity_alias_chain", "identity_search_dorking", "identity_image_search_urls", "identity_news_monitor_urls",
        ]),
        "osint_people": (osint_people, [
        "person_name_parse", "person_name_normalize", "person_name_variants", "person_name_nickname_candidates", "person_name_phonetic_soundex", "person_name_phonetic_metaphone",
        "person_name_similarity", "person_name_match_score", "person_name_census_frequency", "person_name_popularity_trend", "person_name_compound_detect", "person_name_suffix_detect",
        "person_name_particle_normalize", "person_name_transliterate", "person_name_search_urls", "person_name_quoted_search_urls", "person_name_username_candidates", "person_name_social_handle_candidates",
        "person_record_link", "person_record_conflict_detect", "person_record_dedupe", "person_alias_evidence", "person_identity_score", "person_timeline_build",
        "person_activity_hours", "person_timezone_infer", "person_language_profile", "person_writing_style_fingerprint", "person_location_hints", "person_location_consistency",
        "person_employment_hints", "person_education_hints", "person_relationship_graph_local", "person_public_records_search_urls", "person_court_search_urls", "person_news_search_urls",
        "person_academic_search_urls", "person_lattes_search_url", "person_orcid_public", "person_orcid_search", "person_google_scholar_url", "person_researchgate_search_url",
        "person_linkedin_search_url",
        ]),
        "osint_phone_cand_a1": (osint_phone_cand_a1, [
        "phone_extract_from_text", "phone_obfuscation_detect", "phone_ddd_city_map", "phone_number_range_check", "phone_messaging_app_matrix", "phone_timezone_from_code",
        "phone_possible_countries", "phone_format_variants", "phone_digits_extract", "phone_similarity", "phone_sequential_detect", "phone_vanity_detect",
        "phone_spam_score_local", "phone_breach_corpus_check", "phone_search_urls", "phone_number_age_hint", "phone_numbering_plan_table", "phone_emergency_numbers",
        "phone_international_format_variants", "phone_national_prefix_rules", "phone_br_ninth_digit_check", "phone_voip_range_check", "phone_premium_rate_detect", "phone_toll_free_detect",
        "phone_short_code_detect", "phone_calling_codes_table", "phone_sms_gateway_domains", "phone_number_in_url_detect", "phone_tel_uri_parse", "phone_carrier_mcc_mnc",
        "phone_operator_code_br", "phone_area_code_to_region", "phone_mask_detect",
        ]),
        "osint_social_cand_a1": (osint_social_cand_a1, [
        "profile_bio_parse", "profile_bio_emoji_decode", "profile_bio_location_extract", "profile_bio_pronouns_detect", "profile_creation_estimate", "profile_follower_ratio",
        "profile_engagement_estimate", "profile_post_frequency", "profile_last_active_estimate", "profile_verified_badge_detect", "profile_default_avatar_detect", "profile_avatar_compare",
        "profile_impersonation_risk", "profile_clone_candidates", "profile_consistency_score", "profile_name_history", "profile_display_name_variants", "profile_link_in_bio_resolve",
        "profile_website_reachability", "profile_social_links_extract", "profile_language_detect", "profile_location_history", "profile_interests_extract", "profile_hashtag_profile",
        "profile_mention_graph", "profile_followers_overlap", "profile_bot_signals", "profile_inactive_signals", "profile_suspension_signals", "profile_cross_post_detect",
        "profile_content_language_mix", "profile_first_post_date", "profile_archive_search_urls", "profile_open_graph_parse", "profile_json_ld_extract", "profile_microformats_parse",
        "profile_contact_page_find", "mastodon_user_public", "bluesky_user_public", "lemmy_user_public", "peertube_user_public", "codeberg_user_public",
        "sourcehut_user_public", "npm_author_public",
        ]),
        "osint_social_cand_a2": (osint_social_cand_a2, [
        "pypi_author_public", "crates_author_public", "dockerhub_user_public", "huggingface_user_public", "openstreetmap_user_public", "wikidata_person_search",
        "wikipedia_user_public", "lichess_user_public", "chesscom_user_public", "codeforces_user_public", "leetcode_user_public", "tryhackme_user_public",
        "hackthebox_user_public", "ctftime_user_public", "medium_user_public", "substack_user_public", "wordpress_user_public", "gitlab_snippets_user_public",
        "bitbucket_user_public", "gitea_user_public", "kaggle_user_public", "exercism_user_public", "pixelfed_user_public", "misskey_user_public",
        "roblox_user_public", "roblox_user_friends_public", "roblox_user_badges_public", "minecraft_uuid_lookup", "minecraft_name_history", "minecraft_skin_url",
        "minecraft_cape_check", "steam_user_public", "steam_user_games_public", "discord_invite_lookup", "telegram_channel_public", "github_commit_emails_public",
        "gitlab_user_events_public", "reddit_comments_public", "hackernews_submissions_public", "stackoverflow_questions_user", "devto_articles_user", "keybase_proofs_verify",
        "mastodon_posts_public", "bluesky_posts_public",
        ]),
        "osint_username_cand_a1": (osint_username_cand_a1, [
        "username_tokenize", "username_segment_words", "username_leet_decode", "username_keyboard_shift_variants", "username_transliterate", "username_diacritic_variants",
        "username_suffix_mutations", "username_prefix_mutations", "username_year_suffix_detect", "username_pronounceability_score", "username_language_guess", "username_bot_likelihood",
        "username_similarity", "username_cluster", "username_canonical_form", "username_separator_variants", "username_abbreviation_expand", "username_real_name_split",
        "username_phonetic_code", "username_metaphone_code", "username_nysiis_code", "username_common_word_check", "username_banned_word_check", "username_brand_collision_check",
        "username_digit_pattern", "username_reuse_score", "username_platform_footprint", "username_first_seen_estimate", "username_change_history", "username_old_handles",
        "username_search_url_builders", "username_mention_search_urls", "username_wayback_profile_snapshots", "username_archive_search_urls", "username_typo_variants", "username_platform_rank",
        ]),
    },
    "B": {
        "osint_asn": (osint_asn, [
        "asn_info_lookup", "asn_prefix_list", "asn_prefix_count", "asn_customer_cone", "asn_customer_cone_size", "asn_peering_db_info",
        "asn_ixp_membership", "asn_routing_consistency", "asn_hijack_indicator", "asn_moas_detect", "asn_origin_change_detect", "asn_bogon_origin",
        "asn_rpki_status", "asn_roa_lookup", "asn_roa_coverage", "asn_rov_enforcement_hint", "asn_prefix_leak_detect", "asn_path_diversity",
        "asn_announcement_timeline", "asn_withdrawal_detect", "asn_new_prefix_detect", "asn_country_profile", "asn_organisation_link", "asn_sibling_asns",
        "asn_abuse_contact", "asn_reputation_hint", "asn_cloud_provider_map", "asn_tier_classify", "asn_ipv6_adoption", "asn_prefix_overlap",
        "asn_prefix_origin_map",
        ]),
        "osint_certs_cand_b1": (osint_certs_cand_b1, [
        "cert_field_extract", "cert_validity_window", "cert_short_lived_detect", "cert_issuer_identify", "cert_ca_type_classify", "cert_key_algorithm_audit",
        "cert_signature_algorithm_audit", "cert_extension_inventory", "cert_key_usage_audit", "cert_san_inventory", "cert_san_wildcard_count", "cert_san_depth_profile",
        "cert_transparency_scts", "cert_ct_log_coverage", "cert_revocation_status_hint", "cert_ocsp_url_extract", "cert_crl_url_extract", "cert_fingerprint_sha1",
        "cert_fingerprint_md5", "cert_issuer_change_detect", "cert_renewal_pattern", "cert_overlap_detect", "cert_misissuance_hint", "cert_domain_coverage_map",
        "cert_ct_volume_profile", "cert_wildcard_scope_audit", "cert_expired_chain_detect", "cert_self_signed_detect", "cert_caa_mismatch_detect", "cert_ct_log_entry_parse",
        "cert_key_reuse_detect",
        ]),
        "osint_dns_cand_b1": (osint_dns_cand_b1, [
        "dns_record_inventory", "dns_ttl_profile", "dns_ttl_anomaly_detect", "dns_mx_priority_analysis", "dns_mx_provider_identify", "dns_spf_policy_parse",
        "dns_spf_include_chain", "dns_spf_lookup_count", "dns_dmarc_policy_parse", "dns_dmarc_alignment_check", "dns_dkim_selector_discover", "dns_dkim_key_analysis",
        "dns_caa_policy_parse", "dns_caa_issuer_match", "dns_srv_record_parse", "dns_txt_spf_dmarc_gap", "dns_dnskey_algorithm_audit", "dns_ds_digest_match",
        "dns_nsec_nsec3_detect", "dns_resolver_consistency", "dns_resolver_disagreement_report", "dns_cname_target_reputation", "dns_cname_external_dependency", "dns_ptr_consistency_check",
        "dns_soa_serial_monitor", "dns_soa_timer_analysis", "dns_ipv6_readiness_score", "dns_mail_security_score", "dns_mta_sts_policy_fetch", "dns_tls_rpt_parse",
        "dns_cname_loop_detect",
        ]),
        "osint_domain": (osint_domain, [
        "rdap_entity_roles", "rdap_status_codes", "domain_lock_status", "domain_expiry_window", "domain_registration_burst", "domain_nameserver_churn",
        "domain_registrar_migration", "domain_contact_role_summary", "domain_tld_profile", "domain_label_analysis", "domain_unicode_confusables", "domain_punycode_decode",
        "domain_punycode_encode", "domain_sld_extract", "domain_public_suffix_lookup", "domain_subdomain_depth", "domain_registration_date_consistency", "domain_portfolio_overlap",
        "domain_abuse_contact_extract", "domain_lifecycle_stage", "domain_renewal_risk", "domain_whois_history_summary", "domain_registrant_org_normalize", "domain_registrar_reputation_hint",
        "domain_creation_burst_cluster", "domain_expiry_calendar", "domain_transfer_lock_check", "domain_idn_homograph_score", "domain_parse_fqdn", "domain_ds_digest_verify",
        "domain_registration_country_hint", "domain_risk_score", "domain_trust_signals", "domain_phishing_similarity", "domain_brand_impersonation", "domain_lookalike_monitor_list",
        "domain_typosquat_keyboard", "domain_typosquat_omission", "domain_typosquat_transposition", "domain_typosquat_tld_swap", "domain_typosquat_hyphen", "domain_homoglyph_score",
        "domain_bitsquat_variants", "domain_sounds_like", "domain_newly_registered_score", "domain_age_score", "domain_dns_anomaly_score", "domain_cert_anomaly_score",
        "domain_infra_anomaly_score", "domain_burst_score", "domain_takedown_history", "domain_blocklist_history", "domain_threat_feed_match", "domain_suspicious_tld_score",
        "domain_registration_pattern_score", "domain_whois_privacy_detect", "domain_reputation_timeline", "domain_verdict_summary", "domain_evidence_bundle", "domain_score_explain",
        "domain_priority_rank",
        ]),
        "osint_network_cand_b1": (osint_network_cand_b1, [
        "ip_version_detect", "ip_private_reserved_check", "ip_bogon_check", "ip_prefix_origin", "ip_asn_lookup", "ip_asn_history",
        "ip_prefix_announce_history", "ip_geolocation_sources", "ip_geolocation_disagreement", "ip_geolocation_precision", "ip_timezone_derive", "ip_country_consistency",
        "ip_ptr_hostname_extract", "ip_hostname_pattern_classify", "ip_reputation_aggregate", "ip_abuse_chatter_search", "ip_vpn_proxy_hint", "ip_hosting_provider_identify",
        "ip_cdn_identify", "ip_anycast_detect", "ip_shared_hosting_score", "ip_dedicated_check", "ip_prefix_size_classify", "ip_prefix_neighbors",
        "ip_route_path_summary", "ip_whois_rir_identify", "ip_allocation_type", "ip_registration_date", "ip_org_holder", "ip_contact_abuse",
        "ip_geolocation_history", "tls_version_profile", "tls_cipher_profile", "tls_ja3_fingerprint", "tls_ja3s_fingerprint", "tls_ja4_fingerprint",
        "tls_fingerprint_match", "tls_cert_tls_match", "tls_sni_extract", "tls_alpn_profile", "tls_session_resumption", "tls_ocsp_stapling_check",
        "tls_hsts_policy_parse", "tls_hsts_preload_check", "http_security_headers_audit", "http_server_header_identify", "http_tech_stack_hint", "http_cookie_security_audit",
        "http_status_profile", "http_robots_txt_parse", "http_sitemap_parse", "http_security_txt_parse", "web_surface_inventory", "network_service_banner_parse",
        "network_port_profile", "network_banner_fingerprint", "network_service_version_guess", "network_exposure_summary", "network_passive_fingerprint", "network_os_guess_passive",
        "network_ttl_os_hint",
        ]),
        "osint_passive": (osint_passive, [
        "passive_dns_timeline", "passive_dns_first_seen", "passive_dns_last_seen", "passive_dns_ip_history", "passive_dns_domain_history", "passive_dns_record_count",
        "passive_dns_churn_rate", "passive_dns_fast_flux_score", "passive_dns_dga_hint", "passive_dns_subdomain_burst", "passive_dns_cohosted_domains", "passive_dns_shared_ip_graph",
        "passive_dns_orphan_ip_detect", "passive_dns_ttl_history", "passive_dns_ns_history", "passive_dns_mx_history", "passive_dns_cname_history", "passive_dns_wildcard_history",
        "passive_dns_resurrection_detect", "passive_dns_dormancy_period", "passive_dns_age_at_first_cert", "passive_dns_source_agreement", "passive_dns_volume_profile", "passive_dns_anomaly_window",
        "passive_dns_export_timeline", "passive_dns_mx_provider_history", "passive_dns_soa_history", "infra_shared_ip_domains", "infra_shared_asn_domains", "infra_shared_ns_domains",
        "infra_shared_mx_domains", "infra_shared_cert_domains", "infra_shared_registrar_domains", "infra_shared_soa_domains", "infra_fingerprint_cluster", "infra_cluster_score",
        "infra_cluster_timeline", "infra_related_domain_graph", "infra_organisation_cluster", "infra_bulletproof_hint", "infra_fast_flux_network", "infra_dga_domain_cluster",
        "infra_cdn_shared_front", "infra_reverse_ip_history", "infra_ip_reuse_detect", "infra_nameserver_reuse", "infra_mx_reuse", "infra_cert_reuse",
        "infra_soa_serial_sync", "infra_ttl_fingerprint", "infra_dns_response_fingerprint", "infra_operator_guess", "infra_dns_operator_cluster", "infra_email_provider_cluster",
        ]),
        "osint_subdomains_cand_b1": (osint_subdomains_cand_b1, [
        "subdomain_ct_correlate", "subdomain_dns_passive_enumerate", "subdomain_label_mutation", "subdomain_environment_guess", "subdomain_service_guess", "subdomain_ip_cluster",
        "subdomain_cname_cluster", "subdomain_takeover_risk_score", "subdomain_cname_target_alive", "subdomain_nxdomain_rate", "subdomain_wildcard_scope", "subdomain_depth_distribution",
        "subdomain_new_detect", "subdomain_removed_detect", "subdomain_snapshot_summary", "subdomain_cert_coverage", "subdomain_cloud_service_detect", "subdomain_saas_fingerprint",
        "subdomain_dns_record_profile", "subdomain_wordlist_rank", "subdomain_common_labels", "subdomain_label_entropy", "subdomain_numeric_pattern", "subdomain_geo_hint",
        "subdomain_language_detect", "subdomain_typosquat_variants", "subdomain_http_redirect_map", "subdomain_takeover_evidence_bundle", "subdomain_enum_source_merge", "subdomain_enum_coverage_score",
        "subdomain_enum_wordlist_coverage",
        ]),
    },
    "C": {
        "osint_breaches_cand_c1": (osint_breaches_cand_c1, [
        "breach_source_catalog_public", "breach_data_class_profile", "breach_password_pattern_profile", "breach_password_reuse_across_entries", "breach_email_domain_exposure_count", "breach_credential_age_profile",
        "breach_leak_source_reliability_score", "breach_paste_content_classify", "breach_paste_credential_extract", "breach_paste_url_extract", "breach_telegram_leak_channel_search_url", "breach_forum_mention_search_url",
        "breach_onion_search_url", "breach_ransomware_victim_search_url", "breach_ransomware_group_profile_public", "breach_stealer_log_family_classify", "breach_stealer_log_url_profile", "breach_stealer_log_credential_count",
        "breach_combo_password_strength_profile", "breach_hash_type_profile_corpus", "breach_cracked_password_match_local", "breach_notification_timeline_public", "breach_impact_score_estimate", "breach_exposure_report_build",
        "breach_data_removal_request_urls",
        ]),
        "osint_code_cand_c1": (osint_code_cand_c1, [
        "code_repo_language_profile", "code_repo_file_tree_profile", "code_repo_license_detect", "code_repo_readme_link_extract", "code_repo_readme_contact_extract", "code_repo_commit_message_profile",
        "code_repo_commit_hour_heatmap", "code_repo_commit_weekday_profile", "code_repo_author_alias_cluster", "code_repo_author_timezone_infer", "code_repo_first_commit_date", "code_repo_activity_gaps",
        "code_repo_fork_network_public", "code_repo_stargazer_list_public", "code_repo_issue_label_profile", "code_repo_issue_response_time", "code_repo_pr_merge_pattern", "code_repo_release_timeline",
        "code_repo_tag_list_public", "code_repo_branch_list_public", "code_repo_default_branch_detect", "code_repo_workflow_file_list", "code_repo_secret_history_signals", "code_repo_dependency_outdated_signals",
        "code_repo_dependency_license_profile", "code_repo_dependency_typosquat_hint", "code_repo_package_registry_info", "code_package_version_timeline", "code_package_maintainer_list", "code_gist_fork_list_public",
        "code_gist_file_language_profile", "code_gitlab_snippet_public", "code_bitbucket_repo_public", "code_sourcehut_repo_public", "code_codeberg_repo_public", "code_gitea_instance_repo_search_url",
        "code_github_org_member_list_public", "code_github_org_repos_public", "code_github_user_starred_public", "code_github_user_following_public", "code_github_commit_patch_extract", "code_git_commit_gpg_key_info",
        "code_git_history_file_blame_signals", "code_repo_readme_language_detect", "code_repo_security_policy_detect",
        ]),
        "osint_corporate_cand_c1": (osint_corporate_cand_c1, [
        "corp_company_registry_search_url", "corp_company_domain_match", "corp_company_email_pattern_guess", "corp_company_website_technology_profile", "corp_company_job_listing_search_url", "corp_company_review_search_url",
        "corp_company_news_search_url", "corp_company_press_release_rss", "corp_company_brand_variant_search", "corp_company_subsidiary_hint", "corp_company_address_public_extract", "corp_company_phone_public_extract",
        "corp_company_founding_date_public", "corp_company_capital_public", "corp_company_activity_code_profile", "corp_company_cnae_description_lookup", "corp_company_partner_network", "corp_company_partner_overlap_detect",
        "corp_company_director_history_signals", "corp_company_legal_process_search_url", "corp_company_debt_search_url", "corp_company_government_contract_search_url", "corp_company_sanction_br_search_url", "corp_company_politically_exposed_hint",
        "corp_company_donation_profile_public", "corp_company_lobby_register_search_url", "corp_company_patent_search_url", "corp_company_domain_portfolio", "corp_company_ssl_cert_portfolio", "corp_company_social_account_verify",
        "corp_company_impersonation_signals", "corp_company_data_breach_mention_search", "corp_company_open_data_dataset_search", "corp_company_stock_ticker_lookup", "corp_company_stock_price_public", "corp_company_financial_filing_search_url",
        "corp_company_sec_edgar_filing_list", "corp_company_lei_lookup", "corp_company_vat_validate_eu", "corp_company_uk_companies_house_search_url", "corp_company_us_sec_cik_lookup", "corp_company_charity_register_search_url",
        "corp_company_ngo_register_search_url", "corp_company_franchise_search_url", "corp_company_reputation_score_public",
        ]),
        "osint_crypto_cand_c1": (osint_crypto_cand_c1, [
        "crypto_btc_address_balance_history", "crypto_btc_address_first_seen", "crypto_btc_address_tx_count_profile", "crypto_btc_address_counterparty_list", "crypto_btc_tx_fee_profile", "crypto_btc_tx_input_output_profile",
        "crypto_btc_tx_confirmations", "crypto_btc_block_info", "crypto_btc_mempool_fee_estimate", "crypto_btc_address_cluster_hint", "crypto_btc_dust_tx_detect", "crypto_btc_mixing_pattern_signals",
        "crypto_eth_tx_info", "crypto_eth_address_tx_list", "crypto_eth_address_token_list", "crypto_eth_address_nft_list", "crypto_eth_contract_verify_status", "crypto_eth_contract_source_extract",
        "crypto_eth_gas_profile_tx", "crypto_eth_internal_tx_list", "crypto_eth_address_first_tx", "crypto_solana_address_valid", "crypto_solana_address_info", "crypto_solana_tx_info",
        "crypto_tron_address_valid", "crypto_tron_address_info", "crypto_bnb_address_info", "crypto_polygon_address_info", "crypto_litecoin_address_info", "crypto_dogecoin_address_info",
        "crypto_xmr_address_format_classify", "crypto_zcash_address_valid", "crypto_ripple_address_valid", "crypto_ripple_address_info", "crypto_cardano_address_valid", "crypto_cardano_address_info",
        "crypto_bitcoin_cash_address_valid", "crypto_address_reuse_detect", "crypto_address_mention_search_urls", "crypto_ransomware_address_match_local", "crypto_sanctioned_address_match_local", "crypto_exchange_deposit_pattern",
        "crypto_known_service_label_match", "crypto_tx_value_usd_estimate", "crypto_price_history_public", "crypto_vanity_address_pattern_detect", "crypto_multisig_address_detect", "crypto_bech32_decode_fields",
        "crypto_base58check_decode_fields", "crypto_tx_graph_cluster_label",
        ]),
        "osint_documents_cand_c1": (osint_documents_cand_c1, [
        "doc_text_extract_plain", "doc_pdf_text_extract_simple", "doc_pdf_javascript_extract", "doc_pdf_page_count", "doc_pdf_font_list", "doc_pdf_creation_software_chain",
        "doc_pdf_revision_history_signals", "doc_pdf_annotation_extract", "doc_pdf_link_annotation_extract", "doc_pdf_form_field_extract", "doc_pdf_hidden_text_detect", "doc_pdf_layer_list",
        "doc_office_revision_authors", "doc_office_comment_extract", "doc_office_tracked_change_count", "doc_office_template_name_extract", "doc_office_custom_properties", "doc_office_hidden_sheet_detect",
        "doc_office_formula_extract", "doc_office_external_link_extract", "doc_odf_tracked_change_extract", "doc_archive_file_list", "doc_archive_nested_depth", "doc_archive_comment_extract",
        "doc_eml_attachment_list", "doc_eml_body_text_extract", "doc_calendar_ics_event_extract", "doc_vcard_field_extract", "doc_text_language_segments", "doc_text_readability_profile",
        "doc_text_writing_style_profile", "doc_text_named_entity_extract", "doc_text_date_extract", "doc_text_email_url_extract", "doc_text_phone_extract", "doc_text_cnpj_cpf_extract",
        "doc_text_keyword_density", "doc_text_duplicate_passage_detect", "doc_text_plagiarism_hint_local", "doc_metadata_sanitization_check", "doc_metadata_cross_file_compare", "doc_document_fingerprint_text",
        "doc_version_diff_text", "doc_watermark_text_detect", "doc_digital_signature_info",
        ]),
        "osint_graph_cand_c1": (osint_graph_cand_c1, [
        "graph_entity_resolve_candidates", "graph_entity_merge_suggest", "graph_entity_split_suggest", "graph_relationship_type_classify", "graph_relationship_strength_score", "graph_temporal_edge_profile",
        "graph_path_risk_score", "graph_betweenness_centrality", "graph_closeness_centrality", "graph_eigenvector_centrality_hint", "graph_pagerank_hint", "graph_clustering_coefficient",
        "graph_bridge_edge_detect", "graph_articulation_point_detect", "graph_connected_components", "graph_cycle_detect", "graph_bipartite_check", "graph_node_neighborhood_extract",
        "graph_subgraph_extract_seed", "graph_evidence_chain_build", "graph_confidence_propagate", "graph_contradiction_detect", "graph_fact_check_cross_source", "graph_timeline_gap_detect",
        "graph_timeline_event_cluster", "graph_alias_cluster_build", "graph_infrastructure_overlap", "graph_campaign_cluster_hint", "graph_attribution_signal_score", "graph_export_dot_build",
        ]),
        "osint_media_cand_c1": (osint_media_cand_c1, [
        "media_file_type_identify", "media_gps_from_exif", "media_exif_camera_profile", "media_exif_timestamp_consistency", "media_exif_software_profile", "media_thumbnail_extract_jpeg",
        "media_jpeg_recompression_signals", "media_image_clone_region_hint", "media_image_noise_profile", "media_image_metadata_strip_compare", "media_image_caption_alt_extract", "media_image_context_page_extract",
        "media_image_first_seen_wayback", "media_image_copy_detection_hash", "media_video_duration_extract", "media_video_keyframe_offsets", "media_video_audio_track_list", "media_video_creation_time_extract",
        "media_video_device_make_extract", "media_video_location_from_metadata", "media_video_thumbnail_extract", "media_audio_metadata_parse", "media_audio_duration_estimate", "media_audio_bitrate_profile",
        "media_audio_recording_device_signals", "media_embedded_image_list", "media_geoint_landmark_match_text", "media_geoint_shadow_direction_check", "media_geoint_sun_position_verify", "media_geoint_weather_consistency",
        "media_geoint_vegetation_season_signal", "media_geoint_street_view_url_build", "media_geoint_mapillary_search_url", "media_geoint_osm_nearby_pois", "media_geoint_osm_reverse_label", "media_geoint_coordinate_precision_assess",
        "media_geoint_coordinate_rounding_detect", "media_geoint_distance_between_points", "media_geoint_travel_time_estimate", "media_geoint_elevation_lookup", "media_geoint_timezone_from_coords", "media_geoint_country_from_coords",
        "media_geoint_bounding_box_from_points", "media_geoint_cluster_points", "media_geoint_heatmap_grid_counts", "media_geoint_outlier_point_detect", "media_geoint_route_reconstruct", "media_satellite_tile_url",
        "media_image_embedded_text_extract", "media_image_xmp_parse", "media_image_iptc_parse", "media_image_copyright_field_extract", "media_video_subtitle_track_extract", "media_media_timeline_merge",
        "media_image_color_profile",
        ]),
        "osint_social_cand_c1": (osint_social_cand_c1, [
        "social_bio_links_extract", "social_bio_keyword_profile", "social_profile_field_compare", "social_account_age_signals", "social_verified_badge_detect", "social_follower_following_ratio",
        "social_post_frequency_estimate", "social_posting_hour_histogram", "social_posting_weekday_pattern", "social_language_profile_posts", "social_hashtag_profile", "social_mention_graph_extract",
        "social_hashtag_cooccurrence", "social_repost_chain_trace", "social_quote_chain_trace", "social_thread_reconstruct", "social_reply_tree_build", "social_conversation_participants",
        "social_post_engagement_score", "social_engagement_anomaly_detect", "social_bot_likelihood_signals", "social_suspicious_growth_signals", "social_profile_picture_hash_compare", "social_avatar_change_timeline",
        "social_banner_metadata_extract", "social_pinned_post_extract", "social_location_signals_extract", "social_timezone_infer_posts", "social_language_shift_detect", "social_sentiment_profile_posts",
        "social_topic_profile_posts", "social_named_entity_profile", "social_url_domain_profile", "social_shortlink_expand_public", "social_youtube_video_metadata_public", "social_youtube_playlist_public",
        "social_youtube_channel_video_list_rss", "social_twitch_channel_public", "social_twitch_stream_schedule_signals", "social_reddit_subreddit_activity", "social_reddit_comment_karma_profile", "social_hackernews_submission_profile",
        "social_stackoverflow_tag_profile", "social_devto_article_list_public", "social_medium_author_public_rss", "social_substack_author_public_rss", "social_mastodon_profile_public", "social_mastodon_instance_info",
        "social_bluesky_profile_public", "social_bluesky_post_feed_public", "social_telegram_channel_public_rss", "social_telegram_channel_post_extract", "social_discord_invite_public_info", "social_instagram_profile_public_meta",
        "social_tiktok_profile_public_meta",
        ]),
    },
    "D": {
        "antiforensics": (antiforensics, [
        "detect_timestomping", "detect_log_tampering", "detect_history_truncation", "detect_secure_deletion", "detect_hidden_files", "detect_hidden_users",
        "detect_hidden_processes", "detect_hidden_network", "detect_ads_hidden_data", "detect_encrypted_containers", "detect_steganography_lsb", "detect_rootkit_indicators",
        "detect_bootkit_indicators", "detect_ld_preload", "detect_kernel_hooks",
        ]),
        "carving_cand_d1": (carving_cand_d1, [
        "carve_jpeg_files", "carve_png_files", "carve_pdf_files", "carve_zip_archives", "carve_sqlite_databases", "carve_evtx_records",
        "carve_registry_hives", "carve_mft_records", "carve_email_messages", "carve_office_documents", "carve_deleted_directories", "carve_fragment_reassembly",
        "carve_entropy_scan", "carve_deduplicate_hits", "carve_confidence_score",
        ]),
        "database_forensics": (database_forensics, [
        "parse_sqlite_freelist", "parse_sqlite_deleted_records", "parse_sqlite_wal_frames", "parse_sqlite_journal", "parse_leveldb_sstables", "parse_rocksdb_sstables",
        "parse_lmdb_pages", "parse_mysql_binlog", "parse_postgres_wal", "parse_mongo_oplog", "parse_redis_aof", "parse_thunderbird_mbox",
        "parse_outlook_msg", "parse_signal_db", "parse_whatsapp_db",
        ]),
        "filesystem_layout_cand_d1": (filesystem_layout_cand_d1, [
        "parse_mft_slack", "parse_mft_deleted_entries", "parse_mft_filename_attributes", "detect_mft_timestomping", "parse_usn_reason_codes", "parse_usn_deleted_files",
        "parse_ntfs_ads_inventory", "parse_ntfs_quota_records", "parse_ntfs_reparse_points", "parse_ntfs_object_ids", "parse_ext_inode", "parse_ext_directory",
        "parse_xfs_inode", "parse_xfs_journal", "parse_f2fs_superblock", "parse_squashfs_metadata", "parse_overlayfs_layers", "parse_docker_overlay",
        "parse_luks_header", "parse_cryptsetup_status", "parse_bcache_config", "parse_mdadm_detail", "parse_snapper_snapshots", "parse_timeshift_snapshots",
        "parse_orphan_inodes",
        ]),
        "forensic_timeline": (forensic_timeline, [
        "build_super_timeline", "merge_mft_evtx_timeline", "merge_browser_log_timeline", "detect_timestamp_gaps", "detect_clock_skew_timeline", "parse_timezone_offsets",
        "correlate_usb_timeline", "correlate_logon_execution", "correlate_file_access_timeline", "correlate_network_timeline", "export_timeline_csv", "export_timeline_jsonl",
        "summarize_timeline_gaps", "detect_burst_activity", "detect_off_hours_activity",
        ]),
        "fs_structures_cand_d1": (fs_structures_cand_d1, [
        "parse_volume_shadow_copies", "parse_restore_points", "parse_recycle_bin_items", "parse_thumbcache_entries", "parse_icon_cache_entries",
        ]),
        "local_app_artifacts_cand_d1": (local_app_artifacts_cand_d1, [
        "parse_onedrive_logs", "parse_teams_cache", "parse_outlook_profiles", "parse_office_recent_files", "parse_sticky_notes", "parse_windows_search_index",
        "parse_activities_cache", "parse_notification_db", "parse_cortana_history", "parse_photos_metadata", "parse_maps_history", "parse_mail_app_accounts",
        "parse_calculator_history", "parse_clipboard_history", "parse_focus_assist_rules",
        ]),
        "macos_artifacts_cand_d1": (macos_artifacts_cand_d1, [
        "parse_sip_status", "parse_gatekeeper_history", "parse_xprotect_remediation", "parse_mrt_logs", "parse_unified_log_filters", "parse_kernel_panic_logs",
        "parse_sleep_wake_events", "parse_power_events", "parse_thermal_events", "parse_battery_health", "parse_filevault_recovery", "parse_firmware_password",
        "parse_secure_enclave", "parse_activation_lock", "parse_mdm_enrollment",
        ]),
        "macos_inventory_cand_d1": (macos_inventory_cand_d1, [
        "parse_safari_history", "parse_safari_downloads", "parse_mail_app_mailboxes", "parse_apple_mail_emlx", "parse_messages_db", "parse_call_history_db",
        "parse_contacts_db", "parse_calendar_db", "parse_reminders_db", "parse_notes_db", "parse_photos_sqlite", "parse_location_consolidated",
        "parse_knowledge_db", "parse_powerlog", "parse_siri_history",
        ]),
        "memory_forensics": (memory_forensics, [
        "parse_memory_image_header", "parse_process_list_memory", "parse_process_tree_memory", "parse_memory_dlls", "parse_memory_handles", "parse_memory_network",
        "parse_memory_registry_hives", "parse_memory_kernel_modules", "parse_memory_vad_tree", "parse_memory_sections", "detect_process_hollowing", "detect_code_injection",
        "detect_ssdt_hooks", "detect_inline_hooks", "parse_memory_strings",
        ]),
        "mobile_artifacts_cand_d1": (mobile_artifacts_cand_d1, [
        "parse_logcat_export", "parse_tombstones", "parse_anr_traces", "parse_dropbox_entries", "parse_batterystats", "parse_usagestats",
        "parse_appops_history", "parse_keystore_inventory", "parse_verified_boot", "parse_apex_inventory", "parse_dex_profiles", "parse_content_providers",
        "parse_intent_filters", "parse_device_admin", "parse_accessibility_services",
        ]),
        "mobile_backup_cand_d1": (mobile_backup_cand_d1, [
        "parse_ios_manifest_plist", "parse_ios_info_plist", "parse_ios_manifest_db", "parse_ios_sms_db", "parse_ios_voicemail", "parse_ios_health_db",
        "parse_ios_keychain_dump", "parse_ios_photos_metadata", "parse_ios_app_containers", "parse_ios_group_containers", "parse_ios_provisioning_profiles", "parse_ios_supervision",
        "parse_ios_screen_time",
        ]),
        "mobile_diagnostics_cand_d1": (mobile_diagnostics_cand_d1, [
        "parse_ios_panic_logs", "parse_ios_jetsam_logs",
        ]),
        "unix_artifacts_cand_d1": (unix_artifacts_cand_d1, [
        "parse_rsyslog_export", "parse_syslog_ng_export", "parse_journal_remote", "parse_audit_rules", "parse_auditd_config", "parse_faillog_records",
        "parse_login_defs", "parse_pam_tally", "parse_sssd_logs", "parse_kerberos_logs", "parse_samba_logs", "parse_nfs_exports",
        "parse_cups_logs", "parse_bluetooth_logs", "parse_networkmanager_logs", "parse_passwd_shadow", "parse_nsswitch_config", "parse_bash_history",
        "parse_zsh_history", "parse_fish_history", "parse_python_history", "parse_mysql_history", "parse_psql_history", "parse_viminfo",
        "parse_vim_swap_files", "parse_tmux_history", "parse_screen_logs", "parse_terminal_scrollback", "parse_vscode_workspace_storage", "parse_vscode_local_history",
        ]),
        "unix_artifacts_ext_cand_d1": (unix_artifacts_ext_cand_d1, [
        "parse_grub_config", "parse_efi_variables", "parse_initramfs_inventory", "parse_kernel_taint", "parse_module_signing", "parse_dkms_inventory",
        "parse_dmidecode_export", "parse_smbios_tables", "parse_acpi_tables", "parse_pci_inventory", "parse_usb_inventory", "parse_smart_data",
        "parse_lvm_snapshots", "parse_multipath_config", "parse_zram_config",
        ]),
        "windows_artifacts_cand_d1": (windows_artifacts_cand_d1, [
        "parse_evtx_channel_config", "parse_security_logon_types", "parse_logon_failure_reasons", "parse_privilege_use_events", "parse_process_creation_events", "parse_scheduled_task_history",
        "parse_service_state_events", "parse_defender_detections", "parse_windows_update_events", "parse_usb_plug_events", "parse_rdp_connection_events", "parse_hosts_file",
        "parse_dns_cache", "parse_arp_cache", "parse_netstat_export", "parse_route_table", "parse_firewall_rules", "parse_smb_shares",
        "parse_mapped_drives", "parse_proxy_pac", "parse_winhttp_proxy", "parse_wifi_known_networks", "parse_bluetooth_paired_devices", "parse_pnp_device_inventory",
        "parse_driver_inventory", "parse_driver_signing_status",
        ]),
        "windows_artifacts_ext_cand_d1": (windows_artifacts_ext_cand_d1, [
        "parse_powershell_script_blocks", "parse_powershell_module_logging", "parse_wmi_activity_events", "parse_dns_client_events", "parse_startup_folder_entries", "parse_scheduled_task_triggers",
        "parse_hidden_scheduled_tasks", "parse_service_dlls", "parse_service_recovery_actions", "parse_wmi_event_consumers", "parse_wmi_filters_bindings", "parse_com_hijack_indicators",
        "parse_ifeo_entries", "parse_appinit_dlls", "parse_winlogon_entries", "parse_lsa_providers", "parse_credential_providers", "parse_print_monitors",
        "parse_boot_execute",
        ]),
        "windows_memory": (windows_memory, [
        "parse_minidump_header", "parse_minidump_modules", "parse_minidump_threads", "parse_minidump_memory_ranges", "parse_hiberfil_header", "parse_hiberfil_memory_map",
        "parse_pagefile_strings", "parse_crash_dump_summary", "parse_wer_queue", "parse_memory_diagnostics", "parse_kernel_dump_info", "parse_live_dump_info",
        "parse_heap_spray_indicators", "parse_driver_verifier_logs", "parse_system_crash_events",
        ]),
        "windows_registry": (windows_registry, [
        "parse_uninstall_inventory", "parse_muicache_entries", "parse_typed_paths", "parse_wordwheel_query", "parse_recent_docs", "parse_open_save_mru",
        "parse_comdlg32_mru", "parse_mountpoints2", "parse_network_profiles", "parse_wlan_profiles", "parse_timezone_history", "parse_typed_urls",
        "parse_device_classes", "parse_usb_stor_details", "parse_pending_rename_operations",
        ]),
    },
    "E": {
        "anti_analysis": (anti_analysis, [
        "detect_anti_vm_checks", "detect_anti_debug_apis", "detect_timing_checks", "detect_sandbox_evasion_strings", "detect_peb_debugger_flags", "detect_hardware_breakpoint_checks",
        "detect_cpuid_fingerprinting", "detect_user_interaction_checks", "detect_sleep_evasion", "detect_apc_injection_markers", "detect_thread_hijacking_markers", "detect_host_fingerprint_checks",
        "detect_resource_checks", "detect_parent_process_check", "detect_api_unhooking_markers", "detect_etw_patching_markers", "detect_amsi_patching_markers", "detect_process_hollowing_markers",
        "detect_dll_injection_markers",
        ]),
        "attack_mapping": (attack_mapping, [
        "map_apis_to_attack", "map_strings_to_attack", "detect_persistence_registry", "detect_persistence_scheduled_task", "detect_persistence_service", "detect_persistence_startup_folder",
        "detect_persistence_wmi", "detect_persistence_com_hijack", "detect_dll_hijacking_markers", "detect_appinit_dlls", "detect_credential_access_markers", "detect_browser_credential_theft",
        "detect_keylogging_markers", "detect_screenshot_markers", "detect_clipboard_theft_markers", "detect_lateral_movement_markers", "detect_data_exfiltration_markers", "detect_discovery_markers",
        "detect_privilege_escalation_markers", "detect_defense_evasion_summary",
        ]),
        "carving_cand_e1": (carving_cand_e1, [
        "extract_embedded_pe",
        ]),
        "compiler_id": (compiler_id, [
        "detect_go_binary", "parse_go_build_info", "parse_go_pclntab", "extract_go_function_names", "extract_go_module_paths", "detect_go_garble",
        "parse_go_runtime_version", "detect_rust_binary", "extract_rust_crate_names", "detect_delphi_binary", "detect_vb6_binary", "detect_autoit_binary",
        "detect_python_packaged", "detect_electron_app",
        ]),
        "config_extract": (config_extract, [
        "detect_dga_domains", "score_domain_dga", "extract_c2_candidates", "extract_beacon_config", "parse_cobalt_strike_config", "extract_config_blob",
        "recover_xor_key", "decrypt_xor_strings", "extract_embedded_keys",
        ]),
        "crypto_detect": (crypto_detect, [
        "detect_aes_constants", "detect_rsa_constants", "detect_rc4_key_schedule", "detect_sha_constants", "recover_single_byte_xor", "bruteforce_repeating_xor",
        "detect_base64_blobs", "detect_hex_encoded_blobs", "detect_custom_encoding",
        ]),
        "deep_static_cand_e1": (deep_static_cand_e1, [
        "classify_overlay_content",
        ]),
        "dex_android": (dex_android, [
        "parse_dex_map_list", "parse_dex_string_ids", "parse_dex_type_ids", "parse_dex_method_ids", "parse_dex_field_ids", "parse_dex_proto_ids",
        "parse_dex_class_defs", "parse_dex_code_items", "parse_dex_annotations", "parse_dex_debug_info", "parse_apk_manifest_axml", "list_apk_permissions",
        "list_apk_components", "parse_apk_signatures", "detect_apk_obfuscation", "analyze_apk_native_libs", "detect_apk_dynamic_loading", "extract_apk_urls",
        "parse_smali_output", "detect_flutter_app",
        ]),
        "disassembly": (disassembly, [
        "parse_objdump_disassembly", "parse_radare2_disassembly", "parse_ida_listing", "parse_ghidra_asm_export", "parse_x64dbg_trace", "x86_instruction_length",
        "opcode_histogram", "instruction_mix_profile", "opcode_ngram_profile", "split_basic_blocks",
        ]),
        "document_containers_cand_e1": (document_containers_cand_e1, [
        "analyze_vba_autoexec", "detect_vba_shell_calls", "score_vba_obfuscation", "decode_vba_chr_strings", "analyze_macro_formulas",
        ]),
        "dotnet_deep": (dotnet_deep, [
        "parse_dotnet_metadata_streams", "parse_dotnet_tables", "parse_dotnet_assembly_ref", "parse_dotnet_method_bodies", "parse_dotnet_il_instructions", "detect_dotnet_obfuscator",
        "detect_dotnet_string_encryption", "extract_dotnet_user_strings", "parse_dotnet_resources", "detect_dotnet_embedded_assembly", "parse_dotnet_strong_name", "detect_dotnet_native_image",
        "parse_dotnet_custom_attributes", "detect_dotnet_pinvoke", "extract_dotnet_entry_point", "parse_dotnet_type_hierarchy", "detect_dotnet_reflection_usage", "detect_dotnet_anti_debug",
        "dotnet_method_call_graph", "compare_dotnet_assemblies",
        ]),
        "dynamic_behavior": (dynamic_behavior, [
        "parse_sandbox_process_tree", "parse_sandbox_api_calls", "api_call_frequency", "detect_api_call_sequence", "parse_sandbox_file_activity", "parse_sandbox_registry_activity",
        "parse_sandbox_network_activity", "sandbox_verdict_summary", "parse_minidump", "sandbox_behavior_timeline", "extract_sandbox_iocs", "detect_sandbox_evasion_attempts",
        "detect_injected_code_regions",
        ]),
        "elf_deep": (elf_deep, [
        "parse_elf_symbol_table", "parse_elf_dynamic_symbols", "analyze_elf_got_plt", "list_elf_constructors", "parse_elf_version_info", "parse_elf_hash_tables",
        "detect_stripped_elf", "parse_elf_interpreter", "parse_elf_rpath", "parse_elf_build_id", "analyze_elf_program_headers", "detect_elf_packed_sections",
        "relocation_type_profile", "extract_elf_strings_by_section", "detect_elf_debug_info", "analyze_elf_tls", "parse_elf_gnu_attributes", "detect_elf_static_linking",
        "extract_elf_soname",
        ]),
        "family_detect": (family_detect, [
        "detect_emotet_markers", "detect_trickbot_markers", "detect_qakbot_markers", "detect_dridex_markers", "detect_zeus_markers", "detect_agenttesla_markers",
        "detect_remcos_markers", "detect_asyncrat_markers", "detect_njrat_markers", "detect_formbook_markers", "detect_lokibot_markers", "detect_redline_markers",
        "detect_vidar_markers", "detect_raccoon_markers", "detect_mirai_markers", "detect_gafgyt_markers", "detect_xorddos_markers", "detect_ramnit_markers",
        "detect_sality_markers", "detect_cobalt_strike_beacon",
        ]),
        "file_intel_cand_e1": (file_intel_cand_e1, [
        "rich_header_hash", "compute_imphash", "compute_pehash", "compute_authentihash", "identify_hash_type",
        ]),
        "fuzzy_hash_cand_e1": (fuzzy_hash_cand_e1, [
        "function_level_similarity", "code_section_tlsh", "string_set_similarity", "sample_variant_clustering",
        ]),
        "indicator_tools_cand_e1": (indicator_tools_cand_e1, [
        "extract_urls_from_binary", "extract_mutex_names", "extract_registry_keys_from_strings", "extract_named_pipes", "extract_service_names", "extract_crypto_wallets",
        "extract_user_agents", "extract_file_paths_from_strings", "extract_scheduled_task_names", "extract_wmi_queries", "extract_powershell_commands",
        ]),
        "legacy_formats_cand_e1": (legacy_formats_cand_e1, [
        "detect_nsis_installer", "detect_inno_installer", "extract_nsis_script", "extract_inno_script",
        ]),
        "macho_deep": (macho_deep, [
        "parse_macho_load_commands", "parse_macho_dyld_info", "parse_macho_bind_opcodes", "parse_macho_chained_fixups", "parse_macho_function_starts", "parse_macho_data_in_code",
        "parse_macho_encryption_info", "parse_macho_main", "parse_macho_build_version", "parse_macho_source_version", "parse_macho_code_signature_superblob", "parse_macho_code_directory",
        "verify_macho_signature_hashes", "parse_macho_dylib_versions", "list_macho_architectures", "parse_macho_exports_trie", "parse_macho_symbol_table", "detect_macho_ad_hoc_signature",
        "parse_macho_segment_protections", "extract_macho_bundle_info",
        ]),
        "pe_deep": (pe_deep, [
        "parse_rich_header", "parse_tls_callbacks", "parse_load_config", "parse_bound_imports", "parse_debug_directory", "extract_pdb_path",
        "validate_pe_checksum", "analyze_dos_stub", "detect_export_forwarding", "list_ordinal_only_imports", "detect_entry_point_anomalies", "analyze_section_characteristics",
        "detect_code_in_data_sections", "detect_version_info_spoofing", "detect_manifest_anomalies", "detect_import_table_anomalies",
        ]),
        "reverse_static_cand_e1": (reverse_static_cand_e1, [
        "build_control_flow_graph", "cfg_cyclomatic_complexity", "detect_dead_code_regions", "detect_thunk_functions", "recover_jump_tables", "resolve_string_xrefs",
        "enumerate_api_call_sites", "function_fingerprint", "compare_function_fingerprints", "detect_inlined_library_code", "compare_elf_headers",
        ]),
        "sandbox_import": (sandbox_import, [
        "import_cuckoo_json", "import_cape_json", "import_joe_sandbox_json", "import_hybrid_analysis_json", "import_anyrun_json", "import_triage_json",
        "import_unpacme_json", "import_yaraify_json",
        ]),
        "script_analysis": (script_analysis, [
        "powershell_decode_layers", "detect_powershell_iex", "detect_powershell_amsi_bypass", "detect_powershell_download_cradle", "decode_powershell_base64", "analyze_js_obfuscation",
        "decode_js_string_array", "detect_js_eval_patterns", "analyze_hta_file", "analyze_vbs_file", "analyze_batch_file", "detect_batch_obfuscation",
        "decode_certutil_payload", "detect_squiblydoo", "detect_mshta_execution",
        ]),
        "static_triage_cand_e1": (static_triage_cand_e1, [
        "detect_upx", "detect_themida", "detect_vmprotect", "detect_aspack", "detect_pecompact", "detect_mpress",
        "detect_enigma", "detect_armadillo", "detect_obsidium", "detect_pelock", "detect_molebox", "detect_fsg",
        "detect_upack", "detect_rlpack", "detect_nspack", "detect_kkrunchy",
        ]),
        "unpacking": (unpacking, [
        "reconstruct_pe_from_dump", "find_oep_candidates", "extract_pyinstaller_archive", "extract_asar_archive",
        ]),
        "yara_engine_cand_e1": (yara_engine_cand_e1, [
        "yara_rule_quality_score", "yara_rule_test_against_corpus",
        ]),
        "yara_rules_cand_e1": (yara_rules_cand_e1, [
        "generate_yara_rule_from_strings", "generate_yara_rule_from_imports", "yara_rule_similarity", "extract_yara_strings_from_sample",
        ]),
    },
    "F": {
        "cti_attack_coverage": (cti_attack_coverage, [
        "attack_navigator_layer_build", "attack_navigator_layer_diff", "attack_coverage_heatmap", "attack_detection_gap", "attack_asset_mapping", "attack_control_mapping",
        "attack_detection_maturity_score", "sigma_logsource_coverage", "sigma_attack_coverage_map",
        ]),
        "cti_bundle_compare_cand_f1": (cti_bundle_compare_cand_f1, [
        "misp_correlation_rules", "misp_event_diff", "misp_event_merge",
        ]),
        "cti_bundle_integrity_cand_f1": (cti_bundle_integrity_cand_f1, [
        "stix_bundle_fingerprint",
        ]),
        "cti_bundle_model_cand_f1": (cti_bundle_model_cand_f1, [
        "stix_object_versioning", "stix_relationship_graph", "stix_graph_shortest_path", "stix_sighting_summary", "stix_marking_apply", "stix_marking_filter",
        "stix_bundle_split", "stix_bundle_merge", "stix_bundle_deduplicate", "stix_extension_register", "stix_extension_validate", "stix_custom_object_parse",
        "stix_language_content", "stix_identity_resolve", "stix_location_resolve", "stix_infrastructure_chain", "stix_malware_family_group", "stix_campaign_timeline",
        "stix_intrusion_set_profile", "stix_tool_capability_map", "stix_vulnerability_link", "stix_observable_deref", "misp_sighting_record",
        ]),
        "cti_bundle_reader_cand_f1": (cti_bundle_reader_cand_f1, [
        "misp_attribute_type_validate", "misp_object_template_parse", "misp_object_validate",
        ]),
        "cti_bundle_reporting_cand_f1": (cti_bundle_reporting_cand_f1, [
        "misp_event_timeline", "misp_event_distribution_check", "misp_proposal_review", "cti_report_template_render",
        ]),
        "cti_cve_feed": (cti_cve_feed, [
        "cve_json_parse", "cve_feed_ingest", "cve_feed_diff", "epss_score_lookup", "epss_trend_analyze", "cwe_weakness_map",
        "cwe_category_tree", "cve_affected_versions", "cve_exploit_available_check", "cve_reference_classify", "cve_description_language", "cve_state_track",
        "cve_assigner_trust", "cve_vendor_product_index",
        ]),
        "cti_decay": (cti_decay, [
        "misp_sighting_decay", "misp_attribute_decay", "opencti_decay_rule_apply", "decay_model_apply", "decay_half_life_compute",
        ]),
        "cti_dissemination": (cti_dissemination, [
        "misp_sharing_group_check", "misp_event_anonymize", "tlp_label_apply", "tlp_share_check", "share_agreement_check", "dissemination_list_build",
        "dissemination_package_build", "cti_briefing_generate",
        ]),
        "cti_export_cand_f1": (cti_export_cand_f1, [
        "misp_export_csv", "attack_matrix_export_csv", "ioc_export_blocklist",
        ]),
        "cti_feeds": (cti_feeds, [
        "misp_feed_parse", "misp_feed_manifest_check", "feed_register", "feed_manifest_parse", "feed_format_detect", "feed_parse_rss",
        "feed_parse_json", "feed_parse_csv", "feed_parse_stix_feed", "feed_normalize_items", "feed_deduplicate_items", "feed_health_score",
        "feed_freshness_check", "feed_item_expire", "feed_diff_snapshot", "feed_tlp_enforce", "feed_overlap_analyze", "feed_item_classify",
        "feed_to_stix_convert", "feed_to_misp_convert", "feed_schedule_plan", "feed_error_log", "feed_item_provenance", "feed_license_check",
        "feed_combine_sources", "feed_keyword_watch", "feed_alert_digest", "feed_quality_report", "feed_source_verify",
        ]),
        "cti_hunt": (cti_hunt, [
        "hunt_hypothesis_create", "hunt_hypothesis_score", "hunt_query_build", "hunt_result_record", "hunt_coverage_map", "hunt_timeline_build",
        "hunt_pivot_expand", "hunt_baseline_compare", "hunt_anomaly_flag", "hunt_campaign_link", "hunt_detection_gap_report", "hunt_notebook_export",
        "hunt_playbook_parse", "hunt_playbook_simulate", "hunt_evidence_link", "hunt_findings_summarize", "hunt_retrospective",
        ]),
        "cti_ioc_lifecycle": (cti_ioc_lifecycle, [
        "ioc_lifecycle_state", "ioc_expire_check", "ioc_hit_record", "ioc_hit_analyze", "ioc_bulk_import", "ioc_false_positive_mark",
        "ioc_retire", "ioc_reactivate", "ioc_source_track", "ioc_overlap_sets", "ioc_age_report",
        ]),
        "cti_misp_galaxy": (cti_misp_galaxy, [
        "parse_misp_galaxy", "misp_galaxy_cluster_search", "misp_tag_taxonomy_parse", "misp_tag_normalize", "misp_warninglist_match", "misp_warninglist_update",
        "misp_galaxy_relationship_map",
        ]),
        "cti_opencti": (cti_opencti, [
        "opencti_entity_parse", "opencti_observable_classify", "opencti_relation_validate", "opencti_label_apply", "opencti_marking_resolve", "opencti_workspace_export",
        "opencti_connector_manifest", "opencti_stix_import_map", "opencti_report_parse", "opencti_note_link", "opencti_case_incident_link", "opencti_grouping_create",
        "opencti_kill_chain_map", "opencti_diamond_model_map", "opencti_attack_pattern_link", "opencti_external_reference_check", "opencti_identity_merge", "opencti_data_component_map",
        ]),
        "cti_scoring": (cti_scoring, [
        "opencti_opinion_score", "cve_kev_priority_boost", "cve_age_score", "feed_source_trust_score", "feed_item_priority", "score_indicator_confidence",
        "score_indicator_severity", "score_threat_actor", "score_campaign_risk", "score_vuln_exposure", "score_asset_criticality", "score_detection_priority",
        "score_rule_effectiveness", "score_feed_reliability", "score_ioc_freshness", "priority_queue_build", "priority_sla_track", "priority_escalate",
        "score_weighted_combine", "score_explain", "score_history_track", "score_threshold_tune", "score_model_compare", "score_calibration_check",
        "score_outlier_detect", "score_bayesian_update", "score_consensus_combine",
        ]),
        "cti_sigma_convert": (cti_sigma_convert, [
        "sigma_logsource_match", "sigma_field_mapping_apply", "sigma_convert_splunk", "sigma_convert_kql", "sigma_convert_elastic", "sigma_convert_sql",
        "sigma_convert_opensearch", "sigma_correlation_parse", "sigma_correlation_validate", "sigma_aggregation_analyze", "sigma_rule_collection_build",
        ]),
        "cti_stix_patterns": (cti_stix_patterns, [
        "parse_stix_pattern", "render_stix_pattern", "validate_stix_pattern", "stix_pattern_to_query", "extract_stix_observables", "stix_pattern_simplify",
        "stix_pattern_overlap",
        ]),
        "cti_yara": (cti_yara, [
        "yara_rule_parse", "yara_rule_lint", "yara_meta_validate", "yara_string_extract", "yara_condition_analyze", "yara_rule_performance_estimate",
        "yara_imports_list", "yara_rule_set_build", "yara_rule_test_samples", "yara_rule_provenance", "yara_rule_version_diff", "yara_string_entropy",
        "yara_hex_string_validate", "yara_regex_validate", "yara_rule_tag_index", "yara_rule_author_index", "yara_rule_family_group", "yara_rule_expire",
        "yara_rule_supersede", "yara_module_usage_map", "yara_condition_complexity", "yara_rule_render", "yara_rule_deduplicate", "yara_rule_coverage_map",
        ]),
        "detection_lifecycle_cand_f1": (detection_lifecycle_cand_f1, [
        "sigma_rule_similarity", "sigma_rule_deprecate", "sigma_rule_supersede", "sigma_false_positive_analyze", "sigma_rule_tune", "sigma_rule_test_generate",
        "sigma_rule_promote", "sigma_rule_changelog", "sigma_rule_deduplicate",
        ]),
        "modules_actors": (modules_actors, [
        "attack_group_alias_resolve",
        ]),
        "modules_attack": (modules_attack, [
        "attack_tactic_coverage", "attack_technique_subtechniques", "attack_data_component_list", "attack_data_source_map", "attack_mitigation_map", "attack_group_software_map",
        "attack_campaign_techniques", "attack_procedure_examples", "attack_platform_filter", "attack_version_diff", "attack_technique_search", "attack_relationship_chain",
        "attack_mitre_cti_parse", "attack_software_vuln_link", "attack_tactic_progression",
        ]),
        "modules_cisa_kev": (modules_cisa_kev, [
        "kev_catalog_parse", "kev_due_date_track", "kev_exploited_check", "cve_known_exploited_timeline",
        ]),
        "modules_correlation": (modules_correlation, [
        "correlate_indicator_sets", "correlate_campaign_cluster", "correlate_ttp_chain", "correlate_temporal_window", "correlate_entity_graph", "correlate_shared_infrastructure",
        "correlate_malware_family", "correlate_actor_overlap",
        ]),
        "modules_indicator_tools": (modules_indicator_tools, [
        "ioc_context_enrich", "ioc_relationship_link",
        ]),
        "modules_indicators": (modules_indicators, [
        "ioc_extract_text", "ioc_validate_format", "ioc_normalize_value", "ioc_defang", "ioc_refang", "ioc_type_detect",
        "ioc_deduplicate", "ioc_confidence_assign", "ioc_hash_normalize", "ioc_domain_normalize", "ioc_ip_normalize",
        ]),
        "modules_sigma": (modules_sigma, [
        "sigma_rule_parse", "sigma_rule_render", "sigma_condition_parse", "sigma_condition_normalize", "sigma_selection_expand", "sigma_modifier_apply",
        ]),
        "sigma_validator_cand_f1": (sigma_validator_cand_f1, [
        "sigma_rule_metadata_validate",
        ]),
        "vuln_context_cand_f1": (vuln_context_cand_f1, [
        "cvss31_calculate", "cvss40_calculate", "cvss_vector_parse", "cvss_vector_compare", "cvss_temporal_score", "cvss_environmental_score",
        "cpe_match_product", "cpe_version_range_match", "cve_cvss_discrepancy",
        ]),
        "vuln_lifecycle_cand_f1": (vuln_lifecycle_cand_f1, [
        "cve_patch_track",
        ]),
        "vuln_remediation": (vuln_remediation, [
        "vex_document_parse", "vex_status_track", "vuln_exception_request", "vuln_exception_expire", "vuln_remediation_track", "vuln_sla_breach_report",
        "vuln_risk_acceptance_record", "vuln_patch_window_plan",
        ]),
    },
    "G": {
        "custody_cand_g1": (custody_cand_g1, [
        "record_chain_of_custody", "generate_evidence_manifest",
        ]),
        "detection_lifecycle_cand_g1": (detection_lifecycle_cand_g1, [
        "draft_sigma_rule_from_hunt", "map_rule_to_mitre_technique", "map_rule_to_log_source", "score_rule_precision", "estimate_rule_false_positive_rate", "suggest_rule_tuning",
        "quarantine_noisy_rule", "compare_rule_versions", "audit_rule_coverage_gaps", "map_coverage_by_tactic", "map_coverage_by_data_source", "suggest_missing_detections",
        "rank_detections_by_risk", "correlate_rule_hits", "build_detection_backlog", "prioritize_detection_backlog",
        ]),
        "hunt_anomaly": (hunt_anomaly, [
        "detect_volume_spike", "detect_volume_drop", "detect_periodicity_break", "detect_seasonal_deviation", "forecast_expected_volume", "compute_rolling_zscore",
        "compute_rolling_median_baseline", "detect_slow_and_low_activity", "detect_beaconing_intervals", "score_beacon_regularity", "detect_jittered_beaconing", "detect_dns_beaconing",
        "detect_heartbeat_anomalies", "detect_rare_value_surge", "detect_new_value_appearance", "detect_value_disappearance", "compare_day_over_day_series", "compare_week_over_week_series",
        "detect_weekend_anomaly", "detect_holiday_baseline_shift", "smooth_series_noise", "detrend_series_values", "compute_series_volatility", "flag_series_outliers",
        ]),
        "hunt_baseline": (hunt_baseline, [
        "build_user_behavior_baseline", "build_host_behavior_baseline", "build_process_baseline", "build_network_baseline_profile", "compare_logon_baseline", "detect_new_logon_location",
        "detect_unusual_working_hours", "detect_peer_group_deviation", "build_peer_group_profile", "detect_role_change_anomaly", "track_baseline_drift_score", "refresh_baseline_window",
        "expire_old_baseline", "compare_baseline_versions", "detect_config_drift_events", "detect_software_inventory_drift", "detect_account_inventory_drift", "detect_firewall_rule_drift",
        "detect_gpo_drift", "summarize_drift_findings",
        ]),
        "hunt_correlation": (hunt_correlation, [
        "build_attack_graph", "link_events_by_session_id", "correlate_logon_to_process", "correlate_dns_to_connection", "correlate_file_write_to_execution", "find_common_ancestor_process",
        "trace_process_lineage", "cluster_events_by_host_day", "cluster_alerts_by_entity", "find_shared_infrastructure", "correlate_incidents_by_indicator", "build_entity_relationship_graph",
        "score_event_correlation_strength", "find_causal_predecessors", "find_downstream_effects", "detect_multi_host_campaign", "group_events_by_campaign", "link_alert_to_hunt_session",
        "merge_overlapping_alerts", "deduplicate_correlated_findings",
        ]),
        "hunt_hypothesis": (hunt_hypothesis, [
        "draft_hunt_hypothesis", "score_hypothesis_testability", "link_hypothesis_to_technique", "derive_hunt_questions", "rank_hypotheses_by_coverage", "attach_hypothesis_evidence",
        "refute_hypothesis_with_absence", "split_hypothesis_into_queries", "merge_duplicate_hypotheses", "expire_stale_hypotheses", "tag_hypothesis_outcome", "estimate_hypothesis_effort",
        "map_hypothesis_to_log_sources", "clone_hypothesis_for_variant", "review_hypothesis_bias", "chain_hypotheses_by_stage", "record_hypothesis_falsification", "suggest_hypothesis_from_anomaly",
        "validate_hypothesis_scope", "export_hypothesis_register",
        ]),
        "hunt_monitor": (hunt_monitor, [
        "create_threshold_monitor", "create_absence_monitor", "create_first_seen_monitor", "create_rate_monitor", "diff_monitor_results", "diff_host_inventory_snapshots",
        "diff_user_inventory_snapshots", "diff_process_inventory_snapshots", "diff_dns_resolutions", "diff_open_ports_snapshot", "diff_installed_software", "diff_running_services",
        "diff_registry_snapshot", "diff_file_listing_snapshot", "suppress_known_noise_alert", "tune_alert_threshold", "group_alerts_by_root_cause", "prioritize_alert_queue",
        "age_alert_queue", "escalate_stale_alerts", "acknowledge_alert_batch", "route_alert_to_owner", "render_alert_digest", "export_alert_history",
        "compute_alert_noise_ratio",
        ]),
        "hunt_timeline_cand_g1": (hunt_timeline_cand_g1, [
        "reconstruct_incident_timeline", "order_events_by_causality", "insert_milestone_markers", "annotate_timeline_gaps", "fill_timeline_gap_estimate", "align_timelines_by_timezone",
        "standardize_event_timestamps", "detect_timestamp_tampering", "split_timeline_by_phase", "extract_pre_incident_window", "extract_post_incident_window", "diff_incident_phases",
        "merge_multi_source_timeline", "filter_timeline_by_entity", "highlight_first_occurrence", "highlight_last_occurrence", "compute_dwell_time", "compute_time_to_detect",
        "compute_time_to_contain", "export_timeline_to_csv",
        ]),
        "hunt_workbench_cand_g1": (hunt_workbench_cand_g1, [
        "search_process_tree_ancestry", "search_child_processes_of", "pivot_ip_to_sessions", "pivot_hash_to_hosts", "pivot_user_to_assets", "pivot_domain_to_resolutions",
        "search_rare_process_names", "search_rare_command_lines", "search_first_seen_binaries", "search_new_service_installs", "search_scheduled_task_creations", "search_registry_persistence_keys",
        "search_startup_folder_entries", "search_wmi_persistence", "search_lateral_movement_signs", "search_credential_dumping_signs", "search_data_staging_paths", "search_large_outbound_transfers",
        "search_dns_tunneling_patterns", "search_off_hours_logons", "search_impossible_travel_logons", "search_privilege_escalation_events", "search_defense_evasion_events", "search_living_off_land_binaries",
        "search_unsigned_executables",
        ]),
        "incident_ops_cand_g1": (incident_ops_cand_g1, [
        "record_containment_decision", "plan_containment_steps", "verify_host_isolation_status", "revoke_compromised_credentials", "list_affected_assets", "scope_incident_blast_radius",
        "identify_patient_zero", "plan_eradication_steps", "verify_malware_removal", "plan_password_reset_scope", "plan_credential_rotation", "verify_service_restoration",
        "prioritize_recovery_by_criticality", "track_recovery_checklist", "validate_backup_before_restore", "record_eradication_evidence", "close_incident_with_signoff", "reopen_closed_incident",
        ]),
        "ir_dossier_cand_g1": (ir_dossier_cand_g1, [
        "build_incident_dossier", "add_timeline_to_dossier", "add_ioc_list_to_dossier", "add_affected_asset_list", "seal_incident_evidence", "verify_evidence_hash_chain",
        "export_dossier_markdown", "redact_dossier_pii", "share_dossier_summary", "audit_dossier_access", "version_dossier_snapshot", "compare_dossier_versions",
        "attach_analyst_note",
        ]),
        "ir_metrics": (ir_metrics, [
        "compute_mttr_metrics", "compute_mttd_metrics", "compute_mttc_metrics", "compute_detection_coverage_rate", "compute_hunt_hit_rate", "compute_false_positive_rate",
        "compute_alert_triage_time", "build_ir_kpi_dashboard", "export_metrics_snapshot", "compare_metrics_periods", "track_hunt_backlog_age", "summarize_hunt_campaign",
        ]),
        "ir_playbook": (ir_playbook, [
        "create_hunt_playbook", "create_ir_playbook_template", "simulate_tabletop_scenario", "run_tabletop_exercise", "score_tabletop_readiness", "record_tabletop_findings",
        "schedule_ir_drill", "track_playbook_adoption", "suggest_playbook_improvement", "draft_lessons_learned", "categorize_root_causes", "track_action_items",
        "verify_action_item_closure", "publish_postmortem_summary", "compare_incidents_for_patterns", "build_incident_pattern_library", "suggest_preventive_controls", "map_lessons_to_controls",
        "review_playbook_quarterly", "archive_old_playbooks",
        ]),
        "ir_triage": (ir_triage, [
        "triage_incident_severity", "score_incident_impact", "score_incident_urgency", "assign_incident_commander", "open_incident_from_alert", "link_alerts_to_incident",
        "draft_incident_summary",
        ]),
        "reporting_cand_g1": (reporting_cand_g1, [
        "render_hunt_report", "render_incident_report", "generate_executive_ir_summary",
        ]),
        "sigma_validator_cand_g1": (sigma_validator_cand_g1, [
        "validate_sigma_rule_syntax", "test_sigma_rule_offline", "lint_yara_rule_metadata", "test_yara_rule_on_samples",
        ]),
    },
    "H": {
        "capture_review_cand_h1": (capture_review_cand_h1, [
        "exfiltration_volume_report", "cleartext_protocol_inventory", "ja3_anomaly_report", "upnp_exposure_detect", "mdns_exposure_report", "connection_churn_report",
        ]),
        "credential_audit": (credential_audit, [
        "scan_env_file_secrets", "scan_config_file_secrets", "scan_shell_history_secrets", "scan_git_config_secrets", "ssh_private_key_permission_audit", "ssh_key_strength_audit",
        "ssh_key_deployment_inventory", "gpg_key_audit", "password_hash_algorithm_audit", "shadow_permission_audit", "api_key_pattern_scan", "aws_credential_file_audit",
        "cloud_credential_expiry_report", "certificate_private_key_exposure", "tls_private_key_permission_audit", "secret_in_backup_detect", "docker_env_secret_audit", "kubernetes_secret_manifest_audit",
        "credential_reuse_detect", "breached_password_check_offline", "default_credential_audit", "wifi_psk_strength_audit", "token_expiry_report", "vault_export_audit",
        "totp_seed_audit",
        ]),
        "dns_audit": (dns_audit, [
        "parse_dig_output", "dns_resolver_audit", "dns_leak_indicator", "dns_over_https_audit", "dns_over_tls_audit", "hosts_file_conflict_report",
        "dns_forwarding_audit", "dnssec_validation_report", "dns_rebinding_guard_audit",
        ]),
        "firewall_config": (firewall_config, [
        "iptables_save_diff_report", "parse_nftables_export", "parse_ufw_status", "parse_firewalld_config", "pf_table_inventory", "parse_pfsense_config",
        "parse_opnsense_config", "parse_mikrotik_export", "parse_windows_firewall_export", "parse_openwrt_firewall_config", "firewall_default_policy_audit", "firewall_rule_shadow_detect",
        "firewall_rule_redundancy_detect", "firewall_rule_order_audit", "firewall_wide_open_rule_detect", "firewall_rule_hit_count_report", "firewall_unused_rule_report", "firewall_egress_audit",
        "firewall_ingress_audit", "firewall_nat_rule_inventory", "firewall_port_forward_audit", "firewall_dmz_detect", "firewall_logging_gap_audit", "firewall_zone_audit",
        "firewall_service_exposure_report", "firewall_config_drift_report", "firewall_rule_expiry_report", "firewall_ipv6_rule_audit", "firewall_admin_access_audit",
        ]),
        "industrial_net_cand_h1": (industrial_net_cand_h1, [
        "parse_cisco_ios_config",
        ]),
        "local_network": (local_network, [
        "parse_ip_addr_export", "parse_ip_route_export", "parse_ss_export", "parse_proc_net_tcp", "parse_proc_net_udp", "parse_proc_net_dev",
        "parse_proc_net_wireless", "parse_ip_neigh_export", "parse_ip_link_export", "inventory_listening_ports", "unexpected_listener_report", "listening_port_baseline_compare",
        "interface_inventory", "interface_mtu_audit", "promiscuous_interface_detect", "duplicate_ip_detect", "mac_vendor_census", "unknown_mac_report",
        "mac_flapping_detect", "gratuitous_arp_detect", "subnet_inventory", "subnet_overlap_detect", "gateway_audit", "route_anomaly_detect",
        "ipv6_neighbor_audit", "rogue_ipv6_router_detect", "mdns_inventory", "ssdp_device_inventory", "netbios_name_inventory",
        ]),
        "net_protocol_forensics_cand_h1": (net_protocol_forensics_cand_h1, [
        "dga_domain_score", "tls_version_census", "tls_cipher_census", "tls_sni_inventory", "tls_weak_cipher_detect", "ja3_fingerprint_compute",
        "ja3s_fingerprint_compute", "dhcp_starvation_indicator", "rogue_dhcp_detect", "http_cleartext_inventory", "hsts_audit_capture",
        ]),
        "network_packets_cand_h1": (network_packets_cand_h1, [
        "dns_tunnel_indicator", "dns_query_entropy_report", "cleartext_credential_detect", "icmp_tunnel_indicator", "ntp_amplification_indicator", "smb_lateral_indicator",
        "kerberos_anomaly_report", "netbios_exposure_detect", "ftp_session_inventory", "telnet_session_detect", "smtp_cleartext_detect", "fragment_overlap_detect",
        "mqtt_inventory",
        ]),
        "network_posture": (network_posture, [
        "network_baseline_snapshot", "network_drift_report", "attack_surface_summary", "exposure_score_compute", "remediation_priority_rank", "network_posture_report",
        "scan_schedule_gap_report", "asset_criticality_rank", "network_evidence_bundle", "operator_network_report", "network_timeline_build", "compliance_mapping_report",
        "finding_dedup_report", "weekly_posture_digest", "scan_result_archive_index",
        ]),
        "nmap_offline_cand_h1": (nmap_offline_cand_h1, [
        "parse_nmap_grepable", "parse_nmap_normal_output", "nmap_os_fingerprint_compare", "nmap_service_drift_report", "nmap_port_state_timeline", "nmap_scan_coverage_audit",
        "nmap_script_result_extract", "nmap_vuln_script_summary", "nmap_traceroute_path_extract", "nmap_traceroute_topology", "nmap_uptime_estimate_report", "nmap_os_confidence_report",
        "nmap_filtered_port_report", "nmap_open_port_census", "nmap_service_banner_inventory", "nmap_banner_change_detect", "nmap_discovery_method_audit", "nmap_scan_metadata_audit",
        "nmap_timing_template_report", "nmap_dns_resolution_report", "nmap_mac_vendor_report", "nmap_ssl_cert_extract", "nmap_http_title_inventory", "nmap_smb_signing_report",
        "nmap_ssh_hostkey_inventory",
        ]),
        "osint_dns_cand_h1": (osint_dns_cand_h1, [
        "spf_policy_parse", "spf_policy_evaluate", "dkim_record_audit", "dmarc_policy_audit", "dmarc_aggregate_report_parse", "mta_sts_policy_audit",
        "tls_rpt_record_audit", "mx_record_audit",
        ]),
        "pcap_offline_cand_h1": (pcap_offline_cand_h1, [
        "beaconing_detect", "syn_scan_detect", "slow_scan_detect", "ttl_anomaly_detect", "tcp_reset_storm_detect",
        ]),
        "router_audit": (router_audit, [
        "upnp_mapping_inventory", "nat_pmp_mapping_inventory", "port_forward_risk_report", "admin_interface_exposure_audit", "router_firmware_version_report", "router_firmware_cve_match",
        "tr069_exposure_audit", "wan_service_inventory", "double_nat_detect", "cgnat_detect",
        ]),
        "secure_config_cand_h1": (secure_config_cand_h1, [
        "sshd_config_drift_report",
        ]),
        "service_audit": (service_audit, [
        "audit_sudoers_file", "parse_sysctl_audit", "systemd_service_exposure_audit", "cron_job_risk_report", "parse_fstab_audit", "parse_login_defs_audit",
        "parse_pam_config_audit", "parse_kernel_cmdline_audit", "parse_grub_config_audit", "parse_hosts_file_audit", "parse_resolv_conf_audit", "parse_nsswitch_audit",
        "parse_ntp_config_audit", "parse_snmp_config_audit", "parse_bind_config_audit", "parse_dhcp_server_config_audit", "parse_openvpn_config_audit", "parse_wireguard_config_audit",
        "cis_linux_baseline_check", "cis_router_baseline_check", "service_hardening_report", "setuid_binary_inventory", "world_writable_file_report", "kernel_module_audit",
        "boot_integrity_audit", "user_account_audit", "password_policy_audit", "session_timeout_audit", "auditd_config_audit",
        ]),
        "vpn_audit": (vpn_audit, [
        "vpn_kill_switch_audit", "vpn_split_tunnel_audit", "vpn_dns_leak_audit", "wireguard_peer_audit", "openvpn_tls_auth_audit", "ipsec_config_audit",
        "proxy_config_audit", "tor_config_audit",
        ]),
        "wifi_audit": (wifi_audit, [
        "parse_iw_scan_export", "parse_nm_wifi_profiles", "parse_wpa_supplicant_config", "parse_hostapd_config_audit", "parse_wifi_survey_csv", "rogue_ap_detect",
        "evil_twin_indicator", "wifi_channel_utilization_report", "wifi_channel_overlap_audit", "wifi_security_census", "wifi_open_network_report", "wifi_pmf_audit",
        "wifi_wps_status_audit", "wifi_guest_isolation_audit", "wifi_bssid_history_report", "wifi_signal_heatmap", "wifi_client_inventory", "wifi_deauth_detect",
        "wifi_hidden_ssid_report", "wifi_known_network_hygiene", "wifi_enterprise_config_audit", "wifi_band_steering_audit", "wifi_tx_power_audit", "wifi_mac_filter_audit",
        "wifi_captive_portal_detect",
        ]),
    },
    "I": {
        "cicd_audit_cand_i1": (cicd_audit_cand_i1, [
        "audit_gitlab_ci_permissions", "audit_gitlab_ci_secrets", "audit_azure_devops_pipelines", "audit_jenkins_pipelines", "audit_circleci_configs", "audit_bitbucket_pipelines",
        "audit_drone_configs", "audit_buildkite_pipelines", "audit_tekton_pipelines", "audit_flux_kustomizations", "audit_argocd_projects", "audit_helm_chart_signatures",
        ]),
        "cloud_native_audit_cand_i1": (cloud_native_audit_cand_i1, [
        "audit_network_policy_egress", "audit_service_mesh_mtls", "audit_istio_sidecars", "audit_cilium_policies", "audit_calico_policies", "audit_falco_rules",
        "audit_trivy_image_reports", "audit_grype_image_reports", "audit_cosign_verification", "audit_image_provenance",
        ]),
        "cloud_posture_cand_i1": (cloud_posture_cand_i1, [
        "audit_ebs_encryption", "audit_rds_public_access", "audit_rds_encryption", "audit_lambda_env_secrets", "audit_lambda_public_urls", "audit_api_gateway_auth",
        "audit_waf_rule_coverage", "audit_organizations_scp", "audit_cloudtrail_gaps", "audit_guardduty_export_findings", "audit_vpc_endpoints", "audit_route53_public_zones",
        "audit_acm_cert_expiry", "audit_secrets_manager_rotation", "audit_ssm_patch_compliance", "audit_ecr_image_scan", "audit_ecs_task_privilege", "audit_backup_vault_coverage",
        "audit_sns_sqs_encryption", "audit_dynamodb_pitr", "audit_efs_encryption", "audit_elasticache_auth", "audit_redshift_public", "audit_emr_public",
        "audit_kinesis_encryption", "audit_msk_public", "audit_opensearch_access", "audit_sagemaker_notebooks", "audit_codebuild_privilege", "audit_eventbridge_rules",
        "audit_cognito_user_pools", "audit_appsync_api_keys", "audit_transfer_servers", "audit_direct_connect_routes", "audit_transit_gateway_routes", "audit_shield_protection",
        "audit_workspaces_encryption", "audit_fsx_encryption", "audit_glue_connections", "audit_step_functions_logging", "audit_azure_key_vault_access", "audit_azure_storage_public",
        "audit_azure_sql_firewall", "audit_azure_aks_rbac", "audit_azure_functions_auth", "audit_azure_cosmos_keys", "audit_azure_defender_coverage", "audit_azure_monitor_alerts",
        "audit_azure_app_service_tls", "audit_azure_vnet_peering", "audit_gcp_cloud_run_public", "audit_gcp_gke_shielded", "audit_gcp_bigquery_public", "audit_gcp_pubsub_encryption",
        "audit_gcp_cloud_functions_ingress", "audit_gcp_artifact_registry_scan", "audit_gcp_vpc_sc_perimeters", "audit_gcp_kms_rotation", "audit_gcp_compute_external_ip", "audit_gcp_sql_public_ip",
        "audit_oci_object_storage_public", "audit_oci_compute_public_ip", "audit_oci_vcn_security_lists", "audit_oci_iam_password_policy", "audit_oci_audit_retention",
        ]),
        "code_iac_audit_cand_i1": (code_iac_audit_cand_i1, [
        "import_checkov_results", "import_tfsec_results", "import_terrascan_results", "import_kics_results", "import_trivy_config_results", "import_sentinel_results",
        "import_trivy_fs_results", "import_snyk_results", "import_dependabot_alerts", "import_renovate_reports", "import_osv_results", "import_sonarqube_issues",
        "import_github_secret_scanning", "import_pylint_results", "import_ruff_results", "import_mypy_results", "import_clippy_results", "import_golangci_results",
        "import_rubocop_results", "import_brakeman_results", "import_spotbugs_results", "import_pmd_results", "import_detekt_results", "import_phpstan_results",
        "import_psalm_results", "import_swiftlint_results", "import_coverity_results", "import_fortify_results", "import_veracode_results", "import_checkmarx_results",
        "detect_dependency_confusion", "detect_typosquat_packages", "audit_git_history_secrets", "import_gitleaks_results", "import_trufflehog_results", "import_detect_secrets_results",
        ]),
        "iac_code_audit_cand_i1": (iac_code_audit_cand_i1, [
        "audit_terraform_state", "audit_terraform_lock", "audit_bicep_templates", "audit_arm_templates", "audit_crossplane_compositions", "audit_opentofu_state",
        "audit_packer_templates", "audit_vagrantfiles", "audit_chef_cookbooks", "audit_puppet_manifests", "audit_salt_states", "audit_helm_values",
        "import_gitguardian_results", "audit_aws_keys_in_repo", "audit_private_keys_in_repo", "audit_jwt_tokens_in_repo", "audit_slack_tokens_in_repo", "audit_github_tokens_in_repo",
        "audit_database_urls_in_repo", "audit_password_hashes_in_repo", "audit_env_files", "audit_kubernetes_secret_manifests", "audit_vault_exports", "audit_keepass_exports",
        "audit_bitwarden_exports", "audit_secret_age", "audit_secret_scope", "audit_secret_entropy", "audit_base64_secrets", "audit_docker_secrets",
        "audit_terraform_variables", "audit_ansible_vault_usage",
        ]),
        "industrial_net_cand_i1": (industrial_net_cand_i1, [
        "audit_plc_firmware_versions", "audit_plc_program_changes", "audit_scada_historian_exports", "audit_purdue_model_segmentation", "audit_ics_asset_inventory", "audit_ics_remote_access",
        "audit_ics_backup_coverage", "audit_data_diode_rules", "audit_ics_firewall_rules", "audit_hmi_exports",
        ]),
        "industrial_protocols_cand_i1": (industrial_protocols_cand_i1, [
        "parse_mms", "parse_iec61850_goose", "parse_iec61850_sv", "parse_iec60870_104", "parse_ethercat", "parse_powerlink",
        "parse_cc_link_ie", "parse_profinet_io", "parse_s7comm_plus", "parse_modbus_rtu", "parse_modbus_ascii", "parse_mqtt",
        "parse_coap", "parse_can_bus", "parse_j1939", "parse_canopen", "parse_hart", "parse_foundation_fieldbus",
        "parse_wirelesshart", "parse_iec62351",
        ]),
        "k8s_audit_cand_i1": (k8s_audit_cand_i1, [
        "audit_pod_disruption_budgets", "audit_resource_quotas", "audit_limit_ranges", "audit_priority_classes", "audit_hpa_configuration", "audit_ingress_annotations",
        "audit_cert_manager_issuers", "audit_external_dns_records", "audit_sealed_secrets", "audit_image_pull_secrets", "audit_node_affinity", "audit_taints_tolerations",
        "audit_runtime_classes", "audit_csi_drivers", "audit_storage_classes", "audit_persistent_volumes", "audit_cronjob_history", "audit_daemonset_resources",
        "audit_statefulset_storage", "audit_replicaset_images", "audit_configmap_secrets", "audit_env_from_sources", "audit_startup_probes", "audit_termination_grace",
        "audit_image_pull_policy", "audit_dns_policy", "audit_host_aliases", "audit_sysctls", "audit_topology_spread", "audit_pod_anti_affinity",
        ]),
        "multi_cloud_audit": (multi_cloud_audit, [
        "compare_cross_cloud_inventories", "map_cloud_resource_ownership", "detect_cloud_drift", "audit_cloud_cost_anomalies", "audit_cloud_tag_policy",
        ]),
        "sbom_cand_i1": (sbom_cand_i1, [
        "verify_sbom_signatures", "audit_sbom_completeness", "audit_cyclonedx_bom_refs", "audit_spdx_relationships", "audit_swid_tags", "audit_purl_validity",
        "audit_cpe_identifiers",
        ]),
        "supply_chain_cand_i1": (supply_chain_cand_i1, [
        "audit_kev_correlation", "audit_epss_scores", "audit_reachability", "audit_license_compatibility", "audit_npm_audit_results", "audit_pip_audit_results",
        "audit_cargo_deny_results", "audit_go_vulncheck_results", "audit_yarn_audit_results", "audit_bundler_audit_results", "audit_composer_audit_results", "audit_maven_dependency_results",
        "audit_gradle_dependency_results", "audit_nuget_audit_results", "audit_pnpm_audit_results", "audit_sbt_dependency_results", "audit_package_provenance", "audit_registry_signatures",
        "audit_lockfile_integrity", "audit_transitive_vulnerabilities", "audit_end_of_life_components", "audit_duplicate_components", "audit_sbom_diff_trends",
        ]),
    },
    "J": {
        "acquisition_cand_j1": (acquisition_cand_j1, [
        "plan_acquisition", "estimate_acquisition_size", "acquire_logical_files", "acquire_network_capture", "verify_acquisition_hash", "split_acquisition_image",
        "reassemble_acquisition_image", "record_acquisition_consent",
        ]),
        "acquisition_ops_cand_j1": (acquisition_ops_cand_j1, [
        "log_acquisition_tool_version", "create_acquisition_receipt", "verify_acquisition_receipt",
        ]),
        "acquisition_workflow_cand_j1": (acquisition_workflow_cand_j1, [
        "audit_acquisition_workflow",
        ]),
        "ai_agent_cand_j1": (ai_agent_cand_j1, [
        "plan_multi_step_investigation", "execute_agent_step_with_retry", "checkpoint_agent_session", "restore_agent_checkpoint", "list_agent_sessions", "pause_agent_session",
        "set_agent_step_limit", "summarize_agent_reasoning", "detect_agent_loop",
        ]),
        "ai_security_cand_j1": (ai_security_cand_j1, [
        "enforce_assistant_offline_mode", "redact_prompt_before_send", "audit_assistant_tool_call",
        ]),
        "anonymization": (anonymization, [
        "anonymize_dataset", "apply_k_anonymity", "apply_l_diversity", "generalize_quasi_identifiers", "suppress_rare_values", "assess_reidentification_risk",
        "generate_synthetic_sample", "pseudonymize_with_salt", "rotate_pseudonym_salt", "audit_pseudonym_mapping",
        ]),
        "assistant_cand_j1": (assistant_cand_j1, [
        "summarize_case_for_operator", "summarize_document", "explain_entity_relationship", "explain_query_results", "suggest_next_investigative_step", "generate_investigative_hypotheses",
        "rank_hypotheses_by_evidence", "draft_search_queries", "translate_operator_question", "answer_with_citations", "verify_answer_citations", "flag_unsupported_claim",
        "request_operator_clarification", "set_assistant_tone", "set_assistant_verbosity", "limit_assistant_token_budget", "track_assistant_token_usage", "require_confirmation_for_write",
        "preview_assistant_action", "undo_assistant_action",
        ]),
        "assistant_memory": (assistant_memory, [
        "remember_operator_preference", "recall_relevant_case_context", "forget_case_context", "summarize_conversation", "export_conversation_log",
        ]),
        "assistant_prompts": (assistant_prompts, [
        "create_prompt_template", "list_prompt_templates", "share_prompt_template", "evaluate_prompt_template", "suggest_prompt_improvement",
        ]),
        "assistant_tools": (assistant_tools, [
        "extract_entities_from_text", "extract_timeline_from_text", "classify_document_topic", "detect_language_of_text", "transcribe_audio_summary",
        ]),
        "automation": (automation, [
        "watch_directory_for_ingest", "auto_tag_on_import", "auto_classify_on_import", "generate_daily_digest", "cleanup_stale_automation_runs",
        ]),
        "bagit_cand_j1": (bagit_cand_j1, [
        "create_bagit_package", "validate_bagit_package", "add_bagit_tagfile", "fetch_bagit_remote_file",
        ]),
        "boards_cand_j1": (boards_cand_j1, [
        "create_kanban_board", "move_card_between_columns", "add_card_checklist", "set_card_due_date", "filter_board_by_tag",
        ]),
        "breach_register": (breach_register, [
        "register_data_breach", "assess_breach_severity", "draft_breach_notification", "track_breach_notification_deadline",
        ]),
        "briefing": (briefing, [
        "create_briefing_note", "schedule_briefing_delivery", "generate_daily_briefing", "generate_weekly_summary", "create_situation_report", "create_intelligence_estimate",
        ]),
        "chain_of_custody": (chain_of_custody, [
        "create_chain_of_custody_record", "log_custody_event", "generate_custody_report", "export_custody_chain_json", "validate_custody_chain", "detect_custody_gap",
        "timestamp_custody_event", "witness_custody_event",
        ]),
        "consent_registry": (consent_registry, [
        "record_consent", "withdraw_consent", "check_consent_status", "renew_consent_reminder", "log_consent_evidence", "list_consent_history",
        ]),
        "custody_cand_j1": (custody_cand_j1, [
        "seal_evidence_container", "verify_evidence_seal", "break_evidence_seal", "store_evidence_offline", "retrieve_evidence_from_storage", "schedule_evidence_disposal",
        "dispose_evidence_securely", "create_legal_hold_order", "list_items_under_legal_hold",
        ]),
        "custody_transfer": (custody_transfer, [
        "transfer_custody", "accept_custody_transfer", "reject_custody_transfer",
        ]),
        "dashboards": (dashboards, [
        "create_dashboard", "add_dashboard_widget", "remove_dashboard_widget", "arrange_dashboard_layout", "clone_dashboard", "export_dashboard_config",
        "import_dashboard_config", "create_watchlist_panel", "add_watchlist_entry", "highlight_new_activity",
        ]),
        "data_governance_cand_j1": (data_governance_cand_j1, [
        "enforce_data_minimization", "suggest_minimization", "flag_sensitive_personal_data", "require_sensitive_data_justification",
        ]),
        "deletion_audit_cand_j1": (deletion_audit_cand_j1, [
        "purge_expired_personal_data",
        ]),
        "dossier_builder": (dossier_builder, [
        "create_dossier_outline", "add_dossier_section", "reorder_dossier_sections", "attach_evidence_to_dossier", "cite_source_in_dossier", "build_source_bibliography",
        "export_dossier_as_package", "import_dossier_package", "merge_dossiers", "archive_completed_dossier",
        ]),
        "dsar": (dsar, [
        "open_data_subject_request", "triage_data_subject_request", "fulfill_access_request", "fulfill_portability_request", "fulfill_erasure_request", "fulfill_rectification_request",
        "track_dsar_deadline", "verify_requester_identity",
        ]),
        "evidence_cand_j1": (evidence_cand_j1, [
        "photograph_evidence_item", "label_evidence_item", "link_evidence_to_case", "unlink_evidence_from_case", "clone_evidence_for_analysis", "verify_working_copy",
        ]),
        "forensic_acquisition_cand_j1": (forensic_acquisition_cand_j1, [
        "check_write_blocker", "image_disk_to_file", "image_memory_to_file",
        ]),
        "lgpd_records": (lgpd_records, [
        "register_processing_activity", "map_data_flows", "assign_legal_basis", "validate_legal_basis_coverage", "set_retention_schedule", "review_retention_schedule",
        "apply_legal_hold", "release_legal_hold", "register_transfer_abroad", "validate_transfer_mechanism", "register_minor_data_handling", "appoint_dpo_contact",
        "generate_lgpd_compliance_report",
        ]),
        "llm_cand_j1": (llm_cand_j1, [
        "compare_model_providers", "test_model_connection", "rotate_model_api_key",
        ]),
        "operator_workbench_cand_j1": (operator_workbench_cand_j1, [
        "create_note_pin", "link_notes_together", "search_notes_fulltext",
        ]),
        "orchestration": (orchestration, [
        "create_event_trigger", "list_event_triggers", "define_workflow_dag", "execute_workflow_step", "skip_workflow_step", "retry_workflow_step",
        "visualize_workflow_graph", "export_workflow_definition", "import_workflow_definition", "require_approval_gate", "approve_workflow_step", "reject_workflow_step",
        "notify_operator_on_event", "throttle_automation_actions", "audit_automation_run", "rollback_automation_effects",
        ]),
        "playbooks": (playbooks, [
        "create_investigation_playbook", "run_playbook", "pause_playbook", "resume_playbook", "abort_playbook", "clone_playbook",
        "validate_playbook",
        ]),
        "plugin_api": (plugin_api, [
        "declare_plugin_capability", "declare_plugin_permission", "request_plugin_permission", "revoke_plugin_permission", "audit_plugin_permission_use", "document_plugin_api",
        "deprecate_plugin_api",
        ]),
        "plugin_hooks": (plugin_hooks, [
        "register_plugin_hook", "unregister_plugin_hook", "list_plugin_hooks", "dispatch_plugin_event",
        ]),
        "plugin_registry": (plugin_registry, [
        "create_plugin_manifest_v2", "validate_plugin_manifest_v2", "sign_plugin_package", "verify_plugin_signature", "install_plugin_from_file", "uninstall_plugin",
        "update_plugin_from_file", "rollback_plugin_version", "list_installed_plugins", "scan_plugin_dependencies", "check_plugin_license", "rate_plugin",
        "create_local_plugin_catalog", "search_local_plugin_catalog", "bundle_plugin_with_case", "test_plugin_compatibility", "compare_plugin_versions", "generate_plugin_sbom",
        ]),
        "plugin_runner_cand_j1": (plugin_runner_cand_j1, [
        "capture_plugin_output", "stream_plugin_logs", "set_plugin_timeout", "retry_plugin_execution",
        ]),
        "plugin_sandbox": (plugin_sandbox, [
        "enable_plugin_sandbox", "set_plugin_resource_limits", "monitor_plugin_resources", "kill_plugin_process", "quarantine_plugin", "release_plugin_from_quarantine",
        "sandbox_plugin_filesystem", "limit_plugin_network_access",
        ]),
        "plugins_cand_j1": (plugins_cand_j1, [
        "create_plugin_transform", "test_plugin_transform", "publish_plugin_transform", "version_plugin_transform", "create_plugin_ui_panel", "register_plugin_command",
        "list_plugin_commands", "audit_plugin_execution", "export_plugin_audit_log",
        ]),
        "preservation_cand_j1": (preservation_cand_j1, [
        "create_preservation_copy", "schedule_integrity_check", "run_integrity_check", "repair_corrupted_copy", "migrate_storage_format",
        ]),
        "privacy_impact": (privacy_impact, [
        "create_privacy_impact_assessment", "score_privacy_risk", "recommend_privacy_controls", "review_privacy_impact",
        ]),
        "report_templates": (report_templates, [
        "create_report_template", "clone_report_template", "validate_report_template", "apply_report_template", "create_report_cover_page", "add_table_of_contents",
        "add_figure_caption", "add_table_caption",
        ]),
        "reporting_cand_j1": (reporting_cand_j1, [
        "generate_executive_summary", "generate_chronology_section", "generate_findings_section", "generate_recommendations_section", "generate_methodology_section", "generate_appendix_section",
        "render_report_html", "render_report_markdown", "render_report_pdf", "render_report_docx", "render_report_odt", "export_report_bundle",
        "watermark_report_copy", "create_redacted_report", "compare_report_versions", "version_report", "submit_report_for_review", "approve_report",
        "reject_report_with_comments", "track_report_review_status", "add_confidence_statement", "add_caveat_to_report", "sign_report_digitally", "verify_report_signature",
        "distribute_report_securely", "revoke_report_distribution",
        ]),
        "rules_engine": (rules_engine, [
        "create_automation_rule", "evaluate_automation_rule", "list_automation_rules", "enable_automation_rule", "disable_automation_rule", "test_automation_rule",
        "version_automation_rule",
        ]),
        "scheduler": (scheduler, [
        "schedule_recurring_job", "schedule_one_time_job", "cancel_scheduled_job", "list_scheduled_jobs", "run_job_now",
        ]),
        "task_queue": (task_queue, [
        "retry_failed_job", "enqueue_task", "dequeue_task", "list_task_queue", "cancel_queued_task", "set_task_timeout",
        "record_task_result", "chain_tasks_conditionally", "fan_out_tasks", "aggregate_parallel_results",
        ]),
        "visualizations": (visualizations, [
        "render_entity_graph_svg", "render_timeline_chart", "render_heatmap", "render_bar_chart", "render_pie_chart", "render_sparkline",
        "render_choropleth", "render_network_topology", "render_histogram", "render_scatter_plot", "render_gantt_chart", "render_sankey_diagram",
        "render_tree_map", "create_annotation_layer", "drill_down_from_chart",
        ]),
        "workspace_cand_j1": (workspace_cand_j1, [
        "create_saved_view", "apply_saved_view", "share_saved_view", "toggle_dark_light_theme", "set_density_preference", "register_keyboard_shortcut",
        "list_keyboard_shortcuts", "create_quick_filter", "build_faceted_search", "preview_file_inline", "compare_items_side_by_side", "export_view_as_csv",
        "export_view_as_json", "print_friendly_view", "collapse_expand_section", "set_workspace_language", "create_custom_column",
        ]),
    },
}


def list_all() -> list[tuple[str, str, str]]:
    """Devolve (grupo, módulo, função) de todas as funções do catálogo."""
    out: list[tuple[str, str, str]] = []
    for grupo in sorted(GROUPS):
        for modulo in sorted(GROUPS[grupo]):
            _, funcs = GROUPS[grupo][modulo]
            for func in funcs:
                out.append((grupo, modulo, func))
    return out


def get_function(name: str) -> Callable[..., Any] | None:
    """Devolve a função pública ``name`` do catálogo, ou None se não existir."""
    for grupo in GROUPS:
        for modulo, (mod, funcs) in GROUPS[grupo].items():
            if name in funcs:
                return getattr(mod, name)
    return None
