"""Catálogo das funções novas de OSINT (expansão 2026-12-06).

Ponto único de entrada para as 152 funções novas dos 15 módulos
``osint_*``. Não faz rede e não registra conectores: só expõe as funções
para o fan-out do ``intel.py``, a investigação OSINT e a interface usarem
quando quiserem. Ver o catálogo completo em
``workspace/garbeige-funcoes/osint-novas-funcoes.md``.

Limitação LGPD: as funções aqui listadas só consultam fontes públicas ou
dados fornecidos pelo operador; nada de doxxing nem dado restrito.
"""

from __future__ import annotations

from typing import Any, Callable

from . import osint_breaches
from . import osint_certs
from . import osint_code
from . import osint_corporate
from . import osint_crypto
from . import osint_dns
from . import osint_documents
from . import osint_email
from . import osint_graph
from . import osint_media
from . import osint_network
from . import osint_phone
from . import osint_social
from . import osint_subdomains
from . import osint_username

__all__ = ["GROUPS", "NEW_OSINT_FUNCTIONS", "list_new_functions", "get_function"]

# grupo -> (módulo, [nomes das funções públicas, na ordem do catálogo])
GROUPS: dict[str, tuple[Any, list[str]]] = {
    "username": (osint_username, [
        "profile_url", "check_profile_exists", "username_entropy",
        "homoglyph_variants", "username_pattern_classify", "avatar_urls",
        "github_user_public", "gitlab_user_public", "reddit_user_public",
        "stackoverflow_user_search", "keybase_user_public",
    ]),
    "email": (osint_email, [
        "parse_email_address", "email_mx_records", "email_domain_age",
        "email_pattern_candidates", "email_disposable_check",
        "pwned_password_range", "password_hash_identify",
        "email_header_timeline", "email_username_derivation",
        "gravatar_profile",
    ]),
    "phone": (osint_phone, [
        "normalize_e164", "phone_country_info", "phone_type_classify",
        "phone_carrier_prefix", "phone_link_builders",
        "phone_format_national", "phone_valid_possible",
    ]),
    "dns": (osint_dns, [
        "parse_soa", "dnssec_chain_status", "cname_chain", "txt_classify",
        "dns_wildcard_detect", "ns_glue_analysis", "domain_age_from_rdap",
        "registrar_profile", "ipv6_analysis", "dns_history_wayback",
        "zone_apex_checks",
    ]),
    "network": (osint_network, [
        "cidr_contains", "cidr_split", "cidr_summarize", "bgp_prefix_info",
        "bgp_visibility", "asn_neighbours", "load_cloud_ranges",
        "cloud_range_match", "ip_geolocation_consensus",
        "datacenter_asn_check", "reverse_dns_bulk", "ip_reputation_local",
        "ipv6_expand_compress",
    ]),
    "certs": (osint_certs, [
        "san_subdomains", "cert_chain_build", "spki_hash",
        "cert_expiry_report", "weak_key_check", "ct_log_list",
        "crtsh_subdomains", "cert_transparency_timeline",
    ]),
    "subdomains": (osint_subdomains, [
        "subdomain_permutations", "subdomain_resolve_batch",
        "subdomain_takeover_signatures", "subdomain_takeover_check",
        "subdomain_from_wayback", "subdomain_wordlist_default",
        "subdomain_dedupe_normalize", "subdomain_vhost_check",
    ]),
    "breaches": (osint_breaches, [
        "password_breach_count", "breach_corpus_parse", "breach_corpus_stats",
        "paste_url_builders", "stealer_log_indicators", "combo_list_dedupe",
        "breach_email_check_local", "breach_timeline",
        "credential_pair_validate",
    ]),
    "social": (osint_social, [
        "social_rss_discovery", "oembed_fetch", "youtube_channel_public",
        "github_user_repos", "github_user_events", "gitlab_projects_public",
        "reddit_posts_public", "hackernews_user_public",
        "stackoverflow_answers", "devto_user_public",
        "social_handle_normalize",
    ]),
    "media": (osint_media, [
        "png_decode_pixels", "image_average_hash", "image_difference_hash",
        "hamming_distance", "jpeg_markers", "png_chunks", "webp_parse",
        "gif_metadata", "reverse_image_urls", "mp4_boxes", "geohash_encode",
        "geohash_decode", "dms_to_decimal", "plus_code_encode",
        "solar_azimuth", "osm_tile_url",
    ]),
    "documents": (osint_documents, [
        "pdf_info_parse", "pdf_embedded_files", "ooxml_core_properties",
        "ooxml_app_properties", "odf_meta_parse", "document_author_timeline",
        "document_url_extract", "metadata_compare", "document_language_guess",
    ]),
    "code": (osint_code, [
        "github_repo_public", "github_repo_commits", "github_code_search_url",
        "gitlab_project_public", "secret_patterns_scan",
        "dependency_files_parse", "git_exposed_check", "gist_user_public",
        "repo_contributors_public", "commit_author_analysis",
    ]),
    "crypto": (osint_crypto, [
        "btc_address_valid", "eth_address_valid", "ltc_doge_address_valid",
        "btc_address_info", "btc_tx_info", "btc_address_txs",
        "eth_address_info", "tx_graph_build", "crypto_address_classify",
        "xmr_address_valid",
    ]),
    "corporate": (osint_corporate, [
        "receitaws_company", "company_name_variants", "ofac_sdn_parse",
        "eu_sanctions_parse", "un_sanctions_parse", "sanctions_match",
        "inpi_trademark_search_url", "cnpj_partners",
        "company_social_presence",
    ]),
    "graph": (osint_graph, [
        "entity_link_candidates", "corroboration_score", "agreement_matrix",
        "timeline_merge", "pivot_chain", "fuzzy_duplicate_detect",
        "indicator_confidence", "graph_degree_centrality",
        "graph_shortest_path", "graph_communities_hint",
    ]),
}


def _build() -> dict[str, Callable[..., Any]]:
    """Monta o índice nome -> função a partir de GROUPS."""
    index: dict[str, Callable[..., Any]] = {}
    for group, (module, names) in GROUPS.items():
        for name in names:
            func = getattr(module, name)
            if name in index:
                raise ValueError(f"função duplicada no catálogo: {name}")
            index[name] = func
    return index


#: Nome da função -> função (152 entradas).
NEW_OSINT_FUNCTIONS: dict[str, Callable[..., Any]] = _build()


def list_new_functions() -> list[dict[str, str]]:
    """Lista as funções novas como ``{name, group, module}``."""
    out: list[dict[str, str]] = []
    for group, (module, names) in GROUPS.items():
        for name in names:
            out.append({"name": name, "group": group, "module": module.__name__})
    return out


def get_function(name: str) -> Callable[..., Any] | None:
    """Devolve a função nova pelo nome, ou ``None`` se não existir."""
    return NEW_OSINT_FUNCTIONS.get(name)
