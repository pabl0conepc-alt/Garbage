# CTI bundle domain closure (ETAPA 004 / P10)

This document closes the 33 open capabilities of the **STIX/TAXII (11)**,
**MISP (12)** and **OpenCTI (10)** families in
`docs/implementation/FEATURE_STATUS.json` (backlog tracking; kept on branch `feat/backlog-orchestration`, not in `main`). It records each moved row with the
exact offline function and test that backs it, and keeps the three CTI rows
that were already `existing` with their original citations untouched. The CTI
work packages are T001–T009; this document is the T010 bookkeeping package.

## Scope and non-goals

The domain is a **pure, offline reader of analyst-supplied CTI exports**: STIX
2.1 bundles, TAXII collection dumps (JSON), MISP event exports and OpenCTI
GraphQL/STIX exports. `cti_bundle_model.coerce_bundle` accepts a shared
`CtiBundle`, a mapping, JSON text/bytes or a read-only filesystem path; the
verbs then inventory, classify, index, compare, detect changes, correlate,
validate, verify declared digests, explain, export, report and track those
supplied records. Everything is deterministic, bounded and standard-library
only, with `issues` carrying stable reason codes for malformed content.

There is deliberately **no network access**, no TAXII pull or live feed, no
PyMISP or other external CTI client, no subprocess, no scheduler and no
execution of supplied bytes. People, usernames and profile fields are not
read or emitted; correlation follows only declared CTI object edges and never
infers an identity or causality from a shared value. Digest comparison is
**tamper evidence only** — not a signature, trusted timestamp, proof of
origin or a trust anchor. There is no SQL, database or schema change and no
write to a supplied source.

The API routes under `/api/cti-bundle/*` and the `web/views-cti-bundle.js`
screen are additive and read-only; they expose the same offline functions and
are gated on the CTI module. They do not change the offline semantics above.

## Capability closure matrix

Function paths are `garbage_intel/`-relative; test paths are repository-relative.
Every function and test named below was checked in this repository. The reader
column names the format-specific reader from `cti_bundle_reader.py` that maps
the supplied export into the shared model; every row is additionally covered
by a reader test, cited in the status JSON.


| Category | Capability | Before | Function | Reader | Tests |
| --- | --- | --- | --- | --- | --- |
| MISP | MISP — acompanhar eventos e taxonomias | partial | `cti_bundle_reporting.py` `track_cti` | `read_misp_export` | `test_cti_bundle_reporting.py` `test_without_hooks_detects_added_removed_and_changed`, `test_no_scheduler_or_timestamps` |
| MISP | MISP — classificar eventos e taxonomias | partial | `cti_bundle_inventory.py` `classify_cti` | `read_misp_export` | `test_cti_bundle_inventory.py` `test_misp_types_and_attribute_type_code`, `test_order_independent_classification` |
| MISP | MISP — comparar eventos e taxonomias | partial | `cti_bundle_compare.py` `compare_cti_bundles` | `read_misp_export` | `test_cti_bundle_compare.py` `test_reports_added_removed_and_changed_by_declared_stix_id`, `test_collections_are_compared_by_stable_id` |
| MISP | MISP — correlacionar eventos e taxonomias | partial | `cti_bundle_compare.py` `correlate_cti_records` | `read_misp_export` | `test_cti_bundle_compare.py` `test_misp_event_links_to_attributes_objects_and_related_events`, `test_people_are_never_linked_or_emitted` |
| MISP | MISP — detectar alterações eventos e taxonomias | partial | `cti_bundle_compare.py` `detect_cti_changes` | `read_misp_export` | `test_cti_bundle_compare.py` `test_flat_before_after_verdicts_with_reason_codes`, `test_no_guessed_identity_across_different_ids` |
| MISP | MISP — explicar eventos e taxonomias | partial | `cti_bundle_reporting.py` `explain_cti` | `read_misp_export` | `test_cti_bundle_reporting.py` `test_statements_carry_reason_codes_and_provenance`, `test_no_causal_language` |
| MISP | MISP — exportar eventos e taxonomias | partial | `cti_bundle_reporting.py` `export_cti` | `read_misp_export` | `test_cti_bundle_reporting.py` `test_all_formats_supported`, `test_people_fields_omitted_in_every_format` |
| MISP | MISP — gerar relatório eventos e taxonomias | partial | `cti_bundle_reporting.py` `cti_report_sections` | `read_misp_export` | `test_cti_bundle_reporting.py` `test_sections_are_validated_and_ordered`, `test_method_statement_is_generated_from_supplied_data` |
| MISP | MISP — indexar eventos e taxonomias | needs_research | `cti_bundle_inventory.py` `index_cti` | `read_misp_export` | `test_cti_bundle_inventory.py` `test_index_document_is_serializable_and_bounded`, `test_query_by_id_type_family_and_field` |
| MISP | MISP — inventariar eventos e taxonomias | needs_research | `cti_bundle_inventory.py` `inventory_cti` | `read_misp_export` | `test_cti_bundle_inventory.py` `test_order_does_not_change_catalogue_or_json`, `test_reader_provenance_is_kept_per_field` |
| MISP | MISP — validar eventos e taxonomias | partial | `cti_bundle_integrity.py` `validate_cti` | `read_misp_export` | `test_cti_bundle_integrity.py` `test_valid_bundle_has_no_issues`, `test_missing_required_field_is_per_record_and_stable` |
| MISP | MISP — verificar integridade eventos e taxonomias | needs_research | `cti_bundle_integrity.py` `verify_cti_integrity` | `read_misp_export` | `test_cti_bundle_integrity.py` `test_identical_bundle_verifies`, `test_edit_sets_first_mismatch` |
| OpenCTI | OpenCTI — acompanhar objetos STIX | partial | `cti_bundle_reporting.py` `track_cti` | `read_opencti_export` | `test_cti_bundle_reporting.py` `test_without_hooks_detects_added_removed_and_changed`, `test_no_scheduler_or_timestamps` |
| OpenCTI | OpenCTI — classificar objetos STIX | partial | `cti_bundle_inventory.py` `classify_cti` | `read_opencti_export` | `test_cti_bundle_inventory.py` `test_opencti_extension_is_classified_as_opencti`, `test_order_independent_classification` |
| OpenCTI | OpenCTI — comparar objetos STIX | planned | `cti_bundle_compare.py` `compare_cti_bundles` | `read_opencti_export` | `test_cti_bundle_compare.py` `test_reports_added_removed_and_changed_by_declared_stix_id`, `test_collections_are_compared_by_stable_id` |
| OpenCTI | OpenCTI — correlacionar objetos STIX | partial | `cti_bundle_compare.py` `correlate_cti_records` | `read_opencti_export` | `test_cti_bundle_compare.py` `test_opencti_entity_links_use_declared_ids`, `test_people_are_never_linked_or_emitted` |
| OpenCTI | OpenCTI — detectar alterações objetos STIX | partial | `cti_bundle_compare.py` `detect_cti_changes` | `read_opencti_export` | `test_cti_bundle_compare.py` `test_flat_before_after_verdicts_with_reason_codes`, `test_no_guessed_identity_across_different_ids` |
| OpenCTI | OpenCTI — explicar objetos STIX | planned | `cti_bundle_reporting.py` `explain_cti` | `read_opencti_export` | `test_cti_bundle_reporting.py` `test_statements_carry_reason_codes_and_provenance`, `test_no_causal_language` |
| OpenCTI | OpenCTI — indexar objetos STIX | partial | `cti_bundle_inventory.py` `index_cti` | `read_opencti_export` | `test_cti_bundle_inventory.py` `test_index_document_is_serializable_and_bounded`, `test_query_by_id_type_family_and_field` |
| OpenCTI | OpenCTI — inventariar objetos STIX | partial | `cti_bundle_inventory.py` `inventory_cti` | `read_opencti_export` | `test_cti_bundle_inventory.py` `test_order_does_not_change_catalogue_or_json`, `test_reader_provenance_is_kept_per_field` |
| OpenCTI | OpenCTI — validar objetos STIX | partial | `cti_bundle_integrity.py` `validate_cti` | `read_opencti_export` | `test_cti_bundle_integrity.py` `test_valid_bundle_has_no_issues`, `test_missing_required_field_is_per_record_and_stable` |
| OpenCTI | OpenCTI — verificar integridade objetos STIX | partial | `cti_bundle_integrity.py` `verify_cti_integrity` | `read_opencti_export` | `test_cti_bundle_integrity.py` `test_identical_bundle_verifies`, `test_edit_sets_first_mismatch` |
| STIX/TAXII | STIX/TAXII — acompanhar bundles e collections | partial | `cti_bundle_reporting.py` `track_cti` | `read_stix_bundle` | `test_cti_bundle_reporting.py` `test_without_hooks_detects_added_removed_and_changed`, `test_no_scheduler_or_timestamps` |
| STIX/TAXII | STIX/TAXII — classificar bundles e collections | partial | `cti_bundle_inventory.py` `classify_cti` | `read_stix_bundle` | `test_cti_bundle_inventory.py` `test_stix_types_deterministic_with_reason_codes`, `test_order_independent_classification` |
| STIX/TAXII | STIX/TAXII — comparar bundles e collections | planned | `cti_bundle_compare.py` `compare_cti_bundles` | `read_stix_bundle` | `test_cti_bundle_compare.py` `test_reports_added_removed_and_changed_by_declared_stix_id`, `test_collections_are_compared_by_stable_id` |
| STIX/TAXII | STIX/TAXII — correlacionar bundles e collections | partial | `cti_bundle_compare.py` `correlate_cti_records` | `read_stix_bundle` | `test_cti_bundle_compare.py` `test_stix_relationship_link_with_provenance`, `test_people_are_never_linked_or_emitted` |
| STIX/TAXII | STIX/TAXII — detectar alterações bundles e collections | partial | `cti_bundle_compare.py` `detect_cti_changes` | `read_stix_bundle` | `test_cti_bundle_compare.py` `test_flat_before_after_verdicts_with_reason_codes`, `test_no_guessed_identity_across_different_ids` |
| STIX/TAXII | STIX/TAXII — explicar bundles e collections | partial | `cti_bundle_reporting.py` `explain_cti` | `read_stix_bundle` | `test_cti_bundle_reporting.py` `test_statements_carry_reason_codes_and_provenance`, `test_no_causal_language` |
| STIX/TAXII | STIX/TAXII — exportar bundles e collections | partial | `cti_bundle_reporting.py` `export_cti` | `read_stix_bundle` | `test_cti_bundle_reporting.py` `test_all_formats_supported`, `test_people_fields_omitted_in_every_format` |
| STIX/TAXII | STIX/TAXII — gerar relatório bundles e collections | partial | `cti_bundle_reporting.py` `cti_report_sections` | `read_stix_bundle` | `test_cti_bundle_reporting.py` `test_sections_are_validated_and_ordered`, `test_method_statement_is_generated_from_supplied_data` |
| STIX/TAXII | STIX/TAXII — indexar bundles e collections | partial | `cti_bundle_inventory.py` `index_cti` | `read_stix_bundle` | `test_cti_bundle_inventory.py` `test_index_document_is_serializable_and_bounded`, `test_query_by_id_type_family_and_field` |
| STIX/TAXII | STIX/TAXII — validar bundles e collections | partial | `cti_bundle_integrity.py` `validate_cti` | `read_stix_bundle` | `test_cti_bundle_integrity.py` `test_valid_bundle_has_no_issues`, `test_missing_required_field_is_per_record_and_stable` |
| STIX/TAXII | STIX/TAXII — verificar integridade bundles e collections | partial | `cti_bundle_integrity.py` `verify_cti_integrity` | `read_stix_bundle` | `test_cti_bundle_integrity.py` `test_identical_bundle_verifies`, `test_edit_sets_first_mismatch` |

The three CTI rows that were already `existing` keep their original citations:
`STIX/TAXII — inventariar bundles e collections` (TAXII server/collection/object
listings and ATT&CK status counts),
`OpenCTI — exportar objetos STIX` (`build_stix` plus the OpenCTI push), and
`OpenCTI — gerar relatório objetos STIX` (STIX `report` SDO and OpenCTI report).

## Building blocks

| Module | Responsibility | Detail |
| --- | --- | --- |
| `cti_bundle_model.py` | `coerce_bundle()`, `canonical()`, `stable_id()`, `CtiBundle`, `Result`, shared limits | [CTI_BUNDLE_MODEL.md](CTI_BUNDLE_MODEL.md) |
| `cti_bundle_reader.py` | `read_stix_bundle()`, `read_misp_export()`, `read_opencti_export()`; bounded parse, per-field provenance | [CTI_BUNDLE_READER.md](CTI_BUNDLE_READER.md) |
| `cti_bundle_inventory.py` | `inventory_cti()`, `classify_cti()`, `index_cti()`; stable ids, dedup, serializable index | [CTI_BUNDLE_INVENTORY.md](CTI_BUNDLE_INVENTORY.md) |
| `cti_bundle_compare.py` | `compare_cti_bundles()`, `detect_cti_changes()`, `correlate_cti_records()`; no guessed identities | [CTI_BUNDLE_COMPARE.md](CTI_BUNDLE_COMPARE.md) |
| `cti_bundle_integrity.py` | `validate_cti()`, `verify_cti_integrity()`; reason codes, declared digests, `first_mismatch` | [CTI_BUNDLE_INTEGRITY.md](CTI_BUNDLE_INTEGRITY.md) |
| `cti_bundle_reporting.py` | `explain_cti()`, `export_cti()`, `cti_report_sections()`, `track_cti()` | [CTI_BUNDLE_REPORTING.md](CTI_BUNDLE_REPORTING.md) |
| `api.py` | Additive read-only `/api/cti-bundle/*` routes; `views-cti-bundle.js` static asset | [API_REFERENCE.md](API_REFERENCE.md) |

Data flows one way: supplied export → `cti_bundle_model` → `cti_bundle_reader`
→ `cti_bundle_inventory` → `cti_bundle_compare` / `cti_bundle_integrity` →
`cti_bundle_reporting`. No later stage writes back to an earlier one or to the
source.

## Bounds and failure behaviour

- Malformed *content* becomes an issue with a stable reason code; it is never
  executed and processing continues within bounds.
- Invalid argument types fail closed with `TypeError` or `ValueError`; unknown
  formats and sections raise `ValidationError`.
- Objects, bytes, nesting, rows and output entries are capped; overshoot is
  reported (`truncated`, counters) rather than hidden.
- Index state is written only at an explicitly supplied operator path; no SQL,
  no schema migration and no write to the source export.
- Outputs are deterministic, ordered by stable object id and detached from the
  input; inputs are copied and never mutated.
- No people fields are read or emitted; provenance stays per-field and is never
  fused into an inferred identity or a causal claim.

## Verification

```sh
python3 -m unittest tests.test_cti_bundle_model -v
python3 -m unittest tests.test_cti_bundle_reader -v
python3 -m unittest tests.test_cti_bundle_inventory -v
python3 -m unittest tests.test_cti_bundle_compare -v
python3 -m unittest tests.test_cti_bundle_integrity -v
python3 -m unittest tests.test_cti_bundle_reporting -v
python3 -m unittest tests.test_cti_bundle_api -v
python3 -m unittest tests.test_cti_bundle_integration -v
git diff --check
```

Fixtures are hand-crafted in memory or written under a temporary directory;
the integration suite includes a socket guard and no test opens a network
connection.

## Status bookkeeping

`docs/implementation/FEATURE_STATUS.json` marks all 33 open CTI capabilities
`existing` with the function and test citations above. The 3 previously
`existing` CTI rows keep their original evidence. The total stays at 732
capabilities (59,292 proposals); counts are `existing` 240, `partial` 321,
`planned` 131, `rejected` 0 and `needs_research` 40.
`docs/implementation/MASTER_ROADMAP.md` (backlog tracking; kept on branch `feat/backlog-orchestration`, not in `main`) records the same closure: the STIX/TAXII,
MISP and OpenCTI section headers now show 0 open capabilities and their
non-`existing` bullets were removed from the open queue.

## Test names per module

- `test_cti_bundle_compare.py`: `test_reports_added_removed_and_changed_by_declared_stix_id`, `test_reports_removed_object_with_before_fingerprint`, `test_content_identity_uses_exact_fingerprint`, `test_collections_are_compared_by_stable_id`, `test_identical_bundles_are_unchanged`, `test_declared_id_with_different_content_still_matches`, `test_key_order_and_repeated_runs_do_not_change_output`, `test_inputs_are_never_mutated`, `test_entry_cap_keeps_totals_complete`, `test_duplicate_declared_id_becomes_an_issue`, `test_invalid_argument_types_fail_closed`, `test_result_surface_and_no_guessed_identity_note`, `test_flat_before_after_verdicts_with_reason_codes`, `test_no_guessed_identity_across_different_ids`, `test_changed_verdicts_are_reported_before_unchanged`, `test_totals_use_full_data_when_output_is_capped`, `test_identical_snapshots_have_unchanged_verdicts`, `test_collection_records_get_collection_verdicts`, `test_invalid_options_fail_closed`, `test_stix_relationship_link_with_provenance`, `test_missing_stix_endpoint_is_reported_as_dangling`, `test_stix_sighting_and_object_refs_are_linked`, `test_misp_event_links_to_attributes_objects_and_related_events`, `test_opencti_entity_links_use_declared_ids`, `test_people_are_never_linked_or_emitted`, `test_person_source_records_do_not_emit_links`, `test_deterministic_order_and_no_mutation`, `test_max_links_cap_keeps_full_totals`, `test_invalid_options_and_sources_fail_closed`, `test_notes_state_no_causality_and_no_people`, `test_reader_result_is_accepted_by_all_three_verbs`, `test_reader_per_field_paths_survive_into_link_provenance`, `test_flattened_misp_reader_output_links_event_to_attribute`, `test_opencti_reader_entity_in_two_scopes_is_one_identity`
- `test_cti_bundle_integrity.py`: `test_valid_bundle_has_no_issues`, `test_missing_required_field_is_per_record_and_stable`, `test_invalid_timestamp_and_field_type`, `test_duplicate_id_reported`, `test_invalid_spec_version_reported`, `test_personal_field_reported`, `test_unknown_field_only_with_explicit_schema`, `test_malformed_record_never_raises`, `test_malformed_json_never_raises`, `test_cyclic_relationship_is_reported_without_raising`, `test_json_text_and_bytes_validate`, `test_read_only_filesystem_path_validates`, `test_input_is_never_mutated`, `test_wrong_argument_types_fail_closed`, `test_source_is_provenance_only`, `test_reason_codes_are_stable_and_exported`, `test_seal_has_head_chain_and_notes`, `test_head_stable_across_key_order`, `test_identical_bundle_verifies`, `test_edit_sets_first_mismatch`, `test_delete_and_add_are_reported`, `test_bare_digest_and_override`, `test_malformed_seal_declaration_never_raises`, `test_malformed_bundle_never_raises_on_verify`, `test_declared_digests_from_bundle_and_api_keywords`, `test_object_level_declared_digests_report_first_mismatch`, `test_verify_does_not_mutate_input`, `test_algorithm_argument_validation`
- `test_cti_bundle_inventory.py`: `test_order_does_not_change_catalogue_or_json`, `test_stable_ids_ignore_python_hash_seed`, `test_duplicate_declared_id_is_deduplicated_and_reported`, `test_identical_content_without_id_is_deduplicated`, `test_same_content_under_two_ids_is_reported`, `test_all_emitted_lists_are_sorted`, `test_reader_provenance_is_kept_per_field`, `test_reader_issues_and_notes_are_carried`, `test_positional_provenance_is_normalised`, `test_provenance_is_never_inferred_from_values`, `test_collections_get_collection_provenance`, `test_person_fields_and_objects_are_never_emitted`, `test_input_is_not_mutated`, `test_empty_bundle_is_valid`, `test_invalid_argument_types_raise`, `test_json_text_bytes_and_bundle_are_equivalent`, `test_oversized_source_raises_cti_limit_error`, `test_result_surface_has_contract_vocabulary`, `test_stix_types_deterministic_with_reason_codes`, `test_misp_types_and_attribute_type_code`, `test_opencti_extension_is_classified_as_opencti`, `test_unknown_object_uses_stable_unrecognised_code`, `test_order_independent_classification`, `test_classification_carries_no_people_and_claims_no_attribution`, `test_family_type_and_reason_counts`, `test_classify_accepts_inventory_report`, `test_all_emitted_reason_codes_are_declared`, `test_index_document_is_serializable_and_bounded`, `test_index_bytes_are_stable_across_input_order`, `test_query_by_id_type_family_and_field`, `test_query_by_value_and_reason_code`, `test_query_accepts_multiple_values_as_or`, `test_query_limit_and_no_match_notes`, `test_query_rejects_unknown_fields_and_bad_values`, `test_reindex_from_document_is_identical`, `test_query_accepts_serialized_document`, `test_write_read_index_and_path_escape`, `test_index_size_limit_raises`, `test_index_result_has_contract_shape`, `test_no_sql_no_db_import_and_no_schema_change`, `test_contract_primitives_are_re_exported`, `test_module_declares_documented_api`, `test_source_modules_declare_no_person_fields`
- `test_cti_bundle_reporting.py`: `test_statements_carry_reason_codes_and_provenance`, `test_no_causal_language`, `test_caller_causal_text_is_neutralised`, `test_no_people_or_raw_identifier_in_output`, `test_malformed_entries_become_issues_with_reason_codes`, `test_input_is_not_mutated`, `test_deterministic`, `test_statement_limit_is_bounded`, `test_validation_result_statement`, `test_upstream_leads_are_reported_with_reason_codes`, `test_all_formats_supported`, `test_format_aliases`, `test_json_is_sorted_and_deterministic`, `test_json_lines_one_object_per_row`, `test_csv_is_formula_safe`, `test_markdown_escapes_values`, `test_stix_bundle_is_deterministic_and_escaped`, `test_people_fields_omitted_in_every_format`, `test_deterministic_row_ordering`, `test_unknown_format_rejected`, `test_row_and_column_limits`, `test_control_characters_removed`, `test_input_is_not_mutated`, `test_sections_are_validated_and_ordered`, `test_unknown_section_rejected`, `test_all_sections_present_by_default`, `test_parse_sections_accepts_iterables_and_all_forms`, `test_unbounded_section_iterable_is_rejected`, `test_method_statement_is_generated_from_supplied_data`, `test_method_statement_tracks_different_data`, `test_upstream_sections_are_composed`, `test_report_is_bounded_and_people_free`, `test_report_is_deterministic`, `test_input_is_not_mutated`, `test_missing_hook_derives_a_local_view`, `test_integrity_mismatch_is_recorded`, `test_all_render_formats_are_deterministic`, `test_unknown_report_format_raises_validation_error`, `test_report_json_output_is_sorted_and_escaped`, `test_report_csv_is_formula_safe`, `test_report_markdown_does_not_allow_section_injection`, `test_render_accepts_precomputed_report`, `test_manifest_is_bounded_and_deterministic`, `test_module_makes_no_network_or_filesystem_calls`, `test_without_hooks_detects_added_removed_and_changed`, `test_no_scheduler_or_timestamps`, `test_identical_snapshots_produce_no_changes`, `test_requires_two_snapshots`, `test_multiple_checks`, `test_issue_changes_are_tracked`, `test_upstream_changes_are_recorded_as_leads`, `test_input_not_mutated`, `test_change_limit`, `test_invalid_snapshots_rejected`, `test_stable_id_is_deterministic_and_order_insensitive`, `test_canonical_handles_bytes_and_sets`, `test_people_field_variants_are_dropped`, `test_aliases_point_at_public_verbs`, `test_export_normalises_set_to_sorted_list`, `test_byte_identical_output_under_different_hash_seeds`, `test_real_packages_if_available`
