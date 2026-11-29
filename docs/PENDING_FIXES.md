# Pendências confirmadas — correções aplicadas

Escopo: branch `orchestration/wave2-fix-pending`. Apenas as pendências confirmadas
da lista priorizada (REVIEW_1 a REVIEW_5) foram tratadas. Stdlib-only, sem rede,
sem documentos proibidos alterados.

| Pendência | Correção | Teste de regressão | Status |
| --- | --- | --- | --- |
| R2-02 — `allow_export`/`export_allowed` anulavam TLP:RED (inclusive em `metadata`/`analysis_json`) | `cti_export.is_restricted()` não aceita mais auto-autorização do próprio registro; ambos os níveis aninhados são verificados | `tests.test_cti_export.TlpPolicyTests.test_filter_excludes_restricted_unless_authorized` (inclui `shared.example`, `nested.example`, `payload.example`) | Corrigido |
| C1 (residual) — `collection_basis` `TLP_RED`/`tlp-red` fail-open | `_restricted_collection_label()` também remove o prefixo `tlp-` após a normalização `_`→`-` | `tests.test_cti_export.TlpPolicyTests.test_tlp_prefixed_collection_basis_is_restricted` | Corrigido |
| R2-03 — `allow_restricted=True` com `tlp="green"` reclassificava RED | `_package_level()` eleva o pacote a TLP:RED quando há registro restrito incluído, força audiência `none` e rejeita `distribution` mais ampla; STIX/MISP/CSV usam esse nível | `tests.test_cti_export.RestrictedExportTests.test_restricted_records_are_excluded_from_all_formats` | Corrigido |
| C3/R2-01 — `password="super secret value"` e `db password hunter2` sem redação | `_QUOTED_ASSIGNMENT` captura valores entre aspas com espaços; `_ASSIGNMENT` aceita espaço como separador; substituição idempotente | `tests.test_vuln_import.test_multiword_quoted_values_and_space_separators_are_redacted` | Corrigido |
| R2-04 — `limitation` do relatório CAPA substituía o aviso obrigatório | `_limitation()` preserva `CAPA_LIMITATION` como prefixo imutável e anexa o texto externo como complemento | `tests.test_capa_import.test_report_limitation_cannot_replace_the_mandatory_warning` | Corrigido |
| R2-06 — DTD/entidades XML expandidas sem limite em SBOM | `_xml_root()` rejeita `<!DOCTYPE`/`<!ENTITY>` antes do parse e limita a entrada a `MAX_XML_BYTES` (16 MiB) | `tests.test_sbom.SharedBehaviorTests.test_xml_adapters_reject_dtd_entities_and_unbounded_input` | Corrigido |
| R4-04 — CSV sem neutralização de fórmulas | `csvFrom()` prefixa `'` em células que começam com `=`, `+`, `-`, `@`, TAB ou CR | `tests/pending_fixes_js_checks.js` via `tests.test_pending_fixes.JsPendingFixTests` | Corrigido |
| R4-05 — `classifyRuns(bytes, 1)` lançava `TypeError` | Retorna um segmento `mixed` cobrindo todo o intervalo quando o limite é 1 | `tests/pending_fixes_js_checks.js` (mesmo runner) | Corrigido |
| R4-08 — corrida em `showPushes`/`showCheck` | Contadores `pushesSeq`/`checksSeq` descartam respostas (sucesso ou erro) de seleções anteriores | `tests/pending_fixes_js_checks.js` (ordem invertida de resolução) | Corrigido |
| R4-09 — `changeBpr()` desalinhado com `ensureVisible`/`renderWindow` | `scrollTop = linha * ROW_HEIGHT` de forma consistente nos três pontos; `HEADER_HEIGHT` removido | `tests.test_ui_assets.UiBugRegressionTests.test_hexview_dom_regressions` (expectativa corrigida para 96) e `tests.test_pending_fixes.test_hexview_scroll_uses_one_consistent_offset_model` | Corrigido |
| R3-04 — fail-open do `offline_guard` | `cisa_kev.py` e `llm.py` já continham o hook (verificado); `antivirus._connect()` agora chama `assert_network_allowed("clamd_local")` antes de abrir socket TCP/Unix | `tests.test_antivirus.AntivirusTests.test_offline_mode_refuses_the_clamd_socket_before_connecting`; suítes `test_cisa_kev`, `test_ai_integration`, `test_security_tooling`, `test_offline_guard` | Corrigido (antivírus); já corrigido e verificado (KEV/LLM) |
| REVIEW_1 A3 — `session` do Firefox publicado como `duration_us` | `duration_us` fica vazio no Firefox; `session_id` passa a campo explícito em `RECORD_FIELDS`; doc alinhada | `tests.test_browser_artifacts.test_firefox_places_normalizes_visits` | Corrigido |
| REVIEW_1 A4 — MBR protetor com LBA inicial 1 rejeitado | Já corrigido na baseline: `_protective_mbr()` aceita `start_lba <= 1` | `tests.test_partition_tables.test_protective_mbr_entry_may_start_at_lba_one` | Verificado (sem alteração) |
| REVIEW_1 A7 — UID Android `u0_a123` convertido em 0/root | `_uid()` decodifica `u<user>_a<app>` como `100000 + 100*user + app`; numérico mantido | `tests.test_mobile_artifacts.test_symbolic_android_uid_is_not_mistaken_for_root` | Corrigido |
| REVIEW_1 A-3b — EVTX perde o último registro de cada chunk | `0x2C` passa a ser apenas metadado (início do último registro); o limite de varredura é o free-space offset `0x30` | `tests.test_windows_artifacts.test_last_record_is_not_lost_when_0x2c_points_at_its_start` | Corrigido |
| REVIEW_1 A-6 — bit `ItemCloned` fora do mask de itens | `_ITEM_MARKER_MASK` derivado de `ITEM_FLAGS`, incluindo `ItemCloned` | `tests.test_macos_artifacts.test_item_cloned_is_decoded_without_file_events_hint` | Corrigido |
| REVIEW_1 A-1 — `header_size` GPT maior que o setor lógico | `acquisition._parse_gpt()` limita a `sector_bytes`; `partition_tables._decode_header()` limita o CRC a um setor e registra issue | `tests.test_acquisition.test_g0005_gpt_header_size_beyond_the_92_byte_core`; `tests.test_partition_tables.test_gpt_header_cannot_exceed_the_logical_sector` | Corrigido |
| REVIEW_1 A4 (próprio) — assinatura MBR procurada só no fim do setor lógico (4Kn) | `parse_partition_table()` aceita `0x1FE` e o fim do setor lógico; entradas permanecem em 446 | `tests.test_acquisition.test_g0005_mbr_signature_at_0x1fe_on_4kn_media` | Corrigido |

## Fora da lista priorizada

- R4-07 (href externo sem validação de esquema) permanece **inconclusivo** na
  revisão de origem: não há caminho confirmado de dado hostil hoje.
- As demais pendências de REVIEW_3 (R3-02/05/06/08/11/12, N-01) e de REVIEW_5
  não constam da lista priorizada desta missão e não foram alteradas.

## Verificação executada

223 testes direcionados aos módulos alterados: 222 OK, 1 falha pré-existente e
não relacionada (`tests.test_ui_assets.HexViewAssetTests.test_every_web_asset_is_registered`:
`forms.js`, `i18n.js`, `keyboard.js`, `print.css`, `responsive.css` e
`views-utilities.js` não registrados em `api._STATIC_FILES` — reproduzida em
`git archive HEAD`). `node --check` passou em todos os JS alterados; os harnesses
`ui_b_js_checks` e `pending_fixes_js_checks` passaram.
