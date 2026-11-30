# W4-WIRE-02 — exposição HTTP das funções W3 (áreas 05–08)

**Status:** planejamento. Nenhuma linha de `garbage_intel/api.py` ou `web/` foi
alterada. Este documento descreve a superfície a ser implementada em uma onda
posterior, depois que os branches `orchestration/w3-05a` … `orchestration/w3-08a`
forem integrados ao tronco. Não há merge neste branch.

## 1. Escopo e origem

Fontes lidas com
`git -C "/home/pablo/Documentos/Projeto Padrão/Garbage" diff orchestration/wave-3..orchestration/w3-XX`:

| Área | Branch(es) | Módulo | Funções públicas | Forma de entrada dominante |
| --- | --- | --- | --- | --- |
| 05 — macOS | `w3-05a`, `w3-05b` | `macos_forensics_extra.py`, `macos_inventory.py` | 54 | `source` texto/JSON/plist + alguns `bytes`/caminhos |
| 06 — navegadores | `w3-06a`, `w3-06b`, `w3-06c` | `browser_local_artifacts.py`, `browser_profile_artifacts.py`, `local_app_artifacts.py` | 49 | raiz de perfil/caminho de arquivo, alguns textos e relatórios |
| 07 — móveis | `w3-07a`, `w3-07b` | `mobile_diagnostics.py`, `mobile_backup.py` | 49 | texto/JSON + arquivo único (`.ab`, `.tar`, ZIP, `Manifest.db`) |
| 08 — documentos | `w3-08a` | `document_containers.py` | 21 | `bytes` em memória |

`orchestration/w3-08b` é idêntico a `orchestration/wave-3` (sem alterações) e
não contribui funções. Total: **173 funções públicas**; **163** entram no
perímetro proposto e **10** ficam explicitamente de fora (§7).

## 2. Modelo de exposição

- **Nenhum caminho do servidor vem do cliente.** Campos `path`, `root`,
  `database`, `base_dir`, `filename` com diretórios, `system_paths` e
  `default_roots` são recusados. Arquivos chegam como `content_base64`.
- **Três formas de entrada**, uma por rota:
  - `text` / `data` — texto ou estrutura JSON já exportada (máx. 1 MiB);
  - `content_base64` — um arquivo copiado pelo operador (base64 estrito,
    decodificado ≤ 6 MiB), gravado em diretório temporário privado `0700`
    com **nome fixo por operação** e removido ao final da requisição;
  - `bundle` — ZIP de **uma única** cópia de perfil/diretório exportado, com
    validação do diretório central (≤ 200 entradas, ≤ 4 MiB por entrada,
    ≤ 16 MiB descomprimido, sem symlinks, sem `../`, sem absolutos).
- **`op` é sempre whitelist por rota.** Valor desconhecido ⇒ 400, sem ecoar
  entrada do usuário. Nenhuma rota executa `eval`, SQL do cliente, subprocesso,
  comando do sistema, rede, descriptografia ou escrita fora do temp dir.
- **Somente POST** para análise; **GET** apenas para catálogos estáticos.
  Sem conexão com `db.py`, sem `investigation_id`, sem gravação de evidência,
  sem verificação de módulo habilitado (são analisadores offline puros).
- Resposta: o dicionário JSON-ready do módulo, com `area` e `op` injetados e
  passados por um sanitizador (§5). Erros continuam no envelope existente
  `{"error": ..., "code": ...}` do `RequestHandler._error()`.

## 3. Rotas propostas — 18 ao todo

| # | Rota | Método | Corpo / campos | Finalidade |
| --- | --- | --- | --- | --- |
| 1 | `/api/w3/macos/parse` | POST | `op`, `text` ou `data` ou `content_base64`, `options` | 38 parsers de texto/JSON/plist/bytes |
| 2 | `/api/w3/macos/compare` | POST | `op`, `before`, `after`, `options` | 8 comparações/correlações |
| 3 | `/api/w3/macos/inspect-copy` | POST | `op`, `content_base64`, `options` | 4 leituras de cópia única (SQLite/plist) |
| 4 | `/api/w3/macos/catalog` | GET | `?section=fixtures\|compatibility\|validation\|ops` | manifesto de fixtures, matriz estática |
| 5 | `/api/w3/browser/parse` | POST | `op`, `data`, `options` | handlers, agregados, máscara |
| 6 | `/api/w3/browser/compare` | POST | `op`, `before`, `after` | extensões, schema, favicons |
| 7 | `/api/w3/browser/inspect-copy` | POST | `op`, `content_base64` ou `text`, `options` | 21 leituras de arquivo único |
| 8 | `/api/w3/browser/bundle` | POST | `op`, `bundle`, `options` | 19 funções que exigem raiz de perfil |
| 9 | `/api/w3/browser/catalog` | GET | `?section=adapters\|limits\|ops` | famílias de adaptadores e limites |
| 10 | `/api/w3/mobile/parse` | POST | `op`, `text` ou `data`, `options` | 27 parsers de relatório/inventário |
| 11 | `/api/w3/mobile/compare` | POST | `op`, `before`, `after` | APK, permissões, backups, políticas, acesso |
| 12 | `/api/w3/mobile/inspect-copy` | POST | `op`, `content_base64`, `options` | 8 inspeções de arquivo único |
| 13 | `/api/w3/mobile/mask` | POST | `op`, `report` | `mask_identifier`, `mask_report` |
| 14 | `/api/w3/mobile/catalog` | GET | `?section=formats\|limits\|ops` | formatos suportados e limitações |
| 15 | `/api/w3/documents/classify` | POST | `content_base64`, `declared_mime`, `filename` | `classify_bytes` |
| 16 | `/api/w3/documents/pdf` | POST | `op`, `content_base64`, `options` | 13 inspectors de PDF |
| 17 | `/api/w3/documents/ooxml` | POST | `op`, `content_base64` | 5 inspectors OOXML |
| 18 | `/api/w3/documents/odf` | POST | `op`, `content_base64` | 2 validações ODF |

Todas as rotas usam `_reject_unknown_fields()`, `base64.b64decode(validate=True)`
e o limite de corpo por rota. Limites de corpo: rotas de texto = `MAX_BODY_BYTES`
(1 MiB); rotas com `content_base64`/`bundle` = 8 MiB de JSON (≈ 6 MiB
decodificados). Nenhuma rota nova exige dependência: `base64`, `zipfile`,
`tempfile`, `json` e `parse_integer` já existem no projeto.

### 3.1 Whitelists de `op`

Rotas 1–4 (macOS):

| Rota | `op` → função |
| --- | --- |
| `parse` | `plist`→`parse_plist_document`, `quarantine`→`parse_quarantine_events`, `quarantine_attr`→`parse_quarantine_attribute`, `launch_item`→`parse_launch_item`, `pkg_log`→`parse_pkg_install_log`, `pkg_receipts`→`parse_pkg_receipts`, `gatekeeper`→`parse_gatekeeper_assessment`, `notarization`→`parse_notarization_report`, `timemachine`→`parse_timemachine_metadata`, `extension_log`→`parse_extension_log`, `config_profiles`→`inventory_configuration_profiles`, `filevault_status`→`read_filevault_status`, `system_profiler`→`parse_system_profiler_report`, `crash_groups`→`group_crash_reports`, `diagnostics`→`analyze_diagnostic_reports`, `softwareupdate`→`parse_softwareupdate_log`, `xattr`→`parse_xattr_export`, `nfsv4_acl`→`parse_nfsv4_acl`, `network`→`parse_network_export`, `wifi`→`parse_wifi_diagnostic`, `vpn`→`parse_vpn_configs`, `browser_extensions`→`parse_browser_extensions`, `tcc`→`parse_tcc_export`, `login_items`→`parse_login_items`, `rosetta`→`detect_rosetta_artifacts`, `signature_report`→`parse_signature_report`, `apfs_volumes`→`parse_apfs_volumes`, `apfs_snapshots`→`parse_apfs_snapshots`, `boot`→`analyze_boot_indicators`, `mdm`→`parse_mdm_inventory`, `cups`→`parse_cups_records`, `completeness`→`artifact_completeness_profile`, `classify`→`classify_findings`, `macho`→`parse_macho_architectures`, `appledouble`→`parse_appledouble`, `metadata_name`→`classify_metadata_name`, `safe_path`→`safe_path`, `redact`→`redact_secrets` |
| `compare` | `fsevents`→`correlate_fsevents`, `launch_items`→`compare_launch_items`, `tm_snapshots`→`compare_tm_snapshots`, `firmware`→`compare_firmware_inventories`, `tcc`→`compare_tcc_snapshots`, `code_signatures`→`compare_code_signatures`, `filevault`→`compare_filevault_policies`, `file_sharing`→`compare_file_sharing` |
| `inspect-copy` | `spotlight_schema`→`inspect_spotlight_store`, `spotlight_attrs`→`extract_spotlight_attributes`, `sqlite_artifacts`→`inspect_sqlite_artifacts`, `launch_items`→`read_launch_items` |
| `catalog` | `fixtures`→`fixture_manifest`, `compatibility`→`parser_compatibility_report`, `validation`→`validate_synthetic_fixtures`, `ops`→índice estático |

Rotas 5–9 (navegadores):

| Rota | `op` → função |
| --- | --- |
| `parse` | `protocol_handlers`→`protocol_handlers`, `aggregate`→`aggregate_report`, `statistics`→`build_statistics`, `mask`→`mask_technicals` |
| `compare` | `extension_permissions`→`compare_extension_permissions`, `schema_migrations`→`schema_migrations`, `favicon_inventories`→`compare_favicon_inventories` |
| `inspect-copy` | `autofill`→`autofill_presence`, `password_counts`→`password_entries`, `web_data_schema`→`web_data_schema`, `profile_integrity`→`profile_integrity`, `wal_shm`→`wal_shm_state`, `favicon_origins`→`favicon_origins`, `vpn_config`→`vpn_config_profile`, `diagnostics`→`import_browser_diagnostics`, `update_history`→`browser_update_history`, `vpn_logs`→`vpn_connection_logs`, `enterprise_policies`→`enterprise_policies`, `sync`→`parse_sync_log`, `git`→`parse_git_log`, `package`→`parse_package_cache`, `proxy`→`parse_proxy_export`, `email`→`parse_email_failure_log`, `sqlite_schema`→`sqlite_schema_info`, `sqlite_integrity`→`sqlite_integrity`, `detect_family`→`detect_family`, `clock_skew`→`clock_skew_report`, `analyze`→`analyze` |
| `bundle` | `discover_profiles`, `profile_visits`, `redirect_chains`, `installed_extensions`, `extension_manifest_divergence`, `service_workers`, `cache_storage`, `indexeddb_databases`, `storage_metadata`, `origin_permissions`, `certificate_preferences`, `secure_dns`, `proxy_configuration`, `encrypted_credential_stores`, `portable_profiles`, `session_files`, `synced_session_metadata`, `relevant_apps_report`, `read_browser_history` (mesmos nomes) |
| `catalog` | `adapters`→`ADAPTERS`/`detect_family`, `limits`→constantes, `ops`→índice |

Rotas 10–14 (móveis):

| Rota | `op` → função |
| --- | --- |
| `parse` | `manifest`→`parse_android_manifest`, `permission_audit`→`audit_dangerous_permissions`, `split_apks`→`group_split_apks`, `update_log`→`parse_android_update_log`, `crash`→`parse_android_crash_report`, `crash_groups`→`group_crashes`, `security_log`→`parse_security_log`, `cert_inventory`→`audit_certificate_inventory`, `work_profile`→`parse_work_profile`, `bootloader`→`assess_bootloader_state`, `ios_analytics`→`parse_ios_analytics`, `backup_info`→`parse_backup_info`, `sqlite_bundle`→`inspect_sqlite_bundle`, `connectivity`→`parse_connectivity_report`, `mdm_log`→`parse_mdm_log`, `app_inventory`→`parse_app_inventory`, `mobileconfig`→`validate_mobileconfig`, `sys_extensions`→`inventory_system_extensions`, `vpn_profiles`→`inventory_vpn_profiles`, `certificates`→`inventory_certificates`, `install_records`→`parse_installation_records`, `locale_timezone`→`analyze_locale_timezone`, `coverage`→`coverage_report`, `context`→`prepare_parser_context`, `network_config`→`parse_network_config`, `sim`→`parse_sim_report`, `device_identity`→`parse_device_identity` |
| `compare` | `apk_manifests`→`compare_apk_manifests`, `permission_snapshots`→`compare_permission_snapshots`, `backups`→`compare_backups`, `mdm_policies`→`compare_mdm_policies`, `access`→`classify_access` |
| `inspect-copy` | `android_backup`→`validate_android_backup`, `backup_index`→`inspect_android_backup`, `ota`→`inspect_ota_package`, `sysdiagnose`→`index_sysdiagnose`, `manifest_schema`→`check_manifest_db`, `manifest_encrypted`→`find_encrypted_backup_items`, `backup_domains`→`catalog_backup_domains`, `apk`→`parse_android_manifest` (bytes) |
| `mask` | `identifier`→`mask_identifier`, `report`→`mask_report` (sempre `mask=True`) |
| `catalog` | `formats`→`supported_formats()` + `FORMAT_CATALOG`, `limits`→constantes, `ops`→índice |

Rotas 15–18 (documentos):

| Rota | `op` → função |
| --- | --- |
| `classify` | — → `classify_bytes` |
| `pdf` | `orphans`→`pdf_orphan_objects`, `tree`→`pdf_object_tree`, `tree_text`→`pdf_object_tree_text`, `actions`→`pdf_actions`, `acroform`→`pdf_acroform`, `xfa`→`pdf_xfa`, `signatures`→`pdf_signatures`, `embedded`→`pdf_embedded_files`, `hybrid`→`pdf_hybrid_structures`, `layers`→`pdf_optional_layers`, `fonts`→`pdf_fonts`, `obfuscation`→`pdf_obfuscation`, `metadata`→`pdf_metadata_compare` |
| `ooxml` | `relationships`→`ooxml_relationships`, `revisions`→`ooxml_revisions`, `remote`→`ooxml_remote_references`, `ole`→`ooxml_ole_objects`, `signatures`→`ooxml_signatures` |
| `odf` | `manifest`→`odf_manifest`, `package`→`odf_package_checks` |

## 4. Validação e limites

- `op`: string; whitelist fechada por rota. `text`/`data`: `str`, `list` ou
  `dict` JSON-ready, serializado ≤ 1 MiB. `content_base64`: string base64
  estrita, decodificada ≤ 6 MiB; `bundle`: ZIP validado antes de extrair.
- `options`: objeto com chaves permitidas por `op`. Inteiros passam por
  `parse_integer()` com tetos duros: `max_items`/`max_rows`/`max_results`/
  `max_reports` ≤ 10000; `max_events`/`max_origins` ≤ 1000; `max_files` ≤ 5000;
  `max_entries` ≤ 256; `max_archs` ≤ 64; `max_hops` ≤ 12; `max_depth` ≤ 24;
  `max_nodes` ≤ 20000; `samples_per_column` ≤ 20;
  `tolerance_seconds` ≤ 86400. Valores acima são recusados (400), não
  silenciarmente reduzidos.
- **Bloqueios de privacidade no servidor** (não delegados ao cliente):
  `include_values`, `include_keys`, `include_names`, `include_titles`,
  `authorized`, `default_roots`, `system_paths`, `sql`, `params`,
  `known_versions`, `full` e `paths` nunca são aceitos em `options`; as funções
  são chamadas com os padrões seguros (`False`/`()`). `mask_report()` é chamado
  com `mask=True`; `export_mobile_results()` não é exposto.
- Arquivos temporários: `TemporaryDirectory` por requisição, `0700`, nomes
  derivados de tabela fixa (`history`, `manifest.db`, `sample.pdf`, …), nunca
  do `filename` do cliente; remoção garantida mesmo em caso de erro.
- Erros: `ValidationError`/`AppError` ⇒ 400 com `code`; corpo acima do limite ⇒
  413 (`PAYLOAD_TOO_LARGE`); `Content-Type` diferente de JSON ⇒ 415; falha
  interna do módulo ⇒ 500 genérico, sem texto de exceção (os módulos já
  evitam incluir caminhos do operador). O `Origin`/`Host` check existente
  (`_allowed_local_request`) permanece.

## 5. Mascaramento da saída

Os módulos W3 já reducionam dados pessoais; a camada HTTP aplica defesa em
profundidade:

1. remover recursivamente chaves de localização (`path`, `database`, `root`,
   `temp_dir`, `source_path`, `file_path`, `absolute_path`, `filename`, `paths`);
2. passar strings por `mask_secrets()` e pelos helpers dos próprios módulos
   (`safe_path`, `mask_technicals`, `mask_report`) antes de `json.dumps`;
3. limitar `warnings` a 20 entradas e preservar `truncated`/`skipped`;
4. nunca devolver o nome do arquivo enviado, só o `op` e metadados técnicos
   que o próprio analisador já considera seguros (contagens, hashes, rótulos).

A interface deve rotular resultados como **indício de evidência exportada**,
nunca como veredito: `verified=false`, `cryptographically_verified=false`,
`network_used=false`, `conclusion=null`, `allowed` = valor registrado, e
`not_observed` = "não fornecido", não "ausente no sistema".

## 6. Views — 4 arquivos

| Arquivo | `G.views.*` | Conteúdo |
| --- | --- | --- |
| `web/views-w3-macos.js` | `w3Macos` | aba "Texto/Plist" (`parse`), aba "Comparar" (dois painéis), aba "Cópia" (`inspect-copy`), aba "Catálogo" |
| `web/views-w3-browser.js` | `w3Browser` | abas "Relatórios" (`parse`/`compare`), "Arquivo único" (`inspect-copy`), "Perfil exportado" (`bundle`), "Catálogo" |
| `web/views-w3-mobile.js` | `w3Mobile` | abas "Relatórios" (`parse`/`compare`), "Arquivo" (`inspect-copy`), "Máscara" (`mask`), "Catálogo" |
| `web/views-w3-documents.js` | `w3Documents` | seletor de formato (PDF/OOXML/ODF), `FileReader` → base64 com checagem de tamanho no cliente, resultado com avisos de "sem verificação criptográfica" |

Padrões a seguir na implementação futura: IIFE `"use strict"`, helpers de
`window.GARBAGE` (`el`, `panel`, `pageHeader`, `api`, `toast`, `inlineError`,
`loadingBlock`), labels em pt-BR, sem CSS novo, sem bibliotecas externas.
Pontos de integração (fora deste commit): registrar os quatro arquivos em
`_STATIC_FILES` e em `web/index.html` (`<script defer>`), acrescentar entradas
em `G.EXTRA_VIEWS` em `web/app.js` com `group: "Forense local"` e atribuir
`G.views.w3*` no fim de cada arquivo. Nenhuma view recebe campo de caminho de
arquivo do servidor.

## 7. O que NÃO expor

| Função / recurso | Motivo |
| --- | --- |
| `read_sqlite_rows` (06c) | devolve linhas e a query executada; risco de ler valores secretos e de SQL dirigido pelo cliente |
| `write_fixture_profile` (06c), `synthetic_fixture` (05b) | escrevem/emitem fixtures em disco; sem valor analítico pela UI |
| `verify_ota_manifest` (07a) | exige `base_dir` com arquivos locais do operador; fora do modelo "arquivo único" |
| `inspect_local_ios_backup`, `index_backup_files`, `import_backup_readonly` (07a/07b) | raiz de diretório de backup; exposição implicaria varredura de paths pessoais |
| `catalog_notifications`, `summarize_location_metadata` (07b) | exigem `authorized=True` explícito do operador, que não pode ser delegado a um campo HTTP |
| `export_mobile_results` (07b) | padrão `mask=False` e inclui referências internas de caminho; usar apenas `mask_report` |
| Qualquer execução de `system_profiler`, `codesign`, `spctl`, `diskutil`, `log`, `xattr`, comandos de handler ou aplicativo | os módulos são offline; a rota não deve adicionar subprocessos |
| Persistência em `db.py`, vínculo com investigação, captura de evidência, chamadas de rede, descriptografia, verificação criptográfica, extração de anexos/OLE/JavaScript para disco | fora dos não-objetivos das áreas 05–08 e da política de segurança do serviço |

## 8. Riscos e mitigação

| Risco | Mitigação | Residual |
| --- | --- | --- |
| Caminho arbitrário via payload | somente base64; nome fixo no temp dir; sanitizador remove chaves de path | metadados técnicos (tamanho/mtime) permanecem em `wal_shm_state` |
| ZIP com travessia/bomba | validação do diretório central, sem symlinks, limites de entradas/bytes | artefatos renomeados podem não ser reconhecidos (limitação documentada dos módulos) |
| Vazamento de segredo em flag opcional | flags `include_*`/`authorized` fixadas no servidor; `mask_secrets` na resposta | novos campos precisam revisar a whitelist |
| Leitura de "verificação" onde há só indício | rótulos explícitos na view (`verified=false`, `conclusion=null`) | interpretação analítica ainda é responsabilidade do operador |
| Negação de serviço por análise pesada | 1 MiB texto / 8 MiB corpo / 6 MiB decodificado + limites internos dos módulos | CPU de parsing permanece ilimitada por requisição (sem novas dependências para throttle) |
| Divergência de branches (não mesclados) | implementar somente após os 9 branches estarem no tronco; validar com `python3 -m unittest tests.test_w3_05a … test_w3_08a` | até lá, imports podem falhar; este documento não altera código |

## 9. Verificação futura (não executada aqui)

- `python3 -m unittest tests.test_w3_05a tests.test_w3_05b tests.test_w3_06a tests.test_w3_06b tests.test_w3_06c tests.test_w3_07a tests.test_w3_07b tests.test_w3_08a`
- Testes da API a adicionar em onda própria: whitelist de `op`, rejeição de
  `path`/`sql`/`authorized`, base64 inválido, ZIP com `../`, limites numéricos,
  ausência de paths na resposta e integridade dos arquivos antes/depois.

## 10. Não-objetivos deste commit

Sem rede, sem dependências novas, sem alteração em `api.py`/`web/`, sem merge,
sem edição de `README.md`, `TESTING.md`, `ARCHITECTURE.md`, `API_REFERENCE.md`,
`ROADMAP.md`, `DATABASE_SCHEMA.md`, `INSTALLATION.md`, `PLANO_OSINT*.md` ou
`DEVELOPMENT_STATUS.md`. Apenas `docs/W4_WIRE_02.md`.
