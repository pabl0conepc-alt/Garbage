# W4 — Auditoria 10: cobertura de testes e qualidade dos módulos Onda 3

## Escopo e método

- Base: `orchestration/wave-3` @ `da48fb5db235fc47ab294d87bf11e161ba6d128e`; worktree `orchestration/w4-audit-10` @ `0af25b5` (pré-integração). Lista obtida com `git diff --name-status HEAD...orchestration/wave-3`.
- 57 arquivos Python novos em `garbage_intel/` (48 módulos de topo + 9 do pacote `container_formats`), 48 testes `tests/test_w3_*.py`, 48 documentos `docs/W3_*.md`.
- Análise estática (AST, stdlib): funções/métodos públicos vs. nomes referenciados nos testes, contagem de `assertRaises`, imports de rede/subprocess e promessas de offline nas docstrings/docs.
- Execução local isolada (sem rede): `python3 -m unittest discover -s tests -p "test_w3_*.py"` → **1451 testes, OK**. Não houve alteração de código de produção.
- A coluna "Testes" mostra `nº de testes / nº de assertRaises`; "cobertura aparente" é estática (referência de API), não cobertura de linhas medida por `coverage`.

## Resumo

- **Nenhum módulo de topo sem teste**: os 48 testes cobrem os 48 módulos de topo e os 57 arquivos; 3 arquivos auxiliares (`container_formats/__init__.py`, `_common.py`, `support.py`) não têm teste nominal, mas são exercitados por `test_w3_08b.py`.
- **Lacunas críticas**: 8 funções públicas de `vuln_lifecycle.py` (todas em `__all__`) sem teste e sem chamador; `macos_forensics_extra.py` e o pacote `container_formats` não têm nenhum `assertRaises`; `parser_deadline()` de `resilience_checks.py` é documentado como entregável (G-1181) mas não é testado nem usado.
- **Offline**: nenhum módulo importa `socket`, `requests`, `urllib.request`, `http.client` ou congéneres. O único `subprocess` é `resilience_checks.isolated_parse()`, explicitamente documentado e com sandbox de rede negada (teste `test_errors_and_network_are_contained`). `importlib.util.find_spec("keyring")` em `data_governance.py` é detecção opcional, sem import obrigatório.

## Tabela por módulo

| Módulo (`garbage_intel/…`) | Testes | n / assertRaises | Cobertura aparente | Lacunas |
|---|---|---|---|---|
| `acquisition_ops.py` | `test_w3_01c.py` | 28t/32ar | Média-alta | helper só indireto: `human_bytes`, `measured_rate` |
| `acquisition_workflow.py` | `test_w3_01b.py` | 28t/18ar | Alta | — |
| `browser_local_artifacts.py` | `test_w3_06a.py` | 21t/6ar | Alta | — |
| `browser_profile_artifacts.py` | `test_w3_06b.py` | 21t/5ar | Alta | — |
| `capture_review.py` | `test_w3_11c.py` | 37t/9ar | Média-alta | métodos sem teste: `as_dict` |
| `cloud_native_audit.py` | `test_w3_10a.py` | 27t/7ar | Alta | — |
| `cloud_posture.py` | `test_w3_09a.py` | 37t/17ar | Média-alta | helper só indireto: `default_wildcard_rules` |
| `code_iac_audit.py` | `test_w3_15a.py` | 34t/12ar | Alta | — |
| `container_formats/__init__.py` | — | — | Média | sem teste nominal (indireto via `test_w3_08b`) |
| `container_formats/_common.py` | — | — | Média | sem teste nominal (indireto via `test_w3_08b`); **sem testes de erro** (5 `raise`, 0 `assertRaises`); 18 helpers só indiretos |
| `container_formats/calendar_cards.py` | `test_w3_08b.py` | 26t/0ar | Alta | — |
| `container_formats/columnar.py` | `test_w3_08b.py` | 26t/0ar | Média | **sem testes de erro** (14 `raise`, 0 `assertRaises`) |
| `container_formats/geo_cad.py` | `test_w3_08b.py` | 26t/0ar | Média | **sem testes de erro** (3 `raise`, 0 `assertRaises`) |
| `container_formats/mailboxes.py` | `test_w3_08b.py` | 26t/0ar | Média | **sem testes de erro** (2 `raise`, 0 `assertRaises`) |
| `container_formats/odf_epub.py` | `test_w3_08b.py` | 26t/0ar | Média-alta | helper só indireto: `classify_identifier` |
| `container_formats/support.py` | — | — | Média | sem teste nominal, mas re-exportado e exercitado em `test_w3_08b` |
| `container_formats/tabular.py` | `test_w3_08b.py` | 26t/0ar | Alta | — |
| `corporate_protocols.py` | `test_w3_12a.py` | 26t/1ar | Alta | — |
| `data_governance.py` | `test_w3_21a.py` | 59t/24ar | Média-alta | métodos sem teste: `restricted_category`, `category_for`; helper só indireto: `is_secret_field` |
| `detection_lifecycle.py` | `test_w3_18a.py` | 24t/12ar | Média-alta | helper só indireto: `render_false_positive_doc` |
| `document_containers.py` | `test_w3_08a.py` | 27t/3ar | Alta | — |
| `filesystem_layout.py` | `test_w3_02a.py` | 27t/5ar | Média-alta | helper só indireto: `parse_lvm_text` |
| `forensic_acquisition.py` | `test_w3_01a.py` | 54t/20ar | Média-alta | métodos sem teste: `total_bytes`, `end_sector` |
| `fs_structures.py` | `test_w3_02b.py` | 40t/5ar | Média-alta | helper só indireto: `detect_filesystem` |
| `hunt_timeline.py` | `test_w3_19a.py` | 33t/23ar | Média-alta | métodos sem teste: `to_dict`; helper só indireto: `coerce_events`, `parse_event` |
| `hunt_workbench.py` | `test_w3_19c.py` | 16t/19ar | Média-alta | métodos sem teste: `as_dict`; helper só indireto: `resolve_timezone`, `make_query_version` |
| `iac_code_audit.py` | `test_w3_15b.py` | 37t/5ar | Alta | — |
| `incident_ops.py` | `test_w3_20b.py` | 28t/52ar | Média-alta | helper só indireto: `normalize_precondition` |
| `industrial_net.py` | `test_w3_12b.py` | 28t/3ar | Média-alta | 8 helpers só indiretos |
| `industrial_protocols.py` | `test_w3_12a.py` | 26t/1ar | Alta | — |
| `ir_dossier.py` | `test_w3_20a.py` | 19t/15ar | Média-alta | métodos sem teste: `collected` |
| `k8s_audit.py` | `test_w3_10b.py` | 47t/3ar | Média-alta | poucos testes de erro (3/38) |
| `local_app_artifacts.py` | `test_w3_06c.py` | 21t/8ar | Média-alta | métodos sem teste: `start_dt`, `end_dt`; helper só indireto: `mask_technicals` |
| `macos_forensics_extra.py` | `test_w3_05a.py` | 21t/0ar | Média | **sem testes de erro** (11 `raise`, 0 `assertRaises`) |
| `macos_inventory.py` | `test_w3_05b.py` | 36t/3ar | Média-alta | helper só indireto: `safe_path`, `redact_secrets` |
| `malware_triage.py` | `test_w3_17a.py` | 26t/4ar | Média-alta | helper só indireto: `separate_packer_marker` |
| `mobile_backup.py` | `test_w3_07b.py` | 26t/7ar | Alta | — |
| `mobile_diagnostics.py` | `test_w3_07a.py` | 27t/7ar | Alta | — |
| `net_protocol_forensics.py` | `test_w3_11b.py` | 45t/7ar | Alta | — |
| `network_packets.py` | `test_w3_11a.py` | 19t/7ar | Alta | — |
| `operator_workbench.py` | `test_w3_23a.py` | 32t/25ar | Média-alta | helper só indireto: `utc_now` |
| `privacy_governance.py` | `test_w3_21c.py` | 29t/21ar | Média-alta | 4 helpers só indiretos |
| `reliability_assurance.py` | `test_w3_24c.py` | 31t/13ar | Média-alta | helper só indireto: `snapshot_id` |
| `resilience_checks.py` | `test_w3_24b.py` | 27t/20ar | Média | funções órfãs: `parser_deadline`; métodos sem teste: `remaining`; `subprocess` isolado (documentado, não é rede); import dinâmico opcional (sem rede) |
| `reverse_static.py` | `test_w3_16a.py` | 17t/2ar | Alta | — |
| `runtime_reliability.py` | `test_w3_24a.py` | 28t/32ar | Alta | — |
| `static_triage.py` | `test_w3_17c.py` | 32t/13ar | Alta | — |
| `supply_chain.py` | `test_w3_14a.py` | 30t/4ar | Média-alta | helper só indireto: `as_sbom_document`, `component_label` |
| `temporal_hunt.py` | `test_w3_19b.py` | 20t/10ar | Alta | — |
| `unix_artifacts.py` | `test_w3_04a.py` | 26t/6ar | Alta | — |
| `unix_artifacts_ext.py` | `test_w3_04b.py` | 36t/2ar | Média-alta | 3 helpers só indiretos |
| `vuln_context.py` | `test_w3_13a.py` | 34t/14ar | Média-alta | helper só indireto: `severity_from_score` |
| `vuln_lifecycle.py` | `test_w3_13b.py` | 41t/14ar | Baixa | funções órfãs: `reachable_vulnerabilities`, `import_npm_dependencies`, `import_pypi_dependencies`, `import_maven_dependencies` +4 |
| `windows_artifacts_advanced.py` | `test_w3_03c.py` | 33t/7ar | Média-alta | helper só indireto: `load_export`, `normalise_secure_boot_state` |
| `windows_artifacts_ext.py` | `test_w3_03b.py` | 39t/6ar | Alta | — |
| `windows_forensics.py` | `test_w3_03a.py` | 24t/1ar | Média-alta | poucos testes de erro (1/14); helper só indireto: `parse_custom_destinations` |
| `workbench.py` | `test_w3_23b.py` | 27t/36ar | Média-alta | helper só indireto: `matches_filter` |

## Detalhamento das lacunas críticas

1. **`vuln_lifecycle.py`** — `reachable_vulnerabilities()` e `import_{npm,pypi,maven,go,cargo,gem,nuget}_dependencies()` estão em `__all__`, não aparecem em `test_w3_13b.py` e não são chamadas por outra função do módulo. As funções equivalentes `analyze_reachability()` e `import_dependency_analysis()` são testadas; os wrappers públicos não.
2. **`macos_forensics_extra.py`** — 11 `raise` (TypeError/ValueError/FileNotFoundError), 21 testes e zero `assertRaises`. Entradas malformadas (plist inválido, SQLite inválido, store ausente) não são exercitadas.
3. **`container_formats/*`** — `test_w3_08b.py` tem 26 testes e zero `assertRaises`, embora `columnar.py` (14), `_common.py` (5), `geo_cad.py` (3) e `mailboxes.py` (2) contenham `raise`. Cobertura de erro de parsing binário é ausente.
4. **`resilience_checks.py`** — `parser_deadline()` consta em `docs/W3_24B.md` (G-1181) mas não tem teste nem chamador interno. O `subprocess` de `isolated_parse()` é legítimo (isolamento de parser), com rede bloqueada no filho, timeout e limites de memória.
5. **`privacy_governance.py` / `data_governance.py` / `vuln_context.py`** — vários métodos públicos (`LocalUsage.set_enabled`, `PluginReviewRegistry.review`, `ClassificationRegistry.restricted_category`, os `to_dict()` dos modelos de `vuln_context`) não são referenciados diretamente; a maioria é acionada por APIs testadas, sem teste de contrato próprio.

## Não-objetivos

- Sem acesso à rede, sem instalação de dependências e sem medição de cobertura de linhas com pacotes externos.
- Nenhum documento protegido foi editado; apenas este arquivo.
