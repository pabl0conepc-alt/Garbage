# W4-WIRE-04 — Exposição HTML das áreas 13–16 (Onda 3)

Data: 2026-11-29. Worktree: `w4-wire-04`, branch `orchestration/w4-wire-04`.
**Somente planejamento.** Nenhuma linha de `garbage_intel/api.py`, `web/` ou de
documentação protegida foi alterada. Nenhuma dependência, rede ou execução de
amostra é proposta.

## 1. Base de comparação (`git diff` contra `orchestration/wave-3`)

`git diff orchestration/wave-3...HEAD` está **vazio**: este worktree está exatamente
no commit base `0af25b5` (`merge: wave-2/audit-doc-functions`). O material da
Onda 3 áreas 13–16 vive em branches tópicos não fundidos na base. O inventário
abaixo foi obtido com `git diff --stat orchestration/wave-3...<branch>` e leitura
direta dos módulos via `git show`:

| Área | Branch (commit) | Módulo | Estado |
| --- | --- | --- | --- |
| 13 — vulnerabilidades | `w3-13a` (`7e3014c`) | `garbage_intel/vuln_context.py` | 1.593 linhas |
| 13 — vulnerabilidades | `w3-13b` (`8ff2926`) | `garbage_intel/vuln_lifecycle.py` | 2.171 linhas |
| 13 — vulnerabilidades | `w3-13c` (`76ad7f2`) | `garbage_intel/vuln_lifecycle.py` | +1.234 linhas (mesmo arquivo) |
| 14 — SBOM | `w3-14a` (`522309a`) | `garbage_intel/supply_chain.py` | 1.906 linhas |
| 14 — SBOM | `w3-14b` (`c4756e9`) | `garbage_intel/supply_chain.py` | +1.952 linhas (mesmo arquivo) |
| 15 — auditoria de código | `w3-15a` (`50979af`) | `garbage_intel/code_iac_audit.py` | 2.361 linhas |
| 15 — auditoria de código | `w3-15b` (`89c4b25`) | `garbage_intel/iac_code_audit.py` | 2.054 linhas |
| 16 — engenharia reversa | `w3-16a` (`2a030be`) | `garbage_intel/reverse_static.py` | 1.678 linhas |
| 16 — engenharia reversa | `w3-16b`, `w3-16c` (`0af25b5`) | — | vazios (sem diff) |

**Pré-requisito de fusão.** `w3-13b`/`w3-13c` e `w3-14a`/`w3-14b` alteram o *mesmo*
arquivo em branches independentes. Símbolos públicos que colidem: `ComponentChange`
(14a/14b); helpers privados `_text`, `_Record` (13b/13c e 14a/14b). O plano abaixo
assume que o orquestrador funde cada par em um único módulo com nomes únicos e
expõe **apenas a versão canônica** de cada símbolo. Se a fusão não ocorrer, as
rotas que dependem do símbolo ambíguo devem falhar fechado (`404`/`501`) em vez
de escolher uma implementação arbitrariamente.

## 2. Não-objetivos

- Sem rede, CDN, dependências externas, `requests`, `socket`, `subprocess` ou
  download de catálogos/esquemas.
- Sem execução, carregamento, emulação ou detonação de amostras; sem `eval`,
  `exec`, `compile`, `pickle`/`yaml.load` inseguro.
- Sem leitura de caminho local do servidor; sem escrita em disco, banco ou log de
  atividade; sem estado entre requisições.
- Sem pessoas: nenhuma rota aceita ou devolve nomes, e-mails, contatos, ator
  informado pelo chamador ou credenciais.
- Sem alteração em `README.md`, `TESTING.md`, `ARCHITECTURE.md`,
  `API_REFERENCE.md`, `ROADMAP.md`, `DATABASE_SCHEMA.md`, `INSTALLATION.md`,
  `PLANO_OSINT_CSINT.md`, `DEVELOPMENT_STATUS.md`.
- Sem novo `module_id` e sem migração de schema: todas as rotas são guardadas por
  `require_module(connection, "settings")`, como as rotas de utilidades da wave 2.

## 3. Inventário exposto

| Módulo | Famílias de funções cobertas | View |
| --- | --- | --- |
| `vuln_context.py` (13a) | CPE, PURL, CVSS v3.1/v4.0, EPSS, VEX, intervalos de versão, evidência, advisories, EOL | `vulnContext` |
| `vuln_lifecycle.py` (13b+13c) | importadores OSV/GHSA e de ecossistemas, correspondência, remediação, backports, patches, alcançabilidade, escopo, triagem, exceções, linha do tempo, comparação de scans, exportação VEX/VDR | `vulnLifecycle` |
| `supply_chain.py` (14a) | comparação de SBOM, grafo, completude, identificadores, hashes, licenças, VEX/VDR, atestações, proveniência, assinatura, build vs release | `sbom` |
| `supply_chain.py` (14b) | workflows CI, manifestos/lockfiles, dependências git, registros, notícias de licença, Hardware/Service/Crypto/ML BOM, política de assinatura, transparência, escopo, índice | `supplyChain` |
| `code_iac_audit.py` (15a) | importadores SARIF/bandit/gosec/cargo/eslint, baseline, Terraform, Pulumi, CloudFormation, CDK, Ansible | `codeAudit` |
| `iac_code_audit.py` (15b) | arquivos/playbooks, Kubernetes/Helm/Rego, Dockerfile/Compose, dependências IaC, segredos, CI, ASVS/PR/diff | `iacAudit` |
| `reverse_static.py` (16a) | xrefs, anotações, mapas de funções, diff binário, símbolos, importações, ELF, PE, Authenticode | `reverseStatic` |

## 4. Views e navegação (7 novas)

Registrar `G.views.<view>` em um único arquivo novo `web/views-attack-surface.js`
(JavaScript clássico, `window.GARBAGE`, sem módulos ES nem `innerHTML`), incluído
em `web/index.html` depois de `views-utilities.js` e antes de `assistant.js`, e
registrado em `_STATIC_FILES` como `text/javascript; charset=utf-8`.

Novo grupo em `G.NAV` — chave `attackSurface`, rótulo "Superfície de ataque" — com
as views principais; as demais entram em `G.EXTRA_VIEWS` com `home: "attackSurface"`.

| View | Rótulo / aba | `module` | Local |
| --- | --- | --- | --- |
| `vulnContext` | Contexto de vulnerabilidades / Contexto | `settings` | `G.NAV.attackSurface` |
| `vulnLifecycle` | Ciclo de vida de vulnerabilidades / Ciclo | `settings` | `G.NAV.attackSurface` |
| `sbom` | Análise de SBOM / SBOM | `settings` | `G.NAV.attackSurface` |
| `supplyChain` | Cadeia de suprimentos / Suprimento | `settings` | `G.NAV.attackSurface` |
| `codeAudit` | Auditoria de código / Código | `settings` | `G.NAV.attackSurface` |
| `iacAudit` | Auditoria de IaC / IaC | `settings` | `G.EXTRA_VIEWS` |
| `reverseStatic` | Engenharia reversa estática / Reversa | `settings` | `G.EXTRA_VIEWS` |

`G.ALL_VIEWS` já é a união dos dois registros, então rótulos, abas, grupo e
paleta de comandos acompanham automaticamente. Nenhuma view nova faz requisição
a origem externa; todas usam o mesmo helper `fetch` local já usado pelas views
existentes.

## 5. Rotas propostas (34 novas — 7 GET + 27 POST)

Padrão comum: toda rota exige origem loopback (`_allowed_local_request()`),
usa `require_module(connection, "settings")`, rejeita campos desconhecidos com
`_reject_unknown_fields()`, passa pelo envelope de erro único `_error()` (que já
aplica `mask_secrets()`) e devolve `{"error", "code"}` em falha. Cada POST aceita
um campo `mode` obrigatório com **enum fechado** (tabela abaixo); modos fora do
enum são `VALIDATION_ERROR`, nunca despacho dinâmico por nome de função. Nenhum
handler recebe ou devolve um nome de função escolhido pelo chamador.

### 5.1 Área 13a — `vulnContext` (4 rotas)

| Método | Caminho | Handler | Corpo | `mode` / funções |
| --- | --- | --- | --- | --- |
| GET | `/api/vuln-context/status` | `api_vuln_context_status` | 1 MiB | metadados, versões CVSS aceitas, tipos PURL, statuses VEX, limites |
| POST | `/api/vuln-context/identifiers` | `api_vuln_context_identifiers` | 2 MiB | `cpe`: `parse_cpe`, `validate_cpe`, `associate_cpe`; `purl`: `parse_purl`, `purl_to_package`, `is_known_purl_type` |
| POST | `/api/vuln-context/scoring` | `api_vuln_context_scoring` | 1 MiB | `cvss`: `parse_cvss`, `cvss_components`, `severity_from_score`; `compare`: `compare_cvss`; `review`: `review_interpretation`; `epss`: `record_epss`, `epss_context`, `rank_epss` |
| POST | `/api/vuln-context/decisions` | `api_vuln_context_decisions` | 4 MiB | `vex`: `parse_vex`, `apply_vex`, `validate_vex_statement`, `is_valid_vex`; `versions`: `parse_version_range`, `is_version_affected`, `link_cve_to_versions`, `build_version_evidence`, `reconcile_versions`; `advisories`: `record_advisory`, `resolve_fix_status`, `detect_advisory_conflicts`; `eol`: `parse_eol_catalog`, `is_end_of_life`, `highlight_eol`, `build_eol_calendar`, `compare_inventory_to_advisories` |

### 5.2 Área 13b+13c — `vulnLifecycle` (5 rotas)

| Método | Caminho | Handler | Corpo | `mode` / funções |
| --- | --- | --- | --- | --- |
| GET | `/api/vuln-lifecycle/status` | `api_vuln_lifecycle_status` | 1 MiB | modos, ecossistemas, limites |
| POST | `/api/vuln-lifecycle/imports` | `api_vuln_lifecycle_imports` | 8 MiB | `osv`: `import_osv`; `ghsa`: `parse_ghsa`; `npm`/`pypi`/`maven`/`go`/`cargo`/`gem`/`nuget`: respectivos `import_*_dependencies`; `auto`: `import_dependency_analysis` |
| POST | `/api/vuln-lifecycle/matching` | `api_vuln_lifecycle_matching` | 4 MiB | `versions`: `parse_version`, `compare_versions`, `validate_affected_range`, `version_status`, `is_affected_version`; `matches`: `native_identifier`, `classify_matches`, `needs_manual_review`; `filters`: `apply_filters` |
| POST | `/api/vuln-lifecycle/remediation` | `api_vuln_lifecycle_remediation` | 4 MiB | `fix`: `classify_fix`, `record_fix_evidence`; `backports`: `detect_backports`; `patches`: `import_patch_status`, `compare_patch_baseline`; `risk`: `breaking_change_risk`; `plan`: `remediation_plan`, `record_regression_test` |
| POST | `/api/vuln-lifecycle/review` | `api_vuln_lifecycle_review` | 8 MiB | `reachability`: `build_dependency_map`, `analyze_reachability`, `reachable_vulnerabilities`; `scope`: `classify_scope`, `scope_report`; `coverage`: `coverage_report`, `coverage_gaps`, `coverage_matrix`; `triage`: `group_findings`, `flags_for_case_review`; `exceptions`: `reevaluate_exceptions`, `register_false_positive`, `is_valid`; `timeline`: `vulnerability_age`, `age_report`, `lifecycle_timeline`, `summarize_timelines`, `recurring_report`, `reappearing_findings`; `scans`: `compare_scans`; `export`: `export_vex`, `export_cdx_vdr`, `validate_schema` |

`TriageQueue`, `TemporaryException`, `ExceptionRegistry` e `FixEvidenceStore` são
usados **somente dentro da requisição** (escopo por chamada); nada é persistido
entre chamadas. `build_fixtures` e `validate_fixtures` ficam de fora (§7).

### 5.3 Área 14a — `sbom` (4 rotas)

| Método | Caminho | Handler | Corpo | `mode` / funções |
| --- | --- | --- | --- | --- |
| GET | `/api/sbom-analysis/status` | `api_sbom_analysis_status` | 1 MiB | formatos, política de limites, IDs SPDX conhecidos |
| POST | `/api/sbom-analysis/inventory` | `api_sbom_analysis_inventory` | 8 MiB | `compare`: `compare_sboms`, `compare_build_release`; `graph`: `build_dependency_graph`; `completeness`: `completeness`, `find_unidentified_components`, `find_components_missing_metadata`; `identifiers`: `normalize_identifier`, `normalize_swid`, `component_identifiers`, `find_multi_identifier_components`; `hashes`: `verify_component_hashes` (por digests declarados, sem bytes de amostra) |
| POST | `/api/sbom-analysis/licenses` | `api_sbom_analysis_licenses` | 4 MiB | `expression`: `parse_license_expression`, `license_ids`; `policy`: `check_license_policy`; `unknown`: `unknown_license_components`; `obligations`: `license_obligations` |
| POST | `/api/sbom-analysis/trust` | `api_sbom_analysis_trust` | 8 MiB | `vex`: `import_cyclonedx_vex`, `associate_vex`; `vdr`: `import_cyclonedx_vdr`; `attestations`: `import_cyclonedx_attestations`, `import_intoto_attestation`; `provenance`: `import_slsa_provenance`, `verify_provenance_subject`, `classify_provenance`; `signature`: `verify_attestation_signature`; `materials`: `compare_attestation_materials`; `steps`: `find_unsubstantiated_build_steps` |

`verify_component_hashes` e `verify_provenance_subject` recebem um mapa
`artifacts: {"<nome>": "sha256:<hex>"}` (digests já calculados pelo operador),
**nunca** bytes de amostra. Assim nenhuma amostra binária trafega pela API.

### 5.4 Área 14b — `supplyChain` (7 rotas)

| Método | Caminho | Handler | Corpo | `mode` / funções |
| --- | --- | --- | --- | --- |
| GET | `/api/supply-chain/status` | `api_supply_chain_status` | 1 MiB | formatos de manifesto/lockfile, registros públicos conhecidos |
| POST | `/api/supply-chain/workflows` | `api_supply_chain_workflows` | 4 MiB | `refs`: `list_action_refs`; `mutable`: `find_mutable_action_refs`; `permissions`: `analyze_workflow_permissions`; `sha`: `compare_pinned_action_sha`; `catalog`: `catalog_ci_workflows` (**somente texto embutido**) |
| POST | `/api/supply-chain/manifests` | `api_supply_chain_manifests` | 8 MiB | `import`: `import_dependency_manifests`; `lockfile-diff`: `diff_lockfiles` |
| POST | `/api/supply-chain/dependencies` | `api_supply_chain_dependencies` | 4 MiB | `git-refs`: `find_git_dependencies_without_immutable_ref`; `registries`: `inventory_package_registries`; `private-registries`: `find_undocumented_private_registries`; `metadata`: `compare_package_metadata` |
| POST | `/api/supply-chain/notices` | `api_supply_chain_notices` | 4 MiB | `notices`: `recognize_license_notices` (**somente texto embutido**) |
| POST | `/api/supply-chain/origins` | `api_supply_chain_origins` | 8 MiB | `origin`: `component_origin`; `annotate`: `annotate_component_origins`; `unverifiable`: `report_components_without_verifiable_origin` |
| POST | `/api/supply-chain/inventories` | `api_supply_chain_inventories` | 8 MiB | `hardware`: `import_hardware_inventory`; `service`: `import_service_inventory`; `crypto`: `catalog_crypto_bom`; `ml`: `import_ml_bom`; `compare`: `compare_boms`; `signature-policy`: `check_signature_policy`; `transparency`: `assess_provenance_transparency`; `scope`: `filter_sbom_by_scope`; `index`: `build_component_index`; `diff-text`: `sbom_diff_text` |

`scan_source_sbom(path)` não é exposto (§7); a view de origens trabalha apenas
com dados de SBOM/manifestos enviados no corpo. `_fixture_data` e
`schema_fixtures` ficam de fora.

### 5.5 Área 15a — `codeAudit` (5 rotas)

| Método | Caminho | Handler | Corpo | `mode` / funções |
| --- | --- | --- | --- | --- |
| GET | `/api/code-audit/status` | `api_code_audit_status` | 1 MiB | importadores, níveis de severidade, limites |
| POST | `/api/code-audit/import` | `api_code_audit_import` | 8 MiB | `semgrep`: `import_semgrep`; `codeql`: `import_codeql_sarif`; `cpp-sarif`: `import_cpp_sarif`; `bandit`: `import_bandit`; `gosec`: `import_gosec`; `cargo-audit`: `import_cargo_audit`; `eslint`: `import_eslint` |
| POST | `/api/code-audit/baseline` | `api_code_audit_baseline` | 4 MiB | `moved`: `detect_moved_duplicates`; `compare`: `compare_findings`; `create`: `create_baseline`; `validate`: `validate_baseline`; `apply`: `apply_baseline` |
| POST | `/api/code-audit/terraform` | `api_code_audit_terraform` | 8 MiB | `inventory`: `terraform_inventory`; `plan`: `compare_terraform_plan`; `plan-summary`: `summarize_terraform_plan`; `tags`: `missing_terraform_tags`; `modules`: `terraform_modules`; `providers`: `validate_provider_constraints` |
| POST | `/api/code-audit/cloud` | `api_code_audit_cloud` | 8 MiB | `pulumi`: `import_pulumi_manifest`; `cloudformation`: `analyze_cloudformation`; `cdk`: `import_cdk_template`; `ansible`: `analyze_ansible`; `ansible-deps`: `inventory_ansible_dependencies` |

Todos os importadores recebem **documentos já produzidos por ferramenta local**;
nenhum executa semgrep, CodeQL, Bandit, gosec, cargo-audit ou ESLint.

### 5.6 Área 15b — `iacAudit` (5 rotas)

| Método | Caminho | Handler | Corpo | `mode` / funções |
| --- | --- | --- | --- | --- |
| GET | `/api/iac-audit/status` | `api_iac_audit_status` | 1 MiB | padrões de segredo (nomes apenas), limites, perfis ASVS |
| POST | `/api/iac-audit/manifests` | `api_iac_audit_manifests` | 8 MiB | `files`: `collect_files` (inline); `playbooks`: `analyze_playbooks`; `ansible-lint`: `import_ansible_lint`; `k8s`: `validate_k8s_manifest`; `helm`: `compare_helm_releases`; `rego`: `analyze_rego`; `conftest`: `import_conftest`; `dockerfile`: `analyze_dockerfile_policies`; `hadolint`: `import_hadolint`; `compose`: `analyze_compose` |
| POST | `/api/iac-audit/dependencies` | `api_iac_audit_dependencies` | 8 MiB | `deps`: `inventory_iac_dependencies`; `drift`: `iac_drift_map`; `licenses`: `license_report`; `endpoints`: `detect_external_endpoints`; `headers`: `list_header_policies` |
| POST | `/api/iac-audit/secrets` | `api_iac_audit_secrets` | 8 MiB | `scan`: `scan_secrets`; `export`: `export_secret_findings`; `import`: `import_secret_reports`; `compare`: `compare_secret_findings` — saída **full-redacted** (§6) |
| POST | `/api/iac-audit/review` | `api_iac_audit_review` | 8 MiB | `asvs`: `map_asvs`; `pr`: `security_pr_view`; `diff`: `parse_git_diff`; `findings-in-diff`: `findings_in_diff`; `ci`: `analyze_ci_workflow`; `downloads`: `detect_unpinned_downloads`; `images`: `detect_mutable_ci_images` |

`detect_external_endpoints` **reporta** URLs encontradas em texto; nunca as
visita. `import_secret_reports` não executa Gitleaks/TruffleHog.

### 5.7 Área 16a — `reverseStatic` (4 rotas)

| Método | Caminho | Handler | Corpo | `mode` / funções |
| --- | --- | --- | --- | --- |
| GET | `/api/reverse-static/status` | `api_reverse_static_status` | 1 MiB | esquema `garbage-static-reverse/1`, limites, nota de limitação |
| POST | `/api/reverse-static/annotations` | `api_reverse_static_annotations` | 4 MiB | `xrefs`: `import_xrefs`; `xrefs-function`: `xrefs_for_function`; `annotations`: `import_annotations` |
| POST | `/api/reverse-static/functions` | `api_reverse_static_functions` | 8 MiB | `import-diff`: `import_binary_diff`; `compare-maps`: `compare_function_maps`; `layout`: `function_layout_changes`; `summary`: `summarize_binary_diff`; `symbols`: `index_symbols`; `imports`: `compare_import_tables` |
| POST | `/api/reverse-static/binaries` | `api_reverse_static_binaries` | 12 MiB | `elf-relocations`: `elf_relocations`; `elf-security`: `elf_security_sections`; `elf-dynamic`: `elf_dynamic`; `elf-anomalies`: `elf_segment_anomalies`; `elf-notes`: `elf_notes`; `pe-directories`: `pe_data_directories`; `authenticode`: `pe_authenticode` |

Os modos `elf-*` e `authenticode` aceitam o arquivo como `data: {"encoding": "base64", "content": "..."}`.
O conteúdo é decodificado **em memória, por requisição**, passado aos parsers
estáticos do módulo e descartado ao final; a resposta contém somente metadados,
endereços, nomes e digests — nunca o binário de volta. Limite de 12 MiB de corpo
(base64) ≈ 9 MiB de dados brutos.

## 6. Limites, validação e mascaramento

### 6.1 Limites globais (camada HTTP)

- Corpo: limites por rota na tabela (1–12 MiB), aplicados por `_body(limit)`;
  `413 PAYLOAD_TOO_LARGE` acima disso. Nenhuma rota usa o limite de 72 MiB dos
  imports de casos.
- `mode`: enum fechado; `docs` de enum devolvidos pelo respectivo `GET status`.
- Texto de query: `_query_text()` (4.096 caracteres); inteiros: `_query_int()`
  (`limit` 1..1000, `offset` 0..1_000_000). Listas com paginação opcional quando
  fizer sentido; sem parâmetros, resposta idêntica à não paginada.
- JSON: `parse_constant` recusando `NaN`/`Infinity`; profundidade máxima 16;
  no máximo 10.000 itens por array e 500 arquivos por requisição; chaves
  desconhecidas recusadas em toda escrita.
- Tempo: cada handler é puro e síncrono; se uma análise exceder o limite de
  itens do próprio módulo (`MAX_ITEMS`, `MAX_RECORDS`, `MAX_FILES`, etc.), a
  resposta é truncada com `truncated: true`, `total` e `cap` — nunca erro 500.

### 6.2 Limites por família

| Família | Corpo | Linhas/itens devolvidos | Texto por campo |
| --- | --- | --- | --- |
| Identificadores/CVSS/EPSS/VEX | 1–2 MiB | 500 resultados | 500 chars (vetor/CVE/purl) |
| Ciclo de vida | 4–8 MiB | 1.000 resultados | 500 chars, detalhe 2.000 |
| SBOM / suprimento | 8 MiB | 2.000 componentes (cap do módulo) | 500 chars; caminho 300 |
| Código / IaC | 8 MiB | 500 achados (`MAX_FINDINGS`), 500 arquivos | 300 chars/linha, 2.000 mensagem |
| Reversa estática | 8–12 MiB | 512 seções, 512 segmentos, 20.000 símbolos/relocações | 300 chars (`MAX_TEXT`) |

Cap de arquivo inline: 256 KiB por arquivo e 100 arquivos por requisição na
camada HTTP, mesmo quando o módulo aceita até 2 MB/`MAX_FILES = 500`.

### 6.3 Mascaramento obrigatório

1. Erros: envelope `_error()` já aplica `mask_secrets()`; manter. Nenhuma
   exceção de parser devolve `repr` de payload com conteúdo do chamador.
2. Segredos (15b): `scan_secrets` produz `evidence` (linha redact-text) e
   `fingerprint` (digest do valor bruto), e `mask_secret()` mantém 2 caracteres
   no início e 2 no fim. **Na resposta HTTP**: usar `export_secret_findings()`
   e depois substituir `masked` por `[REDACTED]`, **remover `evidence` e
   `fingerprint`** e não devolver linha/branco bruto. Só `file`, `line`,
   `column`, `pattern`, `rule_id`, `category`, `status` sobrevivem.
3. Qualquer texto livre devolvido (nomes de símbolo, notas ELF, `extra` de VDR,
   mensagens de linter, URIs de proveniência) passa por `redact_text()` e é
   limitado ao cap da família. URIs têm `userinfo`, query e fragmento removidos
   antes de exibir (ex.: `https://user:token@host/...` → `https://host/...`).
4. Binary: nunca devolver bytes, hex integral, strings longas ou `base64` da
   amostra; só offsets, tamanhos, digests curtos e nomes limitados.
5. Renderização: `textContent`/`createElement` nas views — sem `innerHTML`,
   sem `eval`, sem CDN, CSP `script-src 'self'` inalterada.
6. Nenhum campo `actor`, `analyst`, `owner`, `email`, `contact`, `name` de pessoa;
   se no futuro houver auditoria, o ator é o literal `interface`, como nas
   rotas de utilidades.

## 7. O que NÃO expor

| # | Superfície proibida | Motivo | Como o plano a bloqueia |
| --- | --- | --- | --- |
| 1 | `collect_files` com caminho, `catalog_ci_workflows(path)`, `recognize_license_notices(path)`, `scan_source_sbom(path)`, `_walk_files`, `_read_text`, `_safe_root` | Leitura arbitrária de arquivo do servidor | Só `files: [{name, content}]` com nome base (`basename`, sem `/`, `..`, absoluto, máx. 300 chars); nenhum campo `path` aceito |
| 2 | Qualquer execução de amostra: `subprocess`, `os.system`, `eval`, `exec`, `compile`, `Popen`, carregador/emulador, "run/detonate" | Risco crítico; fora do contrato offline dos módulos | Nenhuma rota `run`/`execute`; enum fechado de `mode`; parser de `ast.parse` de `scan_source_sbom` não exposto; verificarei ausência de sinks por AST nos módulos |
| 3 | `build_fixtures`, `validate_fixtures` (13c), `_fixture_data`, `schema_fixtures` (14b) | Helpers de teste, não análise | Não listados em nenhum `mode`; teste de não-exposição |
| 4 | `ImportLedger`, `ExceptionRegistry`, `TriageQueue`, `FixEvidenceStore` como estado global | Vazamento entre requisições e escrita implícita | Instanciados por requisição; nenhuma persistência em DB/disco |
| 5 | Campos `url`, `uri`, `feed`, `registry`, `endpoint` usados para busca | Introduziria rede | Não aceitos; `detect_external_endpoints` apenas inspeciona texto |
| 6 | Bytes de amostra, binário de volta, `evidence`/`fingerprint` de segredo, tokens em claro | Vazamento de dados e reidentificação | Digests em vez de bytes, full-redaction, caps de texto |
| 7 | Dados de pessoas, ator do chamador, credenciais de integração | Fora do escopo e da política de privacidade | `_reject_unknown_fields` + lista de campos proibidos |
| 8 | Símbolos ambíguos das fusões 13b/13c e 14a/14b | Duas definições de `ComponentChange`, `_text`, `_Record` | Expor só a versão canônica pós-fusão; falhar fechado se indefinido |
| 9 | Novo `module_id`, migração de schema, alteração em docs protegidos | Fora do mandato | Guarda `settings`; lista de não-objetivos (§2) |
| 10 | Escrita direta em `api.py`/`web/` neste passe | Mandato é só planejar | Este commit contém apenas `docs/W4_WIRE_04.md` |

## 8. Riscos e mitigação

| ID | Risco | Impacto | Mitigação |
| --- | --- | --- | --- |
| R1 | Path traversal / leitura de arquivo local | Alto | Inline-only, `basename`, sem campo `path`, cadeia `..` rejeitada |
| R2 | Execução de amostra | Crítico | Sem sinks de execução, sem rota `run`, enum fechado, parsers estáticos apenas |
| R3 | Vazamento de segredo por máscara parcial (`2+2` chars) e campo `evidence` | Alto | `[REDACTED]` integral; `evidence` e `fingerprint` removidos; `redact_text` em texto livre |
| R4 | Exaustão de CPU/memória por SBOM/IaC/binary grande | Alto | Corpo 1–12 MiB, 100 arquivos/256 KiB, caps de itens, `truncated` + `total` + `cap` |
| R5 | Parser de binário malformado lançando exceção | Médio | Offsets limitados no módulo; captura para `VALIDATION_ERROR`, sem ecoar payload |
| R6 | PII em strings de binário / URI com token | Médio | Cap 300 chars, `redact_text`, remoção de userinfo/query/fragmento |
| R7 | Estado entre requisições (ledgers, filas, exceções) | Médio | Objetos por requisição, sem DB/disco |
| R8 | Colisão de branches 13b/13c e 14a/14b | Médio | Expor símbolo canônico pós-fusão; `404`/`501` se ambíguo |
| R9 | XSS por saída de ferramenta confiável demais | Médio | `textContent`, sem `innerHTML`, CSP inalterada |
| R10 | Quebra da promessa loopback | Baixo | Reuso de `_allowed_local_request()`; nenhum CORS permissivo |

## 9. Verificação prevista (quando implementado)

```sh
for f in web/*.js; do node --check "$f"; done
python3 -m unittest tests.test_ui_assets tests.test_api_routes_improvements tests.test_ui_wiring -v
```

Testes novos sugeridos (`tests/test_w4_wire_04.py`): (a) catálogo passa de 190
para **224 rotas** e as 34 entradas têm método/padrão/handler/limite esperados;
(b) `G.views` passa de 35 para **42** e toda view nova está em `G.ALL_VIEWS` com
renderizador registrado; (c) todo asset novo em `_STATIC_FILES`; (d) origem não
loopback recebe 403; (e) campos desconhecidos, `mode` inválido, corpo acima do
limite e `path` são recusados; (f) segredos nunca aparecem em claro nem como
`evidence`/`fingerprint`; (g) nenhum módulo exposto contém `subprocess`/`eval`/
`exec`/`compile`/`socket`; (h) helpers de fixture não são despacháveis.

## 10. Resumo

- **34 rotas** novas (7 GET + 27 POST); catálogo 190 → 224.
- **7 views** novas (`vulnContext`, `vulnLifecycle`, `sbom`, `supplyChain`,
  `codeAudit`, `iacAudit`, `reverseStatic`); registro 35 → 42.
- **10 riscos** mapeados (1 crítico, 3 altos, 5 médios, 1 baixo), todos com
  mitigação na camada HTTP.
- Nenhuma amostra é executada, nenhum arquivo local é lido, nenhuma rede é
  acionada e nenhum dado de pessoa é exposto.
- **Não-objetivos confirmados:** sem código em `api.py`/`web/`, sem docs
  protegidos, sem dependências, sem merge.
