# W4-WIRE-07 — Mapa único de rotas e views W3

**Status:** somente planejamento. Nenhuma linha de `garbage_intel/api.py`, `web/`,
`db.py` ou de módulo W3 foi alterada. Nenhum merge. Nenhuma dependência ou
chamada de rede. Único artefato deste branch: este arquivo.

**Branch:** `orchestration/w4-wire-07` (worktree `.worktrees/w4-wire-07`).

## 1. Fontes e reconciliação

Os seis documentos de planejamento existem como arquivos **não versionados**
nos worktrees dos planejadores. As branches `orchestration/w4-wire-01` …
`06` apontam todas para o mesmo commit `0af25b5`, de modo que
`git show orchestration/w4-wire-0N:docs/W4_WIRE_0N.md` não encontra os arquivos;
a leitura foi feita diretamente nos worktrees:

| Planejador | Áreas | Rotas | Views | Padrão original de rota | Grupo de nav proposto |
| --- | --- | --- | --- | --- | --- |
| [01](../../.worktrees/w4-wire-01/docs/W4_WIRE_01.md) | 01–04 | 20 | 4 | `/api/w3/<nn>/<acao>` (numérico) | `forensics-w3` (`G.NAV`) |
| [02](../../.worktrees/w4-wire-02/docs/W4_WIRE_02.md) | 05–08 | 18 | 4 | `/api/w3/<slug>/<acao>` | `Forense local` (`G.EXTRA_VIEWS`) |
| [03](../../.worktrees/w4-wire-03/docs/W4_WIRE_03.md) | 09–12 | 5 | 4 | `/api/local/...` | `Configurações`/`ops` (`G.EXTRA_VIEWS`) |
| [04](../../.worktrees/w4-wire-04/docs/W4_WIRE_04.md) | 13–16 | 34 | 7 | `/api/<dominio>/<acao>` | `attackSurface` (`G.NAV`) |
| [05](../../.worktrees/w4-wire-05/docs/W4_WIRE_05.md) | 17–20 | 20 | 4 | `/api/w3/<nn>/<acao>` (numérico) | `response-w3` (`G.NAV`) |
| [06](../../.worktrees/w4-wire-06/docs/W4_WIRE_06.md) | 21–24 | 10 | 3 | `/api/<dominio>/<acao>` | `Configurações` (`G.EXTRA_VIEWS`) |
| **Total** | **24 áreas** | **107** | **26** | — | **1 grupo (unificado, §4)** |

Áreas 22 (ingestão) e 23 (UX) não têm módulo novo no snapshot: **0 rotas e 0
views adicionais**, conforme decisão explícita do planejador 06.

**Pré-requisitos de implementação (fora desta missão):** os módulos W3 ainda não
estão na baseline `0af25b5`. Antes de tocar em `api.py`/`web/`, integrar as
sub-branches e resolver as colisões sinalizadas: `detection_lifecycle.py`
(18a vs. 18b), `vuln_lifecycle.py` (13b vs. 13c), `supply_chain.py` (14a vs.
14b) e `cloud_posture.py` (09a/09b/09c). Enquanto a colisão não for resolvida,
a rota dependente falha fechado (`404`/`501`) — nunca escolhe uma implementação
arbitrária.

## 2. Naming canônico

**Formato único:** `/api/w3/<area>/<acao>`.

- `<area>` = slug semântico em kebab-case, da lista fechada da §2.1. O código
  numérico da Onda 3 (`01`…`24`) é mantido **apenas como metadado** no catálogo
  (`area_code`), nunca no caminho: números são opacos e os planejadores 02/03/04/06
  já usavam nomes.
- `<acao>` = verbo/substantivo em kebab-case, também fechado por área
  (`catalog`, `status`, `parse`, `compare`, `inspect`, `analyze`, `review`, …).
- `GET` exclusivamente para catálogos/status; `POST` para execução. Nenhuma rota
  aceita nome de módulo, nome de função, `mode`, `op` ou `check` livre: todos são
  IDs de tabelas whitelist no servidor. Sem `eval`, `getattr`/`importlib`
  dirigidos pelo cliente.
- Os caminhos antigos dos planejadores 03/04/06 **não são registrados como
  aliases**. A coluna "Origem" do mapa (§3) é apenas rastreabilidade; o catálogo
  de cada área pode incluir o campo `legacy` para auditoria.
- Envelope unificado (reconcilia as variantes dos seis planos): sucesso
  `{"area": "<slug>", "area_code": "NN", "op": "<id>", "result": <projeção>,
  "notes": [...], "truncated": false, "limits": {...}}`; erro
  `{"error": "***", "code": "VALIDATION_ERROR|FORBIDDEN|404|413|415|500"}` via
  `_error()` → `mask_secrets()`. Loopback (`_allowed_local_request`),
  `Cache-Control: no-store`, `nosniff`, CSP inalterada, sem DB, sem
  `record_activity`, sem estado entre requisições.

### 2.1 Áreas e slugs (24 códigos → 26 slugs)

| Código | Slug canônico | Bloco | Módulos W3 | Rotas | Views |
| --- | --- | --- | --- | --- | --- |
| 01 | `acquisition` | 01 | `forensic_acquisition`, `acquisition_workflow`, `acquisition_ops` | 6 | `w3Acq` |
| 02 | `partitions` | 01 | `partition_tables` (já na baseline) | 2 | `w3Part` |
| 03 | `windows` | 01 | `windows_forensics`, `windows_artifacts_ext`, `windows_artifacts_advanced` | 6 | `w3Win` |
| 04 | `unix` | 01 | `unix_artifacts`, `unix_artifacts_ext` | 6 | `w3Unix` |
| 05 | `macos` | 02 | `macos_forensics_extra`, `macos_inventory` | 4 | `w3Macos` |
| 06 | `browser` | 02 | `browser_local_artifacts`, `browser_profile_artifacts`, `local_app_artifacts` | 5 | `w3Browser` |
| 07 | `mobile` | 02 | `mobile_diagnostics`, `mobile_backup` | 5 | `w3Mobile` |
| 08 | `documents` | 02 | `document_containers` | 4 | `w3Documents` |
| 09 | `cloud` | 03 | `cloud_posture`, `cloud_audit` | 1 + catálogo global | `w3CloudAudit` |
| 10 | `containers` | 03 | `cloud_native_audit`, `k8s_audit`, `oci_inventory` | 1 | `w3ContainerAudit` |
| 11 | `network` | 03 | `network_packets`, `net_protocol_forensics`, `capture_review`, `pcap_offline` | 1 | `w3NetworkReview` |
| 12 | `protocols` | 03 | `corporate_protocols`, `industrial_protocols`, `industrial_net`, `smb_parser` | 1 | `w3ProtocolReview` |
| 13 | `vuln-context`, `vuln-lifecycle` | 04 | `vuln_context`, `vuln_lifecycle` | 4 + 5 | `w3VulnContext`, `w3VulnLifecycle` |
| 14 | `sbom`, `supply-chain` | 04 | `supply_chain` | 4 + 7 | `w3Sbom`, `w3SupplyChain` |
| 15 | `code-audit`, `iac-audit` | 04 | `code_iac_audit`, `iac_code_audit` | 5 + 5 | `w3CodeAudit`, `w3IacAudit` |
| 16 | `reverse-static` | 04 | `reverse_static` | 4 | `w3ReverseStatic` |
| 17 | `malware` | 05 | `malware_triage`, `static_triage` | 5 | `w3Malware` |
| 18 | `detection` | 05 | `detection_lifecycle` (colisão 18a/18b) | 5 | `w3Detection` |
| 19 | `hunt` | 05 | `hunt_timeline`, `temporal_hunt`, `hunt_workbench` | 5 | `w3Hunt` |
| 20 | `incident` | 05 | `ir_dossier`, `incident_ops` | 5 | `w3Incident` |
| 21 | `privacy`, `governance` | 06 | `data_governance`, `privacy_governance` | 5 + 3 | `w3Privacy`, `w3Governance` |
| 22 | — (ingestão) | 06 | nenhum delta | 0 | 0 |
| 23 | — (UX) | 06 | nenhum delta | 0 | 0 |
| 24 | `reliability` | 06 | `runtime_reliability` | 2 | `w3Reliability` |

## 3. Mapa consolidado de rotas (107)

Legenda da coluna "Origem": `Pnn:<rota>` identifica o planejador e o caminho
proposto quando ele difere do canônico; `=` indica que o caminho já era canônico.

### 3.1 Bloco 01 — forense local (20 rotas, 4 views)

| # | Método | Rota canônica | Handler | Origem |
| --- | --- | --- | --- | --- |
| 1 | GET | `/api/w3/acquisition/catalog` | `api_w3_acquisition_catalog` | P01:`/api/w3/01/catalog` |
| 2 | POST | `/api/w3/acquisition/preflight` | `api_w3_acquisition_preflight` | P01:`/api/w3/01/preflight` |
| 3 | POST | `/api/w3/acquisition/inspect` | `api_w3_acquisition_inspect` | P01:`/api/w3/01/inspect` |
| 4 | POST | `/api/w3/acquisition/plan` | `api_w3_acquisition_plan` | P01:`/api/w3/01/plan` |
| 5 | POST | `/api/w3/acquisition/verify` | `api_w3_acquisition_verify` | P01:`/api/w3/01/verify` |
| 6 | POST | `/api/w3/acquisition/custody` | `api_w3_acquisition_custody` | P01:`/api/w3/01/custody` |
| 7 | GET | `/api/w3/partitions/catalog` | `api_w3_partitions_catalog` | P01:`/api/w3/02/catalog` |
| 8 | POST | `/api/w3/partitions/inspect` | `api_w3_partitions_inspect` | P01:`/api/w3/02/inspect` |
| 9 | GET | `/api/w3/windows/catalog` | `api_w3_windows_catalog` | P01:`/api/w3/03/catalog` |
| 10 | POST | `/api/w3/windows/events` | `api_w3_windows_events` | P01:`/api/w3/03/events` |
| 11 | POST | `/api/w3/windows/artifacts` | `api_w3_windows_artifacts` | P01:`/api/w3/03/artifacts` |
| 12 | POST | `/api/w3/windows/registry` | `api_w3_windows_registry` | P01:`/api/w3/03/registry` |
| 13 | POST | `/api/w3/windows/system` | `api_w3_windows_system` | P01:`/api/w3/03/system` |
| 14 | POST | `/api/w3/windows/coverage` | `api_w3_windows_coverage` | P01:`/api/w3/03/coverage` |
| 15 | GET | `/api/w3/unix/catalog` | `api_w3_unix_catalog` | P01:`/api/w3/04/catalog` |
| 16 | POST | `/api/w3/unix/auth` | `api_w3_unix_auth` | P01:`/api/w3/04/auth` |
| 17 | POST | `/api/w3/unix/packages` | `api_w3_unix_packages` | P01:`/api/w3/04/packages` |
| 18 | POST | `/api/w3/unix/services` | `api_w3_unix_services` | P01:`/api/w3/04/services` |
| 19 | POST | `/api/w3/unix/network` | `api_w3_unix_network` | P01:`/api/w3/04/network` |
| 20 | POST | `/api/w3/unix/kernel` | `api_w3_unix_kernel` | P01:`/api/w3/04/kernel` |

### 3.2 Bloco 02 — artefatos de host (18 rotas, 4 views)

| # | Método | Rota canônica | Handler | Origem |
| --- | --- | --- | --- | --- |
| 21 | GET | `/api/w3/macos/catalog` | `api_w3_macos_catalog` | P02:`?section=…` (query preservada) |
| 22 | POST | `/api/w3/macos/parse` | `api_w3_macos_parse` | P02:= |
| 23 | POST | `/api/w3/macos/compare` | `api_w3_macos_compare` | P02:= |
| 24 | POST | `/api/w3/macos/inspect-copy` | `api_w3_macos_inspect_copy` | P02:= |
| 25 | GET | `/api/w3/browser/catalog` | `api_w3_browser_catalog` | P02:`?section=…` |
| 26 | POST | `/api/w3/browser/parse` | `api_w3_browser_parse` | P02:= |
| 27 | POST | `/api/w3/browser/compare` | `api_w3_browser_compare` | P02:= |
| 28 | POST | `/api/w3/browser/inspect-copy` | `api_w3_browser_inspect_copy` | P02:= |
| 29 | POST | `/api/w3/browser/bundle` | `api_w3_browser_bundle` | P02:= |
| 30 | GET | `/api/w3/mobile/catalog` | `api_w3_mobile_catalog` | P02:`?section=…` |
| 31 | POST | `/api/w3/mobile/parse` | `api_w3_mobile_parse` | P02:= |
| 32 | POST | `/api/w3/mobile/compare` | `api_w3_mobile_compare` | P02:= |
| 33 | POST | `/api/w3/mobile/inspect-copy` | `api_w3_mobile_inspect_copy` | P02:= |
| 34 | POST | `/api/w3/mobile/mask` | `api_w3_mobile_mask` | P02:= |
| 35 | POST | `/api/w3/documents/classify` | `api_w3_documents_classify` | P02:= |
| 36 | POST | `/api/w3/documents/pdf` | `api_w3_documents_pdf` | P02:= |
| 37 | POST | `/api/w3/documents/ooxml` | `api_w3_documents_ooxml` | P02:= |
| 38 | POST | `/api/w3/documents/odf` | `api_w3_documents_odf` | P02:= |

### 3.3 Bloco 03 — nuvem, contêineres, rede e protocolos (5 rotas, 4 views)

| # | Método | Rota canônica | Handler | Origem |
| --- | --- | --- | --- | --- |
| 39 | GET | `/api/w3/checks/catalog` | `api_w3_checks_catalog` | P03:`GET /api/local/checks?area=09\|10\|11\|12` |
| 40 | POST | `/api/w3/cloud/analyze` | `api_w3_cloud_analyze` | P03:`POST /api/local/cloud/analyze` |
| 41 | POST | `/api/w3/containers/analyze` | `api_w3_containers_analyze` | P03:`POST /api/local/containers/analyze` |
| 42 | POST | `/api/w3/network/analyze` | `api_w3_network_analyze` | P03:`POST /api/local/network/analyze` |
| 43 | POST | `/api/w3/protocols/analyze` | `api_w3_protocols_analyze` | P03:`POST /api/local/protocols/analyze` |

O registro `id = "<area>:<modulo>:<funcao>"` do P03 é mantido como valor de
`op` (namespace por área+módulo), resolvido em tabela fixa; `?area=` do catálogo
passa a ser filtro opcional em `/api/w3/checks/catalog`.

### 3.4 Bloco 04 — superfície de ataque (34 rotas, 7 views)

| # | Método | Rota canônica | Handler | Origem |
| --- | --- | --- | --- | --- |
| 44 | GET | `/api/w3/vuln-context/status` | `api_vuln_context_status` | P04:`/api/vuln-context/status` |
| 45 | POST | `/api/w3/vuln-context/identifiers` | `api_vuln_context_identifiers` | P04:= |
| 46 | POST | `/api/w3/vuln-context/scoring` | `api_vuln_context_scoring` | P04:= |
| 47 | POST | `/api/w3/vuln-context/decisions` | `api_vuln_context_decisions` | P04:= |
| 48 | GET | `/api/w3/vuln-lifecycle/status` | `api_vuln_lifecycle_status` | P04:= |
| 49 | POST | `/api/w3/vuln-lifecycle/imports` | `api_vuln_lifecycle_imports` | P04:= |
| 50 | POST | `/api/w3/vuln-lifecycle/matching` | `api_vuln_lifecycle_matching` | P04:= |
| 51 | POST | `/api/w3/vuln-lifecycle/remediation` | `api_vuln_lifecycle_remediation` | P04:= |
| 52 | POST | `/api/w3/vuln-lifecycle/review` | `api_vuln_lifecycle_review` | P04:= |
| 53 | GET | `/api/w3/sbom/status` | `api_sbom_analysis_status` | P04:`/api/sbom-analysis/status` |
| 54 | POST | `/api/w3/sbom/inventory` | `api_sbom_analysis_inventory` | P04:`/api/sbom-analysis/inventory` |
| 55 | POST | `/api/w3/sbom/licenses` | `api_sbom_analysis_licenses` | P04:`/api/sbom-analysis/licenses` |
| 56 | POST | `/api/w3/sbom/trust` | `api_sbom_analysis_trust` | P04:`/api/sbom-analysis/trust` |
| 57 | GET | `/api/w3/supply-chain/status` | `api_supply_chain_status` | P04:= |
| 58 | POST | `/api/w3/supply-chain/workflows` | `api_supply_chain_workflows` | P04:= |
| 59 | POST | `/api/w3/supply-chain/manifests` | `api_supply_chain_manifests` | P04:= |
| 60 | POST | `/api/w3/supply-chain/dependencies` | `api_supply_chain_dependencies` | P04:= |
| 61 | POST | `/api/w3/supply-chain/notices` | `api_supply_chain_notices` | P04:= |
| 62 | POST | `/api/w3/supply-chain/origins` | `api_supply_chain_origins` | P04:= |
| 63 | POST | `/api/w3/supply-chain/inventories` | `api_supply_chain_inventories` | P04:= |
| 64 | GET | `/api/w3/code-audit/status` | `api_code_audit_status` | P04:= |
| 65 | POST | `/api/w3/code-audit/import` | `api_code_audit_import` | P04:= |
| 66 | POST | `/api/w3/code-audit/baseline` | `api_code_audit_baseline` | P04:= |
| 67 | POST | `/api/w3/code-audit/terraform` | `api_code_audit_terraform` | P04:= |
| 68 | POST | `/api/w3/code-audit/cloud` | `api_code_audit_cloud` | P04:= |
| 69 | GET | `/api/w3/iac-audit/status` | `api_iac_audit_status` | P04:= |
| 70 | POST | `/api/w3/iac-audit/manifests` | `api_iac_audit_manifests` | P04:= |
| 71 | POST | `/api/w3/iac-audit/dependencies` | `api_iac_audit_dependencies` | P04:= |
| 72 | POST | `/api/w3/iac-audit/secrets` | `api_iac_audit_secrets` | P04:= |
| 73 | POST | `/api/w3/iac-audit/review` | `api_iac_audit_review` | P04:= |
| 74 | GET | `/api/w3/reverse-static/status` | `api_reverse_static_status` | P04:= |
| 75 | POST | `/api/w3/reverse-static/annotations` | `api_reverse_static_annotations` | P04:= |
| 76 | POST | `/api/w3/reverse-static/functions` | `api_reverse_static_functions` | P04:= |
| 77 | POST | `/api/w3/reverse-static/binaries` | `api_reverse_static_binaries` | P04:= |

### 3.5 Bloco 05 — resposta a ameaças (20 rotas, 4 views)

| # | Método | Rota canônica | Handler | Origem |
| --- | --- | --- | --- | --- |
| 78 | GET | `/api/w3/malware/catalog` | `api_w3_malware_catalog` | P05:`/api/w3/17/catalog` |
| 79 | POST | `/api/w3/malware/strings` | `api_w3_malware_strings` | P05:`/api/w3/17/strings` |
| 80 | POST | `/api/w3/malware/structure` | `api_w3_malware_structure` | P05:`/api/w3/17/structure` |
| 81 | POST | `/api/w3/malware/metadata` | `api_w3_malware_metadata` | P05:`/api/w3/17/metadata` |
| 82 | POST | `/api/w3/malware/signals` | `api_w3_malware_signals` | P05:`/api/w3/17/signals` |
| 83 | GET | `/api/w3/detection/catalog` | `api_w3_detection_catalog` | P05:`/api/w3/18/catalog` |
| 84 | POST | `/api/w3/detection/tests` | `api_w3_detection_tests` | P05:`/api/w3/18/tests` |
| 85 | POST | `/api/w3/detection/convert` | `api_w3_detection_convert` | P05:`/api/w3/18/convert` |
| 86 | POST | `/api/w3/detection/state` | `api_w3_detection_state` | P05:`/api/w3/18/state` |
| 87 | POST | `/api/w3/detection/content` | `api_w3_detection_content` | P05:`/api/w3/18/content` |
| 88 | GET | `/api/w3/hunt/catalog` | `api_w3_hunt_catalog` | P05:`/api/w3/19/catalog` |
| 89 | POST | `/api/w3/hunt/timeline` | `api_w3_hunt_timeline` | P05:`/api/w3/19/timeline` |
| 90 | POST | `/api/w3/hunt/coverage` | `api_w3_hunt_coverage` | P05:`/api/w3/19/coverage` |
| 91 | POST | `/api/w3/hunt/temporal` | `api_w3_hunt_temporal` | P05:`/api/w3/19/temporal` |
| 92 | POST | `/api/w3/hunt/bench` | `api_w3_hunt_bench` | P05:`/api/w3/19/bench` |
| 93 | GET | `/api/w3/incident/catalog` | `api_w3_incident_catalog` | P05:`/api/w3/20/catalog` |
| 94 | POST | `/api/w3/incident/dossier` | `api_w3_incident_dossier` | P05:`/api/w3/20/dossier` |
| 95 | POST | `/api/w3/incident/checks` | `api_w3_incident_checks` | P05:`/api/w3/20/checks` |
| 96 | POST | `/api/w3/incident/ops` | `api_w3_incident_ops` | P05:`/api/w3/20/ops` |
| 97 | POST | `/api/w3/incident/closure` | `api_w3_incident_closure` | P05:`/api/w3/20/closure` |

### 3.6 Bloco 06 — privacidade, governança e confiabilidade (10 rotas, 3 views)

| # | Método | Rota canônica | Handler | Origem |
| --- | --- | --- | --- | --- |
| 98 | GET | `/api/w3/privacy/sharing-policy` | `api_w3_privacy_sharing_policy` | P06:`/api/privacy/sharing-policy` |
| 99 | GET | `/api/w3/privacy/jurisdictions` | `api_w3_privacy_jurisdictions` | P06:`/api/privacy/jurisdictions` |
| 100 | GET | `/api/w3/privacy/telemetry` | `api_w3_privacy_telemetry` | P06:`/api/privacy/telemetry` |
| 101 | POST | `/api/w3/privacy/plugin-assess` | `api_w3_privacy_plugin_assess` | P06:`/api/privacy/plugin-assess` |
| 102 | GET | `/api/w3/privacy/demo-dataset` | `api_w3_privacy_demo_dataset` | P06:`/api/privacy/demo-dataset` |
| 103 | POST | `/api/w3/governance/retention-check` | `api_w3_governance_retention_check` | P06:`/api/governance/retention-check` |
| 104 | POST | `/api/w3/governance/secret-preview` | `api_w3_governance_secret_preview` | P06:`/api/governance/secret-preview` |
| 105 | GET | `/api/w3/governance/vault-status` | `api_w3_governance_vault_status` | P06:`/api/governance/vault-status` |
| 106 | GET | `/api/w3/reliability/diagnostic` | `api_w3_reliability_diagnostic` | P06:`/api/reliability/diagnostic` |
| 107 | GET | `/api/w3/reliability/integrity` | `api_w3_reliability_integrity` | P06:`/api/reliability/integrity` |

**Total:** 26 `GET` + 81 `POST` = **107 rotas**, nenhuma colisão de caminho
(observar `/api/w3/unix/network` vs. `/api/w3/network/analyze`, namespaces
distintos).

## 4. Navegação única em `web/app.js`

Os planejadores propuseram cinco grupos diferentes. A consolidação usa **um
único grupo** no dock e um único rótulo de grupo na paleta:

```js
// único acréscimo em G.NAV (entre "records" e "analysis")
{
  key: "w3", label: "Análises W3", icon: "radar",
  items: [
    { view: "w3Acq",        label: "Aquisição / forense",  icon: "evidence" },
    { view: "w3Macos",      label: "Artefatos de host",    icon: "files" },
    { view: "w3CloudAudit", label: "Nuvem / infra",        icon: "globe" },
    { view: "w3Sbom",       label: "Superfície de ataque", icon: "activity" },
    { view: "w3Malware",    label: "Resposta",             icon: "radar" },
    { view: "w3Privacy",    label: "Privacidade / governança", icon: "settings" },
  ],
}
```

As outras **20 views** entram em `G.EXTRA_VIEWS` com
`group: "Análises W3"` e `home` apontando para o representante do seu bloco
(`w3Acq`, `w3Macos`, `w3CloudAudit`, `w3Sbom`, `w3Malware` ou `w3Privacy`).
Nenhum campo `module`: são analisadores puros/offline, não módulos gerenciados.
`G.ALL_VIEWS`, `G.VIEW_LABELS`, `G.VIEW_GROUPS`, abas e paleta continuam sendo
derivados automaticamente — nenhuma segunda lista é mantida.

Views canônicas (26; entre parênteses, o nome usado pelo planejador):

| Bloco | Views |
| --- | --- |
| 01 | `w3Acq`, `w3Part`, `w3Win`, `w3Unix` |
| 02 | `w3Macos`, `w3Browser`, `w3Mobile`, `w3Documents` |
| 03 | `w3CloudAudit` (`cloudAudit`), `w3ContainerAudit` (`containerAudit`), `w3NetworkReview` (`networkReview`), `w3ProtocolReview` (`protocolReview`) |
| 04 | `w3VulnContext`, `w3VulnLifecycle`, `w3Sbom` (`sbom`), `w3SupplyChain`, `w3CodeAudit`, `w3IacAudit`, `w3ReverseStatic` |
| 05 | `w3Malware`, `w3Detection`, `w3Hunt`, `w3Incident` |
| 06 | `w3Privacy` (`privacy`), `w3Governance` (`governance`), `w3Reliability` (`reliability`) |

## 5. `web/views-w3.js` único, com views sob demanda

Os planejadores descreveram **17 arquivos novos distintos** (P01: 4, P02: 4,
P03: 1 compartilhado, P04: 1 compartilhado, P05: 4, P06: 3; o padrão
"4 arquivos por planejador" daria 24). A proposta unificada substitui todos
eles por **um único** `web/views-w3.js`:

- Uma tag `<script src="/views-w3.js" defer>` em `web/index.html`, depois de
  `app.js`/`views-utilities.js` e antes de `assistant.js`, e uma entrada em
  `_STATIC_FILES` (`text/javascript; charset=utf-8`). Nenhum CSS novo.
- JavaScript clássico em `window.GARBAGE`, IIFE `"use strict"`. Sem módulos ES,
  `import()`, CDN, `eval`, `innerHTML`, `fetch` cross-origin ou dependência nova.
  CSP `script-src 'self'` permanece.
- Manifesto estático e minsculo no topo do arquivo:
  `G.W3.areas[slug] = {code, view, routes}` e
  `G.W3.catalogs = Object.create(null)`. As 26 entradas de `G.views` são
  **wrappers finos** — `(root, params) => G.W3.mount(viewKey, root, params)` —
  registrados sem tocar no DOM.

### Estratégia lazy (sem inchar o bundle)

1. **Carregamento:** um único asset em vez de 17–24 `<script>`; nada é
   renderizado, buscado ou formatado no carregamento do script.
2. **Montagem sob demanda:** `route()` do `app.js` chama apenas o wrapper da
   view ativa; `G.W3.mount()` resolve o slug da área pelo manifesto e chama
   `G.W3.ensure()` uma vez por área.
3. **Catálogo sob demanda e em cache:** o primeiro acesso a uma área faz
   `GET /api/w3/<area>/catalog` (ou `/status`); o resultado fica em
   `G.W3.catalogs[area]` somente na memória da sessão. Nenhuma outra view
   busca catálogo até ser aberta.
4. **UI gerada por metadados:** um único renderizador genérico lê `ops`,
   `args`, `limits`, `route` e `summary` do catálogo e monta seletor de `op`,
   formulário, painel de resultado, `notes` e badge de `truncated` com
   `el()`/`panel()`/`pageHeader()`/`api()`/`inlineError()`/`toast()`/
   `loadingBlock()`. Não há tabela de campos duplicada por view — função nova
   no backend aparece na tela sem editar JavaScript (atende "sempre atualize
   as novas funções no HTML").
5. **Trabalho diferido:** requisições `POST` e renderização de tabela só
   acontecem após ação explícita do operador ("Executar"/"Analisar"); batches
   e abas internas são construídos na primeira ativação.
6. **Sem estado persistente:** cache é memória de processo no navegador;
   nada em `localStorage`, nenhum download implícito, nenhum replay automático.

Resultado: 26 renderizadores e 107 rotas servidos por **1 arquivo** e
**1 catálogo por área**, em vez de dezenas de arquivos com formulários e
tabelas repetidos.

## 6. Segurança consolidada (interseção dos seis planos)

- **Nunca aceitar do cliente:** `path`, `directory`, `base_dir`, `output_dir`,
  `root`, `database`, `file`, `stream`, `reader`, `sink`, `query_text`,
  `predicate_source`, `executor`, `clock`, `now`, `as_of`, `authorized`,
  `key`, `private_key`, `sql`, `params`, `url`, `uri`, `registry`, `endpoint`,
  `include_raw`, `include_script_text`, `include_command_text`, `include_values`,
  `include_names`. Rótulos são opacos: `/`, `..`, `~`, `file://`, UNC, absolutos
  e NUL rejeitados. Arquivos só por `content_base64`/`bundle` validado, em
  diretório `0700` por requisição, removido em `finally`.
- **Nunca expor:** execução/detonação de amostra, `subprocess`, `eval`,
  `exec`, `compile`, sockets, download de catálogo, SDK de nuvem, mutação de
  cofre, aprovação/ativação de plugin, escrita em DB/disco, helpers de fixture,
  funções de limpeza/pruning, listagem de payload de fila, captura ao vivo,
  construtores de comando industrial.
- **Mascaramento:** `mask_secrets()` no erro e `sanitize_log()` no stderr;
  projeção allowlist por `op` + deny-list recursiva (segredos, PII, `raw`,
  `line`, `payload`, `content`, `*_b64`); pessoas viram contadores; nenhuma
  resposta devolve a entrada do operador; views usam `textContent`.
- **Limites:** corpo 1–12 MiB por rota conforme o bloco; inteiros com teto
  servidor (`min(cliente, módulo)`), `limit` ≤ 1000, `offset` ≤ 1.000.000;
  base64 estrito; ZIP sem symlink/`../`; truncamento sempre anunciado com
  `truncated: true`, `notes`, `total` e `cap`. Sem throttle externo (nenhuma
  dependência nova).
- **Não-objetivos (regra do branch):** sem rede, dependências, migração de
  schema, novo `module_id`, `record_activity`, alteração em `api.py`/`web/`
  nesta missão, nem edição de `README.md`, `TESTING.md`, `ARCHITECTURE.md`,
  `API_REFERENCE.md`, `ROADMAP.md`, `DATABASE_SCHEMA.md`, `INSTALLATION.md`,
  `PLANO_OSINT*.md`, `DEVELOPMENT_STATUS.md`. Sem merge.

## 7. Ordem de implementação (próxima missão, fora deste branch)

1. Integrar as sub-branches W3 e resolver as quatro colisões de módulos (§1).
2. Adicionar ao `ROUTES` as 107 entradas do §3, com os limites por rota e as
   tabelas `OPS/ARGS/PROJECTION` (blocos 01/02/05), o registro
   `local_checks` (bloco 03) e os enums fechados de `mode` (blocos 04/06).
3. Criar `web/views-w3.js` (§5), registrá-lo em `_STATIC_FILES` e em
   `web/index.html`, e aplicar o grupo único do §4 em `web/app.js`.
4. Escrever `tests/test_w4_wire_07.py`: 107 padrões em `ROUTES`; nenhuma rota
   fora de `/api/w3/`; `op`/`mode`/`check` desconhecido → 400; campos proibidos
   → 400; base64 inválido e ZIP com `../` → 400; origem não-loopback → 403;
   máscara aplicada em erro e resultado; `truncated` presente; as 26 views em
   `G.ALL_VIEWS` com renderizador em `G.views`; um único `<script>` W3 no HTML.
5. Gates locais: `for f in web/*.js; do node --check "$f"; done`,
   `python3 -m unittest tests.test_ui_assets tests.test_ui_wiring -v` e a suíte
   completa. Nenhuma rede.

## 8. Resumo para o orquestrador

- **Rotas consolidadas:** 107 (26 GET + 81 POST), todas renomeadas para
  `/api/w3/<area>/<acao>`; 26 slugs cobrindo os 22 códigos W3 com exposição
  (22 e 23 não têm módulo novo).
- **Views consolidadas:** 26 (6 no dock + 20 em `G.EXTRA_VIEWS`), um único
  grupo `Análises W3` em `G.NAV`.
- **Arquivos de view:** 17 propostos (24 no padrão 4-por-planejador) → **1**
  `web/views-w3.js`.
- **Estratégia:** lazy por wrapper + catálogo por área carregado e cacheado no
  primeiro acesso + renderizador genérico orientado por metadados; sem módulos
  ES, `eval`, CDN, dependências ou novos assets além do único arquivo.
- **Bloqueios:** módulos W3 fora da baseline e colisões 18a/18b, 13b/13c,
  14a/14b, 09a/b/c devem ser resolvidos antes da implementação.
- Nenhum código de produção alterado; nenhum documento protegido editado;
  nenhum merge.
