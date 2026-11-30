# W4 — Auditoria 09: duplicidade e consistência de APIs da Onda 3

Escopo: os 60 branches `orchestration/w3-*` comparados com `orchestration/wave-3`.
44 branches possuem alterações; 16 estão vazios (sem commits além da base). Foram
analisados **44 módulos novos** em `garbage_intel/`, seus 44 documentos `docs/W3_*.md`
e os **122 arquivos `.py` do core** existentes em `orchestration/wave-3`.

Método (somente leitura, sem rede e sem dependências externas):

```sh
git -C "…/Garbage" diff orchestration/wave-3..orchestration/w3-XX --name-only
git -C "…/Garbage" show <branch>:<caminho>
```

Cada arquivo foi parseado com `ast` da biblioteca padrão: funções e classes públicas
(`def`/`class` sem `_`), primeira linha da docstring e `__all__`. Nas docs, toda
chamada entre crases (`nome(`) foi confrontada com funções, classes, métodos e
`__all__` do módulo correspondente, e depois com o core para separar
referências cross-module de erros reais. **Nenhum código foi modificado.**

## Resultado consolidado

| Categoria | Achados |
| --- | --- |
| (a) Mesmo nome público em módulos diferentes | **12** nomes (7 modelos de dados conflitantes + 5 funções com semântica divergente) |
| (a) Mesmo caminho redefinido por vários branches com APIs disjuntas | **4** caminhos / **9** variantes de branch (crítico) |
| (b) Reimplementação de funcionalidade já existente no core | **2** confirmadas + 10 nomes públicos em comum com o core (helpers genéricos) |
| (c) Colisão de nome de arquivo de módulo com o core | **0** |
| (d) Doc `W3_*.md` citando função inexistente no próprio módulo | **0** genuínos (26 candidatos brutos resolvidos) |

**Total: 16 colisões de API (4 de caminho + 12 de nome) + 2 reimplementações.**
Nenhum branch W3 toca `garbage_intel/__init__.py`, portanto não há colisão por
re-export — o risco é de mesclagem (perda de funções) e de confusão de API.

## (a) Conflitos de nome e redefinições de caminho

### Crítico — quatro módulos com o mesmo caminho e APIs completamente disjuntas

| Caminho | Branches | Interseção de funções | Problema / Sugestão |
| --- | --- | --- | --- |
| `garbage_intel/cloud_posture.py` | `w3-09a` (17 funções), `w3-09b` (19), `w3-09c` (19) | **0** entre cada par | Cada branch entrega um módulo AWS / Azure+GCP / OCI+CSPM distinto com o mesmo nome de arquivo. Mesclar um apaga os outros. Sugestão: renomear para `cloud_posture_aws.py`, `cloud_posture_azure_gcp.py`, `cloud_posture_oci.py` (ou fundir num único módulo com as 55 funções) antes de integrar. |
| `garbage_intel/vuln_lifecycle.py` | `w3-13b` (29 funções, 27 classes), `w3-13c` (25, 12) | **0** funções e **0** classes | `13b` cobre dependências/SBOM e ciclo de vida; `13c` cobre OSV/GHSA/VEX e versionamento. Sugestão: separar em `vuln_dependency_lifecycle.py` e `vuln_advisory_lifecycle.py`, ou fundir preservando os dois conjuntos. |
| `garbage_intel/supply_chain.py` | `w3-14a` (30 funções, 39 classes), `w3-14b` (27, 37) | **0** funções e **0** classes | `14a` é SBOM/attestation/provenance; `14b` é CI/CD, lockfiles e origem de componentes. Sugestão: `sbom_provenance.py` + `ci_supply_chain.py`. |
| `garbage_intel/detection_lifecycle.py` | `w3-18a` (28 funções), `w3-18b` (26) | **0** | `18a` é estado de regras/alertas/suppressions; `18b` é AST, YARA, drift e pacotes de conteúdo. Sugestão: `detection_operations.py` + `detection_content.py`. |

### Nomes públicos repetidos em módulos distintos (semântica conflitante)

| Nome | Módulos (branches) | Problema | Sugestão |
| --- | --- | --- | --- |
| `Dependency` | `supply_chain.py` (14b), `ir_dossier.py` (20a), `incident_ops.py` (20b) | Três modelos incompatíveis: pacote SBOM (`name/version/ecosystem`), dependência operacional (`id/kind/declared_by_role`) e grafo de serviço (`service/depends_on/criticality`). | Renomear para `SbomDependency`, `OperationalDependency`, `ServiceDependency`. |
| `Advisory` | `vuln_context.py` (13a), `vuln_lifecycle.py` (13c) | `advisory_id/product/cve/status` vs `source/source_id/cves/aliases/affected`. Mesmo conceito, esquemas distintos. | Unificar num único modelo canônico em `vuln_context.py` e reexportar. |
| `RetentionPolicy` | `acquisition_ops.py` (01c), `data_governance.py` (21b) | `case_id/raw_days/working_copy_days` vs `logs_days/evidence_days/derived_days`. | `AcquisitionRetentionPolicy` e `DataRetentionPolicy`. |
| `HuntEvent` | `hunt_timeline.py` (19a), `hunt_workbench.py` (19c) | Evento com `precision/timezone/fields` vs evento com `timestamp/timezone` validados. | `TimelineEvent` e `WorkbenchEvent`, ou modelo único. |
| `Statement` | `ir_dossier.py` (20a), `incident_ops.py` (20b) | `kind/text/at` (fato/hipótese) vs `title/body/approved_by_role` (texto institucional aprovado). | `DossierStatement` e `ApprovedStatement`. |
| `DependencyNode` | `vuln_lifecycle.py` (13b), `supply_chain.py` (14a) | `kind/key/label/attributes` vs `ref/label/children/parents/declared`. | `VulnDependencyNode` e `SbomDependencyNode`. |
| `IndexEntry` | `supply_chain.py` (14b), `hunt_workbench.py` (19c) | Índice de componente (`purl/projects/reuse_count`) vs índice de caça (`entry_id/query_id/tags`). | `ComponentIndexEntry` e `HuntIndexEntry`. |
| `to_json` | `forensic_acquisition.py` (01a), `acquisition_workflow.py` (01b) | Mesmo nome, escopos diferentes: "qualquer registro do módulo" vs "registro de workflow". | `acquisition_to_json` / `workflow_to_json`, ou método `.to_json()` nos registros. |
| `verify_package` | `acquisition_ops.py` (01c), `detection_lifecycle.py` (18b) | Verificação de pacote de aquisição (stdlib) vs de pacote de detecção (hashes + base local). | `verify_acquisition_package` / `verify_detection_package`. |
| `analyze_compose` | `cloud_native_audit.py` (10a), `iac_code_audit.py` (15b) | Sobreposição: normalizar/validar Compose vs portas e volumes publicados. | Fundir em `compose_audit.py` com uma única API. |
| `coverage_report` | `mobile_backup.py` (07b), `vuln_lifecycle.py` (13b) | Cobertura de artifacts móveis vs cobertura de ativos no inventário. | `backup_coverage_report` / `vuln_coverage_report`. |
| `sqlite_integrity` | `local_app_artifacts.py` (06c), `runtime_reliability.py` (24a) | Integridade de cópia de artifact vs `PRAGMA integrity_check` em conexão read-only. | `artifact_sqlite_integrity` / `check_sqlite_integrity`. |

## (b) Reimplementação de código já existente no core

| Módulo novo | Código do core | Problema / Sugestão |
| --- | --- | --- |
| `ir_dossier.py` (20a), `incident_ops.py` (20b) | `incident_model.py` (`build_checklist`, `to_json`) | `build_collection_checklist()` repete a lógica idempotente de materialização de checklist do core (mesma docstring e estrutura); `to_json()` é idêntico ao de `incident_model.py`, `ir_dossier.py` e `incident_ops.py`. Sugestão: extrair helper compartilhado em `incident_model.py` e chamar a partir dos módulos novos. |
| `acquisition_workflow.py` (01b), `hunt_workbench.py` (19c) | `acquisition.py` (`to_json`), `hunt_notebook.py` (`to_json`) | Serializadores `to_json` com corpo quase idêntico ao do core; apenas a mensagem de erro muda. Sugestão: helper comum `json_records()` em `validation.py`. |
| 8 módulos | `acquisition.py`, `browser_artifacts.py`, `vuln_import.py`, `validation.py`, `pdf_revisions.py`, `cases.py`, `preservation.py`, `sniper/report.py` | 10 nomes públicos também existem no core: `from_json`, `to_json`, `redact_secrets`, `safe_path`, `Ref`, `severity_from_score`, `validate_schema`, `export_package`. São helpers genéricos; não há re-export em `__init__.py`, então o risco é apenas duplicação de manutenção. Sugestão: centralizar os helpers. |

## (c) Colisão de nomes de módulo com o core

Nenhum dos 44 arquivos novos tem basename igual a qualquer um dos 122 módulos do
core (incluindo `garbage_intel/modules/` e `garbage_intel/sniper/`), e nenhum
branch W3 altera `garbage_intel/__init__.py`. Nomes próximos mas distintos
(`cloud_posture.py`, `cloud_native_audit.py` vs `cloud_audit.py`;
`network_packets.py`, `capture_review.py` vs `pcap_offline.py`;
`macos_forensics_extra.py` vs `macos_artifacts.py`) não colidem em disco —
apenas reforçam a recomendação de (b) de evitar duplicação funcional.

## (d) Documentação `W3_*.md` x funções do próprio módulo

Não há função citada em doc que de fato não exista no módulo. Os 26 candidatos
brutos se explicam assim:

- Métodos de classes (`to_dict`, `from_dict`, `as_dict`, `initialize`, `unlock`,
  `request`, `heartbeat`) — presentes no módulo, mas não no nível superior.
- Referências cross-module com import explícito ou menção "já existe":
  `iter_packets()` (importado de `pcap_offline` em `W3_11A.md`),
  `parse_certificate()` (de `modules.x509` em `W3_11B.md`),
  `parse_fsevents()` (de `macos_artifacts`), `validate_schema()`
  (`browser_artifacts`), `dataset_manifest()` (`hunt_notebook`),
  `parse_partition_table()` (`acquisition`).
- Notação estrutural (`PAE(payloadType, payload)` em `W3_14A.md`) e callback
  fornecido pelo chamador (`probe()` em `W3_24A.md` — há parâmetros `probe` em
  `run_pipeline`/`stress_read`, mas nenhuma função `probe` no módulo).

Sugestão opcional de clareza: em `W3_24A.md`, escrever "callback `probe`"
em vez de "`probe()`", para não sugerir uma API do módulo.

## As 10 principais

Ordenadas por risco de perda de código ou de confusão de API na mesclagem:

| # | Problema | Branches / módulos | Severidade |
| --- | --- | --- | --- |
| 1 | `cloud_posture.py` com três APIs disjuntas (AWS / Azure+GCP / OCI) | `w3-09a`, `w3-09b`, `w3-09c` | Crítica |
| 2 | `vuln_lifecycle.py` com duas APIs disjuntas (dependências vs advisory/VEX) | `w3-13b`, `w3-13c` | Crítica |
| 3 | `supply_chain.py` com duas APIs disjuntas (SBOM/attestation vs CI/CD) | `w3-14a`, `w3-14b` | Crítica |
| 4 | `detection_lifecycle.py` com duas APIs disjuntas (operacional vs conteúdo) | `w3-18a`, `w3-18b` | Crítica |
| 5 | `Dependency`: três modelos incompatíveis | `w3-14b`, `w3-20a`, `w3-20b` | Alta |
| 6 | `Advisory`: dois esquemas incompatíveis | `w3-13a`, `w3-13c` | Alta |
| 7 | `RetentionPolicy`: dois esquemas incompatíveis | `w3-01c`, `w3-21b` | Alta |
| 8 | `HuntEvent`: dois modelos incompatíveis | `w3-19a`, `w3-19c` | Alta |
| 9 | `Statement`: dois modelos incompatíveis | `w3-20a`, `w3-20b` | Alta |
| 10 | `build_collection_checklist` / `to_json` reimplementam `incident_model.py` e `acquisition.py` | `w3-20a`, `w3-20b`, `w3-01b`, `w3-19c` | Média |

Não-objetivos desta auditoria: performance, cobertura de testes, segurança de
dependências (não há nenhuma),rede e alteração de código. Nenhum documento
proibido (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`, `ROADMAP`,
`DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`, `DEVELOPMENT_STATUS`) foi
modificado. Nenhum merge foi realizado; as mudanças ficam apenas neste branch.
