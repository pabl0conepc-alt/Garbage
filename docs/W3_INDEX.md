# W3_INDEX — índice da Onda 3 (60 branches / módulos)

Escopo: as 60 branches `orchestration/w3-XXa|b|c` (de `w3-01a` a `w3-24c`),
comparadas com `orchestration/wave-3` por `git diff main..orchestration/wave-3`
(`--name-status`, `--stat`) e pelos documentos `docs/W3_*.md`. Colunas:
branch de origem, módulo de código, documento, suíte de testes (contagem real
de `unittest`) e intervalo de IDs `G-xxxx` do catálogo.

Estado do tronco `orchestration/wave-3` (`9105383`): **56** dos 60 módulos estão
presentes, com seus documentos e testes. Quatro branches (`w3-16b`, `w3-16c`,
`w3-22a`, `w3-22b`) foram mescladas com `-s ours` e **não** deixaram código,
documento nem teste no tronco; seus registros abaixo foram recuperados das
branches de origem e sinalizados com ⚠. Detalhes em `docs/W7_SCAN_02.md`.

Documentação e testes são somente leitura/local, `stdlib`, offline. Nenhuma API
pública existente, `api.py`, `web/`, `db.py` ou documento protegido foi alterado
para produzir este índice.

## Área 01 — Aquisição e preservação forense

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-01a` | `garbage_intel/forensic_acquisition.py` | `W3_01A.md` | `test_w3_01a.py` (54) | G-0001–G-0017 |
| `orchestration/w3-01b` | `garbage_intel/acquisition_workflow.py` | `W3_01B.md` | `test_w3_01b.py` (28) | G-0018–G-0034 |
| `orchestration/w3-01c` | `garbage_intel/acquisition_ops.py` | `W3_01C.md` | `test_w3_01c.py` (28) | G-0035–G-0050 |

## Área 02 — Partições, sistemas de arquivos e estruturas de disco

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-02a` | `garbage_intel/filesystem_layout.py` | `W3_02A.md` | `test_w3_02a.py` (27) | G-0054–G-0075 |
| `orchestration/w3-02b` | `garbage_intel/fs_structures.py` | `W3_02B.md` | `test_w3_02b.py` (40) | G-0076–G-0100 |

G-0051–G-0053 já estavam em `partition_tables.py` e não foram duplicados.

## Área 03 — Artefatos do Windows

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-03a` | `garbage_intel/windows_forensics.py` | `W3_03A.md` | `test_w3_03a.py` (24) | G-0101–G-0117 |
| `orchestration/w3-03b` | `garbage_intel/windows_artifacts_ext.py` | `W3_03B.md` | `test_w3_03b.py` (39) | G-0118–G-0134 |
| `orchestration/w3-03c` | `garbage_intel/windows_artifacts_advanced.py` | `W3_03C.md` | `test_w3_03c.py` (33) | G-0135–G-0150 |

## Área 04 — Artefatos Unix-like (Linux/BSD/Unix)

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-04a` | `garbage_intel/unix_artifacts.py` | `W3_04A.md` | `test_w3_04a.py` (26) | G-0154–G-0175 |
| `orchestration/w3-04b` | `garbage_intel/unix_artifacts_ext.py` | `W3_04B.md` | `test_w3_04b.py` (36) | G-0176–G-0200 |

G-0151–G-0153 permanecem em `linux_artifacts.py` (`docs/LINUX_ARTIFACTS.md`).

## Área 05 — Artefatos macOS

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-05a` | `garbage_intel/macos_forensics_extra.py` | `W3_05A.md` | `test_w3_05a.py` (21) | G-0204–G-0225 |
| `orchestration/w3-05b` | `garbage_intel/macos_inventory.py` | `W3_05B.md` | `test_w3_05b.py` (36) | G-0226–G-0250 |

G-0201–G-0203 permanecem em `macos_artifacts.py`.

## Área 06 — Navegadores e aplicações locais

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-06a` | `garbage_intel/browser_local_artifacts.py` | `W3_06A.md` | `test_w3_06a.py` (21) | G-0251–G-0267 |
| `orchestration/w3-06b` | `garbage_intel/browser_profile_artifacts.py` | `W3_06B.md` | `test_w3_06b.py` (21) | G-0268–G-0284 |
| `orchestration/w3-06c` | `garbage_intel/local_app_artifacts.py` | `W3_06C.md` | `test_w3_06c.py` (21) | G-0285–G-0300 |

## Área 07 — Dispositivos móveis e backups autorizados

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-07a` | `garbage_intel/mobile_diagnostics.py` | `W3_07A.md` | `test_w3_07a.py` (27) | G-0304–G-0325 |
| `orchestration/w3-07b` | `garbage_intel/mobile_backup.py` | `W3_07B.md` | `test_w3_07b.py` (26) | G-0326–G-0350 |

G-0301–G-0303 permanecem em `mobile_artifacts.py`.

## Área 08 — Documentos e contêineres especializados

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-08a` | `garbage_intel/document_containers.py` | `W3_08A.md` | `test_w3_08a.py` (27) | G-0354–G-0375 |
| `orchestration/w3-08b` | `garbage_intel/container_formats/` | `W3_08B.md` | `test_w3_08b.py` (26) | G-0376–G-0400 |

G-0351–G-0353 permanecem em `pdf_revisions.py`.

## Área 09 — Auditoria de nuvem offline

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-09a` | `garbage_intel/cloud_posture.py` | `W3_09A.md` | `test_w3_09a.py` (37) | G-0404–G-0417 |
| `orchestration/w3-09b` | `garbage_intel/cloud_posture.py` | `W3_09B.md` | `test_w3_09b.py` (21) | G-0418–G-0434 |
| `orchestration/w3-09c` | `garbage_intel/cloud_posture.py` | `W3_09C.md` | `test_w3_09c.py` (41) | G-0435–G-0450 |

Módulo unificado com renomes `__w3_09b`/`__w3_09c` (ver `W3_CONFLICT_RESOLUTION.md`).

## Área 10 — Contêineres e Kubernetes

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-10a` | `garbage_intel/cloud_native_audit.py` | `W3_10A.md` | `test_w3_10a.py` (27) | G-0454–G-0475 |
| `orchestration/w3-10b` | `garbage_intel/k8s_audit.py` | `W3_10B.md` | `test_w3_10b.py` (47) | G-0476–G-0500 |

G-0451–G-0453 já existiam em `cloud_audit.py`.

## Área 11 — Tráfego de rede e capturas offline

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-11a` | `garbage_intel/network_packets.py` | `W3_11A.md` | `test_w3_11a.py` (19) | G-0504–G-0517 |
| `orchestration/w3-11b` | `garbage_intel/net_protocol_forensics.py` | `W3_11B.md` | `test_w3_11b.py` (45) | G-0518–G-0534 |
| `orchestration/w3-11c` | `garbage_intel/capture_review.py` | `W3_11C.md` | `test_w3_11c.py` (37) | G-0535–G-0550 |

G-0501–G-0503 permanecem em `pcap_offline.py`.

## Área 12 — Protocolos corporativos e industriais

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-12a` | `garbage_intel/corporate_protocols.py`, `industrial_protocols.py` | `W3_12A.md` | `test_w3_12a.py` (26) | G-0554–G-0575 |
| `orchestration/w3-12b` | `garbage_intel/industrial_net.py` | `W3_12B.md` | `test_w3_12b.py` (28) | G-0576–G-0600 |

G-0551–G-0553 permanecem em `smb_parser.py`.

## Área 13 — Contexto e ciclo de vida de vulnerabilidades

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-13a` | `garbage_intel/vuln_context.py` | `W3_13A.md` | `test_w3_13a.py` (34) | G-0604–G-0617 |
| `orchestration/w3-13b` | `garbage_intel/vuln_lifecycle.py` | `W3_13B.md` | `test_w3_13b.py` (41) | G-0618–G-0634 |
| `orchestration/w3-13c` | `garbage_intel/vuln_lifecycle.py` | `W3_13C.md` | `test_w3_13c.py` (22) | G-0635–G-0650 |

Módulo unificado com rename `_text__w3_13c`.

## Área 14 — SBOM, atestações e cadeia de suprimentos

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-14a` | `garbage_intel/supply_chain.py` | `W3_14A.md` | `test_w3_14a.py` (30) | G-0654–G-0675 |
| `orchestration/w3-14b` | `garbage_intel/supply_chain.py` | `W3_14B.md` | `test_w3_14b.py` (28) | G-0676–G-0700 |

G-0651–G-0653 permanecem em `sbom.py`; unificação com sufixos `__w3_14b`.

## Área 15 — Auditoria de código e IaC

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-15a` | `garbage_intel/code_iac_audit.py` | `W3_15A.md` | `test_w3_15a.py` (34) | G-0701–G-0725 |
| `orchestration/w3-15b` | `garbage_intel/iac_code_audit.py` | `W3_15B.md` | `test_w3_15b.py` (37) | G-0726–G-0750 |

## Área 16 — Engenharia reversa estática

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-16a` | `garbage_intel/reverse_static.py` | `W3_16A.md` | `test_w3_16a.py` (17) | G-0751–G-0767 |
| `orchestration/w3-16b` ⚠ | `garbage_intel/reverse_static.py` (versão perdida em `wave-3`) | `W3_16B.md` ⚠ | `test_w3_16b.py` (26) ⚠ | G-0768–G-0784 |
| `orchestration/w3-16c` ⚠ | `garbage_intel/deep_static.py` (inexistente em `wave-3`) | `W3_16C.md` ⚠ | `test_w3_16c.py` (43) ⚠ | G-0785–G-0800 |

## Área 17 — Triagem estática de malware

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-17a` | `garbage_intel/malware_triage.py` | `W3_17A.md` | `test_w3_17a.py` (26) | G-0801–G-0817 |
| `orchestration/w3-17b` | `garbage_intel/static_triage.py` | `W3_17B.md` | `test_w3_17b.py` (21) | G-0818–G-0834 |
| `orchestration/w3-17c` | `garbage_intel/static_triage.py` | `W3_17C.md` | `test_w3_17c.py` (32) | G-0835–G-0850 |

`malware_triage.py` foi incorporado a `static_triage.py` com preservação das funções.

## Área 18 — Engenharia e ciclo de vida de detecções

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-18a` | `garbage_intel/detection_lifecycle.py` | `W3_18A.md` | `test_w3_18a.py` (24) | G-0851–G-0875 |
| `orchestration/w3-18b` | `garbage_intel/detection_lifecycle.py` | `W3_18B.md` | `test_w3_18b.py` (40) | G-0876–G-0900 |

`export_package` virou dispatcher; variante 18b sufixada `__w3_18b`.

## Área 19 — Threat hunting e investigação temporal

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-19a` | `garbage_intel/hunt_timeline.py` | `W3_19A.md` | `test_w3_19a.py` (33) | G-0904–G-0917 |
| `orchestration/w3-19b` | `garbage_intel/temporal_hunt.py` | `W3_19B.md` | `test_w3_19b.py` (20) | G-0918–G-0934 |
| `orchestration/w3-19c` | `garbage_intel/hunt_workbench.py` | `W3_19C.md` | `test_w3_19c.py` (16) | G-0935–G-0950 |

G-0901–G-0903 permanecem em `hunt_notebook.py`.

## Área 20 — Resposta a incidentes

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-20a` | `garbage_intel/ir_dossier.py` | `W3_20A.md` | `test_w3_20a.py` (19) | G-0951–G-0975 |
| `orchestration/w3-20b` | `garbage_intel/incident_ops.py` | `W3_20B.md` | `test_w3_20b.py` (28) | G-0976–G-1000 |

`incident_ops.py` estende `incident_model.py` (G-0951–G-0975).

## Área 21 — Privacidade e governança local

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-21a` | `garbage_intel/data_governance.py` | `W3_21A.md` | `test_w3_21a.py` (59) | G-1001–G-1017 |
| `orchestration/w3-21b` | `garbage_intel/data_governance.py` | `W3_21B.md` | `test_w3_21b.py` (24) | G-1018–G-1034 |
| `orchestration/w3-21c` | `garbage_intel/privacy_governance.py` | `W3_21C.md` | `test_w3_21c.py` (29) | G-1035–G-1050 |

Módulo unificado com sufixos `__w3_21b`.

## Área 22 — Ingestão, normalização e bancada de dados

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-22a` ⚠ | `garbage_intel/ingest_pipeline.py` (inexistente em `wave-3`) | `W3_22A.md` ⚠ | `test_w3_22a.py` (26) ⚠ | G-1054–G-1075 |
| `orchestration/w3-22b` ⚠ | `garbage_intel/data_workbench.py` (inexistente em `wave-3`) | `W3_22B.md` ⚠ | `test_w3_22b.py` (28) ⚠ | G-1076–G-1100 |

G-1051–G-1053 permanecem em `bulk_import.py`.

## Área 23 — Produtividade do operador

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-23a` | `garbage_intel/operator_workbench.py` | `W3_23A.md` | `test_w3_23a.py` (32) | G-1101–G-1117 |
| `orchestration/w3-23b` | `garbage_intel/workbench.py` | `W3_23B.md` | `test_w3_23b.py` (27) | G-1118–G-1134 |
| `orchestration/w3-23c` | `garbage_intel/operator_workbench.py` | `W3_23C.md` | `test_w3_23c.py` (28) | G-1135–G-1148, G-1150 |

G-1149 foi pulado (painel de acessibilidade já existente); unificação com `__w3_23c`.

## Área 24 — Confiabilidade e arquitetura interna

| Branch | Módulo | Documento | Testes | IDs G-xxxx |
|---|---|---|---|---|
| `orchestration/w3-24a` | `garbage_intel/runtime_reliability.py` | `W3_24A.md` | `test_w3_24a.py` (28) | G-1151–G-1167 |
| `orchestration/w3-24b` | `garbage_intel/resilience_checks.py` | `W3_24B.md` | `test_w3_24b.py` (27) | G-1168–G-1184 |
| `orchestration/w3-24c` | `garbage_intel/reliability_assurance.py` | `W3_24C.md` | `test_w3_24c.py` (31) | G-1185–G-1200 |

## Totais

- **60 branches/módulos** em 24 áreas; **56** presentes em `wave-3` com doc + teste, **4** ausentes do tronco (⚠).
- **1.676 testes** nas 56 suítes presentes em `wave-3` (execução isolada: `Ran 1676 tests ... OK`); **123 testes** nas 4 suítes das branches de origem — **1.799** no total das 60.
- Suíte completa em `wave-3`: **3.723 testes, OK (34 skipped)** — 3.689 executados e aprovados (medição confirmada em `docs/W12_REVIEW_04.md`).
