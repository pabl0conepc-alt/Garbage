# W8 — Correção 01: os 21 bugs abertos de `W6_REVIEW_04`

Branch: `orchestration/w8-fix-01`.
Base: `orchestration/wave-3` @ `9105383` (o tronco `wave-4` @ `ac7e764` não
contém os módulos W3 onde os bugs foram reproduzidos; ver `W7_SCAN_14` §2.2).
Antes das correções próprias, os três patches já auditados foram trazidos por
**cherry-pick** (sem merge), na ordem recomendada pela auditoria:

```
6e0cd5b  fix(W6-FIX-05): retention 2^n, fixture pinning, conversão e recovery order
baa5d6c  fix(w6-07): nomes públicos disambiguados e lacunas de cobertura
77d0ca7  fix(w3): __all__ duplicado removido e guards de consistência
```

Nenhum merge foi realizado. Nenhum documento protegido foi editado
(`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`, `ROADMAP`,
`DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT*`, `DEVELOPMENT_STATUS`).
Somente biblioteca padrão; sem rede, sem subprocessos e sem novas dependências.

## 1. Detecções / hunting / incidentes (W5-07) — 11 abertos corrigidos

| # | Correção | Arquivo |
|---|---|---|
| 6 | `_validate_registry_entries()` rejeita registros persistidos corrompidos (`alerts=[{}]`, `states={"R1":"corrupted"}`, approvals/suppressions inválidos) com `DetectionLifecycleError`, em vez de `KeyError`/`AttributeError` cru. | `garbage_intel/detection_lifecycle.py` |
| 7 | `export_hunt_records()` aplica o limite documentado de 1 MiB e `aggregate_export()` o de 5 000 linhas (antes: 2,1 MiB / 8 000 linhas). | `garbage_intel/hunt_workbench.py` |
| 8 | `_eval_clause()` corrigiu os quantificadores de `|all`: **todos os valores do campo** devem casar com pelo menos um padrão (antes o teste invertia valor/padrão). | `garbage_intel/detection_lifecycle.py` |
| 9 | `confirm_root_cause()` exige uma hipótese **validada** com a mesma descrição; retrospectiva sozinha não basta. | `garbage_intel/incident_ops.py` |
| 10 | `render_timeline()` usa `display`, `display_utc` e intervalo do layer quando ele é aplicado; a mesma entrada não mostra dois horários diferentes. | `garbage_intel/hunt_timeline.py` |
| 11 | `VersionedQuery.from_json()` e `HuntIndex.from_json()` exigem histórico/índice não vazio, itens do tipo correto, versões contíguas e `digest` compatível com a sentença. | `garbage_intel/hunt_workbench.py` |
| 12 | Achado REFUTADO na auditoria; **regressão fixada por teste**: round-trip `IRDossier.from_json(d.to_json()).to_dict() == d.to_dict()` e rejeição de `format`/`version` inválidos na leitura. Nenhuma API foi enfraquecida. | `garbage_intel/ir_dossier.py`, `tests/test_w8_fix_01.py` |
| 13 | `preservation_gate()` valida `evidence_present`/`volatile_at_risk` como `bool`; `"no"` agora é `ValidationError` e não recomendação `record_only`. | `garbage_intel/ir_dossier.py` |
| 14 | `verify_detection_package()` desembrulha o envelope de `export_package()`: 3 arquivos e 2 checagens de manifesto passam a ser verificados na composição natural, em vez de `files=[]`/`integrity=True` vazio. | `garbage_intel/detection_lifecycle.py` |
| 15 | `_numeric_precision()` substitui `repr()`: `1700000000` e `1700000000.0` são `second`; apenas dígitos fracionários reais produzem `ms`/`us`/`ns`. | `garbage_intel/hunt_timeline.py` |
| 16 | `_write_records()` calcula o tamanho serializado e recusa gravar acima de `MAX_REGISTRY_BYTES`, evitando escrever um registro que a leitura imediata rejeita. | `garbage_intel/detection_lifecycle.py` |
| 17 | `_registry_path()` recusa valores não-caminho (`123`, listas, dicts, floats) com `DetectionLifecycleError` em vez de cair silenciosamente no padrão. | `garbage_intel/detection_lifecycle.py` |

## 2. Colisões e reimplementações (W5-09) — 10 abertos corrigidos

Todos os renames abaixo **mantêm o nome antigo como alias explícito** e o
exportam em `__all__` quando o módulo o declara. Nenhum consumidor existente
foi quebrado; os modelos continuam distintos (não houve fusão).

| Antigo | Canônico (por módulo) |
|---|---|
| `RetentionPolicy` | `acquisition_ops.AcquisitionRetentionPolicy`, `data_governance.DataRetentionPolicy` |
| `DependencyNode` | `vuln_lifecycle.VulnDependencyNode`, `supply_chain.SbomDependencyNode` |
| `IndexEntry` | `hunt_workbench.HuntIndexEntry`, `supply_chain.ComponentIndexEntry` |
| `verify_package` | `acquisition_ops.verify_acquisition_package`, `detection_lifecycle.verify_detection_package` |
| `analyze_compose` | `cloud_native_audit.analyze_compose_references`, `iac_code_audit.analyze_compose_exposure` |
| `coverage_report` | `mobile_backup.backup_coverage_report`, `vuln_lifecycle.vuln_coverage_report` |
| `sqlite_integrity` | `local_app_artifacts.artifact_sqlite_integrity`, `runtime_reliability.check_sqlite_integrity` |
| `to_json` (01a/01b) | `forensic_acquisition.forensic_acquisition_to_json`, `acquisition.acquisition_to_json`, `acquisition_workflow.workflow_to_json` — todos com alias `to_json` |

Reimplementações (R1/R2): `validation.json_records()` passa a serializar os
registros de aquisição/workflow; `validation.json_payload()` e
`validation.JsonRecordMixin` unificam os `to_json()` de `incident_model`,
`ir_dossier`, `incident_ops`, `hunt_notebook` e `hunt_workbench`. As assinaturas
e os formatos de saída (compacto vs. indentado) foram preservados.

**Ressalva N1 (achado novo de `W6_REVIEW_04`, fora dos 21 itens):** os 9 nomes
removidos pelo `w6-fix-07` (`Advisory`, `Dependency`, `HuntEvent`, `Statement`)
não receberam alias de volta porque `tests/test_w6_fix_07.py::PublicNameCollisionTests`
exige explicitamente que `hasattr(module, old) is False`. Restaurá-los exigiria
enfraquecer um teste existente, o que esta missão proíbe. Todos os renames
feitos neste branch seguem a política de compatibilidade com aliases.

## 3. Testes

Novo arquivo: `tests/test_w8_fix_01.py` (18 testes, somente stdlib, offline).
Nenhum teste existente foi removido, alterado ou relaxado.

Comando executado (somente módulos afetados):

```
python3 -m unittest tests.test_w3_18a tests.test_w3_18b tests.test_w6_fix_05 \
  tests.test_w3_19c tests.test_w3_19a tests.test_w3_20a tests.test_w3_20b \
  tests.test_w3_01c tests.test_w3_21a tests.test_w3_21b tests.test_w3_13b \
  tests.test_w3_13c tests.test_w3_14a tests.test_w3_14b tests.test_acquisition \
  tests.test_file_intel_improvements tests.test_w3_01b tests.test_w3_01a \
  tests.test_w3_10a tests.test_w3_15b tests.test_w3_07b tests.test_w3_06c \
  tests.test_w3_24a tests.test_validation_layer tests.test_incident_model \
  tests.test_hunt_notebook tests.test_edge_hunt_notebook \
  tests.test_w3_consistency tests.test_w6_fix_07 tests.test_w8_fix_01 -q
# Ran 758 tests ... OK
```

`python3 -m compileall -q garbage_intel` também passou. A suíte completa não
foi usada como evidência (a missão pede somente testes afetados).

## 4. Resultado

- 21/21 itens abertos de `W6_REVIEW_04` endereçados (11 de W5-07, 10 de W5-09).
- Ressalva fora de escopo: N1 (9 aliases do `w6-fix-07`), preservada por
  conflito com teste existente — ver §2.
- Nenhum merge; alterações apenas neste branch.

## Hashes

```
9105383db004739b5937dcc0fcab69a887e0d873  wave-3 (base)
fd0bd8eaaf7a672712751c571d47ec5c14460607  w6-fix-05 (cherry-pick 6e0cd5b)
44c74e970becadaab25cafbc45541ac922f861f0  w6-fix-07 (cherry-pick baa5d6c)
81f7a4eac74103748fbe966828a79fee2b5d387d  w6-fix-10 (cherry-pick 77d0ca7)
55ce670b0375f86eeafd7d7b8cb91d9c0e615be8567a32dda76d3a5aca129d3b  W6_FIX_05.md
217ff8b44aa46b0d128ccc452a09368c869d8d3447ce7d7b0cc2c1a4b802aee9  W6_FIX_07.md
87fa13b3cb136b4720a9b95df3b2b67e9763854a836ccbd6d509f50de787405f  W6_FIX_10.md
```
