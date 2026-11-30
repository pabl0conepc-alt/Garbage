# W10 GAP 20A — lacunas do bloco G-0951..G-0975

Branch `orchestration/w10-w3-20a`, base `orchestration/wave-3`
(`9105383db004739b5937dcc0fcab69a887e0d873`). Referência lida via
`git show orchestration/w3-20a:...` (commit `bb3d91738142ebf36f2664e5dedcc02bb2615b0f`):
os arquivos do bloco (`garbage_intel/ir_dossier.py`, `tests/test_w3_20a.py`,
`docs/W3_20A.md`, `garbage_intel/incident_model.py`,
`tests/test_incident_model.py`) eram **byte-idênticos** entre a origem e a
árvore integrada antes desta alteração. As lacunas abaixo são, portanto, do
próprio bloco — não divergência de merge. Nenhum módulo foi duplicado, nenhum
merge foi feito e nenhum documento protegido foi editado.

## Método

Para cada ID foram conferidos: **(a)** implementação, **(b)** docstring da API
pública citando o ID, **(c)** cenário nominal, **(d)** modo offline/stdlib e
não-objetivos. Legenda da matriz: **OK** = já presente; **tags** = ID ausente
na docstring, agora incluído; **corrigido** = bug comportamental, agora fechado
com teste de regressão.

| ID | API pública | (a) Impl. | (b) Docstring | (c) Nominal | (d) Offline / não-objetivos | Ajuste |
| --- | --- | --- | --- | --- | --- | --- |
| G-0951 | `Incident` (categoria/escopo/impacto) | OK (`incident_model.py`) | tags faltavam | OK (`test_incident_model.py`) | OK — texto declarado, sem medição | tags + guarda nominal |
| G-0952 | `Incident.classification` | OK | tags faltavam | OK | OK — `confirmed`/`suspected`/`exercise`, sem inferência | tags |
| G-0953 | `build_checklist`, `update_step` | OK | tags faltavam | OK | OK — checklist local editável, sem ação | tags |
| G-0954 | `add_action`, `AuthorizedAction` | OK | tag faltava na classe | OK | OK — autorização declarada, nada executado | tag |
| G-0955 | `preservation_gate` | OK | OK | OK | OK — função pura, nunca desliga nada | nenhum |
| G-0956 | `build_collection_checklist`, `update_checklist_item`, `ChecklistItem` | OK | tags faltavam | OK | OK — ferramenta/horário são campos do operador | tags |
| G-0957 | checklist `non_volatile` (mesmas API/classe) | OK | tags faltavam | OK | OK — lista distinta da volátil | tags |
| G-0958 | `plan_acquisition_order`, `acquisition_summary`, `AcquisitionStep` | OK | tags faltavam | OK | OK — ordem declarada, nada adquirido | tags |
| G-0959 | `add_service_impact`, `ServiceImpact` | OK | tag faltava na classe | OK | OK — formulário declarado por papel | tag |
| G-0960 | `add_dependency`, `Dependency` | OK | tag faltava na classe | OK | OK — inventário declarado | tag |
| G-0961 | `critical_services`, `service_dependency_map` | OK | tags faltavam | OK | OK — mapeamento declarado | tags |
| G-0962 | `change_status`, `status_board`, `current_status`, `StatusChange` | OK | tags faltavam | OK | OK — quadro append-only e numerado | tags |
| G-0963 | `add_decision`, `Decision` | OK | tag faltava na classe | OK | OK — alternativas obrigatórias na contenção | tag |
| G-0964 | `decline_recommendation`, `RecommendationDisposition` | OK | tag faltava na classe | OK | OK — justificativa obrigatória | tag |
| G-0965 | `add_log_source`, `mark_log_preserved`, `log_preservation_checklist`, `LogSource` | OK | tags faltavam | OK | OK — só datas declaradas, sem ler logs | tags |
| G-0966 | `set_retention_window`, `within_retention`, `RetentionWindow` | OK | tags faltavam | OK | OK — histórico append-only, sem relógio | tags |
| G-0967 | `add_evidence_source`, `mark_collected`, `uncollected_sources`, `EvidenceSource` | OK | tags faltavam | OK | OK — só `authorized=True` sem `collected_at` | tags |
| G-0968 | `record_failed_attempt`, `FailedAttempt` | OK | tag faltava na classe | OK | OK — motivo obrigatório declarado | tag |
| G-0969 | `add_task`, `task_order`, `ready_tasks`, `mark_task_done`, `TaskNode` | OK | tags faltavam | OK | OK — ordenação topológica, nada executado | tags |
| G-0970 | `assign_role` | OK | tag faltava | OK | OK — vocabulário fechado `ROLES`, sem pessoas | tag |
| G-0971 | `situation_update` | **bug** | OK | OK | OK — só fatos e tarefas concluídas | **corrigido** + regressão |
| G-0972 | `add_statement`, `render_report`, `Statement` | OK | tag faltava na classe | OK | OK — quatro seções separadas | tag |
| G-0973 | `add_impact_assessment`, `ImpactAssessment` | OK | tag faltava na classe | OK | OK — três classificações + justificativa | tag |
| G-0974 | `isolate_service`, `restore_isolation`, `active_isolations`, `Isolation` | **bug** | tags faltavam | OK | OK — decisão do administrador apenas documentada | **corrigido** + regressão + tags |
| G-0975 | `record_restore`, `verify_restore_event`, `RestoreEvent` | OK | tag faltava | OK | OK — `validation_ref` obrigatório, nenhum backup lido | tag |

## Lacunas corrigidas

1. **(b) ID ausente na API pública (23 IDs).** Nenhuma das 18 classes de
   registro de `ir_dossier.py`, nem 17 funções auxiliares, citava o ID do
   catálogo na docstring; `incident_model.py` citava apenas "catalogue area 20"
   sem G-0951/G-0952/G-0953. Agora todo símbolo público de `__all__` de
   `ir_dossier` e os três símbolos públicos de `incident_model` trazem a tag
   `G-09xx`. A Guarda `test_public_api_docstrings_cite_catalogue_ids` falha se
   alguma tag for removida. Nenhuma assinatura ou comportamento mudou por isso.
2. **G-0971 — tarefa pronta aparecia como bloqueada.**
   `situation_update()` listava sob "Tarefas com dependências ou bloqueios em
   aberto" qualquer tarefa incompleta que *tivesse* referências, mesmo quando
   todas já estavam concluídas — contrariando `ready_tasks()`, que a devolvia
   como pronta. Agora a seção só inclui tarefas com pelo menos uma referência
   desconhecida ou não concluída. O texto das seções de fatos e tarefas
   concluídas é inalterado.
3. **G-0974 — restauração anterior ao isolamento era aceita.**
   `restore_isolation()` só impedia `restored_at` menor que uma restauração
   anterior; um `at` de `09:00` era aceito para um isolamento declarado às
   `11:45`. Agora `restored_at` não pode preceder `Isolation.at` (além da checagem
   de monotonicidade já existente), com `ValidationError` e sem mutar o registro.
4. **(d) guarda offline fraca.** `tests/test_w3_20a.py` verificava apenas
   imports proibidos e chamadas ao atributo `now`. A guarda nova inspeciona a
   AST dos dois módulos: conjunto exato de imports permitidos
   (`__future__`, `copy`, `json`, `dataclasses`, `datetime` apenas em
   `ir_dossier`, `typing`, `errors`, `validation`) e nenhuma chamada a
   `open`/`exec`/`eval`/`compile`/`now`/`today`/`time`/`sleep`/`system`/`Popen`/
   `urlopen` (inclui `ast.Name` e `ast.Attribute`).
5. **(c) IDs "pulados" tornados auditáveis.** Os três IDs que o `docs/W3_20A.md`
   marca como já existentes ganharam um cenário nominal explícito e nomeado no
   arquivo de regressão (categoria/escopo/impacto, `exercise` e seis fases
   editáveis), além das tags de item 1.

Nenhum documento fora do bloco foi alterado; `docs/W3_20A.md` e
`docs/INCIDENT_MODEL.md` permanecem como publicados.

## Testes de regressão

Arquivo novo: `tests/test_w10_gap_20a.py` (5 testes).

- `test_g0971_situation_update_lists_only_unmet_blockers`
- `test_g0974_restore_isolation_rejects_timestamp_before_isolation`
- `test_g0951_g0952_g0953_skipped_ids_keep_nominal_declarations`
- `test_public_api_docstrings_cite_catalogue_ids`
- `test_modules_remain_offline_stdlib_only`

Comando executado (somente testes afetados):

```
python3 -m unittest tests.test_w3_20a tests.test_incident_model tests.test_w10_gap_20a -q
# Ran 34 tests — OK (19 + 10 + 5)
```

A suíte completa não foi executada.

## Arquivos alterados e hashes SHA-256

```
38651152fae66c33f11f8d8cb7edad8da82a6e41559635fb0f130d1f0e018b10  garbage_intel/ir_dossier.py
db6fdc0107f35b832d04be790fe0e5fb3822311fa652a9890a63e1e9c046f984  garbage_intel/incident_model.py
950fafdb37337b87cb3f330421463487dbe2cc8b4298b5806485ad23e3fc56d1  tests/test_w10_gap_20a.py
```

`docs/W10_GAP_20A.md` — este documento. Documentos protegidos (`README`,
`TESTING`, `ARCHITECTURE`, `API_REFERENCE`, `ROADMAP`, `DATABASE_SCHEMA`,
`INSTALLATION`, `PLANO_OSINT`, `DEVELOPMENT_STATUS`) não foram editados. Nenhuma
API/UI/web/db foi tocada e nenhum merge foi realizado.
