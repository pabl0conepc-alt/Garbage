# W13 — merge final das branches W10/W3 pendentes

Base: `orchestration/w13-final-merge` @ `e7a26bd` (wave-3 + 23a/23b/23c/24a/24b/24c).
Integração sequencial, com `git merge --no-ff` e commit por branch, na ordem:
14b → 19a → 19c → 20a → 20b → 21a → 21b → 21c → 22a → 22b.
Nenhum merge foi feito na principal. Stdlib-only; nenhum documento protegido foi editado.

## Commits de merge (hash final)

| Branch | Commit | Conflitos resolvidos |
| --- | --- | --- |
| w10-w3-14b | `e761356` | `supply_chain.py` |
| w10-w3-19a | `1e042d9` | `hunt_timeline.py` |
| w10-w3-19c | `0d43e64` | `hunt_workbench.py` |
| w10-w3-20a | `b35e5fa` | `incident_model.py`, `ir_dossier.py` |
| w10-w3-20b | `228e5cb` | `validation.py` |
| w10-w3-21a | `4443ad4` | `data_governance.py` (`__all__`) |
| w10-w3-21b | `b71d995` | `data_governance.py` (`retention_summary`) |
| w10-w3-21c | `e3c5460` | `privacy_governance.py` |
| w10-w3-22a | `a83f1f7` | `ingest_pipeline.py` (add/add) |
| w10-w3-22b | `c515baf` | `data_workbench.py`, `docs/W3_22B.md`, `tests/test_w3_22b.py` (add/add) |
| shims de nomes de teste | `82db8fe` | 3 módulos aliases (ver abaixo) |

## Resoluções arquivo / lado / funções preservadas / testes

| Arquivo | Lado prevalecente (união) | Funções/constantes preservadas | Testes |
| --- | --- | --- | --- |
| `garbage_intel/supply_chain.py` (14b) | wave-3 (código) + W10-14b (39 docstrings/comentários G-0676…G-0699) | 256 símbolos da base + renomes `SbomDependency`, `SbomDependencyNode`, `ComponentIndexEntry`; **aliases** `Dependency`, `DependencyNode`, `IndexEntry`; `__all__` com 102 entradas únicas | `test_w10_gap_14b` (30), `test_w3_14b` (28) |
| `garbage_intel/hunt_timeline.py` (19a) | união: wave-3 mantém `display`/`interval` do layer coerentes; W10-19a aporta `display_epoch` para **ordenação** (G-0907) + `MAX_GROUPS`, `unknown_event_id`, `matches` pós-união, `truncated`; alias `HuntEvent = TimelineEvent` | `render_timeline`, `group_by_context`, `detect_clock_skew`, `_process_groups`, `process_sequences`, `split_process_instances`, `correlate_network_process`, `coverage_gap_report` + 60 símbolos | `test_w10_gap_19a` (30), `test_w3_19a`, `test_w3_19b` (67 no total) |
| `garbage_intel/hunt_workbench.py` (19c) | W10-19C vence onde a especificação é mais recente (`docs/W10_GAP_19C.md`: histórico/índice **vazio é válido**); wave-3 mantém renomes e aliases | `export_hunt_records` (1 MiB), `aggregate_export` (5 000 linhas), `VersionedQuery.from_json`, `add_query_version`, `replay_on_fixture` (pin do digest), `HuntIndex.from_json`, `HuntIndexEntry` + alias `IndexEntry`, `HuntEvent = WorkbenchEvent` | `test_w10_gap_19c` (29), `test_w3_19c` |
| `garbage_intel/incident_model.py` (20a) | wave-3 (código) + W10-20A (docstrings G-0951…G-0953 + cabeçalho do módulo) | `Incident`, `build_checklist`, `update_step`, `IR_PHASES` | `test_w10_gap_20a` (5), `test_w3_20a` (19) |
| `garbage_intel/ir_dossier.py` (20a) | união: W10-20A traz G-tags e **2 correções funcionais**; wave-3 traz renomes e aliases | `restore_isolation` (rejeita `restored_at` anterior ao isolamento **e** à restauração anterior), `situation_update` (só bloqueios não atendidos), `OperationalDependency`/`DossierStatement` + aliases `Dependency`, `Statement`, 35 classes/funções com G-0954…G-0975 | `test_w10_gap_20a`, `test_w3_20a` |
| `garbage_intel/validation.py` (20b) | união de comentário; código idêntico nos dois lados | `json_records`, `json_payload`, `JsonRecordMixin` e as 30 validações existentes | `test_w3_20b`, `test_validation_layer`, `test_incident_model` (64) |
| `garbage_intel/data_governance.py` (21a) | união de `__all__`: 78 símbolos W10-21A + `DataRetentionPolicy`/`RetentionPolicy` = 80 entradas | `ExportPolicy.transform` (G-1001), `ReviewRegistry.enforce_review` (G-1007), `ConnectorControl` (G-1014), `CaseTokenizer` etc. | `test_w10_gap_21a`, `test_w3_21a` (71) |
| `garbage_intel/data_governance.py` (21b) | W10-21B (docstring) + wave-3 (`DataRetentionPolicy()`); correções 21B preservadas | `prune_expired_cache` (digest de todas as entradas), `retention_summary` (totais não limitados), regex de segredo `[-_]`, `LocalKeyVault.put_key` (histórico de rotação) | `test_w10_gap_21b`, `test_w3_21b` (33) |
| `garbage_intel/privacy_governance.py` (21c) | união: wave-3 mantém aliases de contato normalizados; W10-21C aporta `NEVER_SHARE_FIELDS`, `_is_author_key`, `_declared_outputs`, validação de manifest e telemetria *no-op*. A detecção local substitui o import `data_governance` para respeitar o limite de imports do teste 21C | `share_case_fields`, `strip_author`, `assess_plugin_privacy`, `_scope_digest`, `LocalUsage.record`, `CONTACT_ENTITY_TYPES`, `PERSONAL_ENTITY_TYPES`, `NEVER_SHARE_FIELDS` | `test_w3_21c_gaps`, `test_w3_21c`, `test_privacy_governance` (62) |
| `garbage_intel/ingest_pipeline.py` (22a) | add/add: wave-3 (código) + W10-22A (35 tags G-1054…G-1075) + correção funcional 22A em `reprocess_quarantine` | 104 símbolos (nenhum perdido): `detect_encoding`, `iter_decoded_lines`, `SchemaCatalog`, `map_record`, `ImportPipeline`, `Quarantine`, `reprocess_quarantine` (identidade completa por `batch_id/line/offset/digest`), `canonical_hash` | `test_w10_gap_22a`, `test_w3_22a` (56) |
| `garbage_intel/data_workbench.py` (22b) | add/add: 7 funções/clases da versão W10-22B (correções), 2 mescladas manualmente (wave-3 mantém orçamento **global** de passos G-1089; W10-22B acrescenta `multiline`, validação de flags, escapes desconhecidos e índice de lote na retomada); constante `_MUTATION_KEYWORDS` incorporada | 84 símbolos (nenhum perdido): `BatchRunner`, `_RegexParser`, `_bounded_match`, `_compare_values`, `classify_sql` (bloqueia escrita em CTE), `dataset_quality`, `filter_by_time`, `regex_search`, `document_parser` etc. | `test_w3_22b` (34) |
| `docs/W3_22B.md` (22b) | união das duas descrições (regex com `i/s/m`, 34 testes) | documentação do bloco G-1076…G-1100 | `test_w3_22b` |
| `tests/test_w3_22b.py` (22b) | versão W10-22B = 28 testes wave-3 + `GapClosureTests` (6) | 34 testes | `test_w3_22b` |

### Decisões quando a mesma função divergia

1. `hunt_workbench.VersionedQuery.from_json` / `HuntIndex.from_json`: a wave-3 exigia listas não vazias (W8-FIX-01),
   mas `docs/W10_GAP_19C.md` e o teste `test_g0950_from_json_rejects_malformed_entries` exigem que
   histórico/índice vazio faça round-trip. Prevaleceu W10-19C (_spec_ mais recente e verificada).
2. `hunt_timeline.render_timeline`: as duas versões corrigiam aspectos distintos — a wave-3 mantém
   `display`, `interval` e `display_utc` coerentes; W10-19A corrige a **ordem** dos eventos.
   Ambas foram preservadas (`display_epoch` calculado e usado apenas na chave de ordenação).
3. `data_workbench._bounded_match` / `regex_search`: a wave-3 corrige o orçamento global de passos
   (G-1089, `steps` acumulado e teto exato); W10-22B acrescenta multiline/flags. União manual das duas.
4. `privacy_governance._personal_content`: o import de `data_governance.detect_category` (wave-3)
   violava o conjunto de imports permitidos pelo teste 21C. A detecção de forma foi inliniada com
   regexes locais, preservando o comportamento sem quebrar o limite offline.

## Aliases de compatibilidade adicionados

> **Revertido na integração com o `main` (2026-11-30):** os cinco aliases
> `Dependency` (`supply_chain`, `ir_dossier`), `Statement` (`ir_dossier`) e
> `HuntEvent` (`hunt_timeline`, `hunt_workbench`) foram removidos. Eles
> reintroduziam a ambiguidade que o `w6-fix-07` eliminou (dois módulos
> exportando `Dependency` com semânticas diferentes), contrariavam a ressalva N1
> de `docs/W8_FIX_01.md` e quebravam `tests/test_w6_fix_07.py`. Os testes W10
> que usavam os nomes antigos passaram a usar `SbomDependency` e
> `WorkbenchEvent`. `DependencyNode`, `IndexEntry` e `RetentionPolicy` continuam.

`Dependency = SbomDependency`, `HuntEvent = TimelineEvent`, `HuntEvent = WorkbenchEvent`,
`Dependency = OperationalDependency`, `Statement = DossierStatement` (além dos aliases
`DependencyNode`, `IndexEntry`, `RetentionPolicy` já existentes). Nenhuma função foi renomeada
com sufixo `__w10final`: os símbolos divergentes eram semanticamente idênticos e o alias
preserva os dois nomes públicos.

## Shims de teste

O comando solicitado referencia três módulos que **não existem em nenhuma branch**;
foram criados apenas aliases de import (commits `82db8fe`), sem duplicar testes:

| Nome solicitado | Módulo real da branch |
| --- | --- |
| `tests.test_w10_gap_20b` | `tests.test_w3_20b` |
| `tests.test_w10_gap_21c` | `tests.test_w3_21c_gaps` |
| `tests.test_w10_gap_22b` | `tests.test_w3_22b` |

## Verificação

```
python3 -m unittest tests.test_w10_gap_14b tests.test_w10_gap_19a \
  tests.test_w10_gap_19c tests.test_w10_gap_20a tests.test_w10_gap_20b \
  tests.test_w10_gap_21a tests.test_w10_gap_21b tests.test_w10_gap_21c \
  tests.test_w10_gap_22a tests.test_w10_gap_22b -q
Ran 195 tests ... OK
```

Varredura AST comparando os símbolos de topo de cada commit de branch com a árvore final:
**0 funções/constantes perdidas** em todas as 10 branches. `git diff --check` limpo.
