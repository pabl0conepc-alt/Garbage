# W10-GAP-19B — fechamento de lacunas do bloco G-0918..G-0934

Branch: `orchestration/w10-w3-19b` (sem merge). Referência de origem:
`orchestration/w3-19b` (`git show orchestration/w3-19b:garbage_intel/temporal_hunt.py`,
`...:tests/test_w3_19b.py`, `...:docs/W3_19B.md`).

Antes da correção os três arquivos do bloco eram **idênticos** à referência e
ao branch `orchestration/wave-3` (diff vazio); os 20 testes originais passavam.
Ainda assim, a checagem por ID encontrou quatro divergências entre o
comportamento implementado e o que `docs/W3_19B.md` declara.

## Verificação por ID

| ID | Função | Impl. | Doc | Teste | Offline / não-objetivos |
| --- | --- | --- | --- | --- | --- |
| G-0918 | `detect_frequency_shifts` | OK | OK | OK | OK |
| G-0919 | `compare_task_periodicity` | OK | OK | OK | OK |
| G-0920 | `group_auth_events` | OK | OK | OK | OK |
| G-0921 | `compare_windows_logons` | OK | OK | OK | OK |
| G-0922 | `authentication_sequence` | OK | OK | OK | OK |
| G-0923 | `build_execution_chain` | **lacuna 1** | OK | **lacuna 1** | OK |
| G-0924 | `telemetry_gaps` | **lacuna 2** | OK | **lacuna 2** | OK |
| G-0925 | `temporal_pivot` | OK | OK | OK | OK |
| G-0926 | `import_plaso_timeline` | OK | OK | OK | OK |
| G-0927 | `compare_timelines` | OK | OK | OK | OK |
| G-0928 | `import_timesketch_results` | OK | OK | OK | OK |
| G-0929 | `filter_plaso` | OK | OK | OK | OK |
| G-0930 | `record_parser_versions` | OK | OK | OK | OK |
| G-0931 | `annotate_event` | **lacuna 3** | OK | **lacuna 3** | OK |
| G-0932 | `review_timezone_divergence` | **lacuna 4** | OK | **lacuna 4** | OK |
| G-0933 | `detect_event_duplicates` | OK | OK | OK | OK |
| G-0934 | `group_by_temporal_signature` | OK | OK | OK | OK |

Constantes públicas (`ANNOTATION_CATEGORIES`, `PLASO_PRESETS`,
`WINDOWS_LOGON_TYPES`), limites (20.000 entradas / 2.000 saídas), validação de
parâmetros e determinismo foram confirmados. Nenhuma API pública existente,
`api.py`, `web/`, `db.py`, banco ou teste de outro módulo foi alterado.

## Lacunas corrigidas

| ID | Lacuna encontrada | Correção | Teste de regressão |
| --- | --- | --- | --- |
| G-0923 | O campo `cycles` existia, mas a detecção era inalcançável: `child not in seen` impedia empurrar um nó já visitado, e o ramo `if key in chain` era código morto. Um ciclo explícito `A→B→A` retornava `cycles == []`. | Novo auxiliar `_cycle_nodes`: DFS iterativo com marcação branco/cinza/preto; aresta de retorno para um cinza reconstrói e reporta **todos** os nós do ciclo via `parent`. Grafo acíclico continua com `cycles == []`. | `GapRegressionTests.test_gap_g0923_reports_explicit_cycles` (ciclo por `parent_guid`, ciclo por `children` e caso acíclico). |
| G-0924 | Auto-referência só era detectada por GUID. Com `pid=10, parent_pid=10` o motivo era `parent_not_observed`, contrariando a doc ("auto-referência"). | `_process_nodes` agora também compara o pai declarado diretamente com o `pid` do nó. | `GapRegressionTests.test_gap_g0924_self_parent_by_pid`. |
| G-0931 | `annotate_event` era a única função sem `totals`, embora a doc afirme que todas retornam `analysis`, `totals` e `notes`. | Retorno passa a incluir `totals: {"events": 1, "annotations": 1}`. | `GapRegressionTests.test_gap_g0931_returns_totals_like_every_helper`. |
| G-0932 | A doc diz "inclusive contra o offset do timestamp", mas o código exigia `len(values) >= 2` rótulos declarados distintos. Um único `timezone="UTC"` com timestamp `-03:00` não era sinalizado. | Substituído por `if not values: continue`; a divergência passa a ser avaliada pela união dos offsets declarados e dos offsets do timestamp. Sem declaração, nada é revisado; com um único offset, continua sem divergência. | `GapRegressionTests.test_gap_g0932_flags_declaration_against_timestamp_offset`. |

## Offline e não-objetivos (reconfirmado)

Nenhuma função abre arquivo, executa comando/parser/binário, usa rede, escreve
em banco ou chama horário de parede (`grep` para `open(`, `subprocess`,
`socket`, `requests`, `urllib`, `datetime.now`, `time.time` não encontrou
correspondência). `ZoneInfo` permanece opcional e envolvido em `try/except`.
Provenição continua separada; rótulos `session`/`case_id` são apenas chaves
declaradas pelo chamador; nenhuma autoria, comportamento ou intenção é
atribuída a pessoas. Proximidade, duplicação e divergência de fuso seguem como
sinais para revisão humana.

## Validação

```
python3 -m unittest tests.test_w3_19b -v
Ran 24 tests ... OK
```

Somente o módulo afetado foi executado. A linha de validação em
`docs/W3_19B.md` foi atualizada de 20 para 24 testes. Nenhum documento
proibido foi editado.
