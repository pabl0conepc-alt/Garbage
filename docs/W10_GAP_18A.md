# W10-GAP-18A — fechamento de lacunas de G-0851..G-0875

Auditoria do bloco 18A no contexto de `orchestration/wave-3`, com o módulo
`garbage_intel/detection_lifecycle.py` unificado com 18b. A origem
`orchestration/w3-18a` (commit `923203c`) foi comparada por AST: todas as
funções/classes e todos os docstrings `G-xxxx` da versão 18A estão presentes no
arquivo unificado; apenas `export_package` foi renomeado para
`export_package__w3_18a`, com dispatcher público `export_package`. Os renomes
`__w3_18a`/`__w3_18b` foram preservados. Nenhum documento proibido foi alterado
(README, TESTING, ARCHITECTURE, API_REFERENCE, ROADMAP, DATABASE_SCHEMA,
INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS).

## Verificação por ID

Colunas: **Impl.** = função pública implementada; **Doc** = linha em
`docs/W3_18A.md` (ou `docs/SIGMA_VALIDATOR.md` para 0851..0853); **Teste** =
cobertura em `tests/test_w3_18a.py` / `tests/test_sigma_validator.py` (com
regressão nova em `tests/test_w10_gap_18a.py` quando marcado); **Offline** =
somente stdlib, sem rede, clone, download, banco ou subprocesso;
**Não-objetivos** = nenhuma consulta executada, nenhuma regra desativada
automaticamente, nenhuma aprovação externa e nenhum modificador descartado
silenciosamente.

| ID | API | Impl. | Doc | Teste | Offline | Não-objetivos | Lacuna |
| --- | --- | --- | --- | --- | --- | --- | --- |
| G-0851 | `validate_rule` (sigma_validator) | ok | ok | ok | ok | ok | não (já existente) |
| G-0852 | `pin_ruleset` (sigma_validator) | ok | ok | ok | ok | ok | não (já existente) |
| G-0853 | `rule_history` (sigma_validator) | ok | ok | ok | ok | ok | não (já existente) |
| G-0854 | `run_rule_tests` | ok | ok | ok | ok | ok | não |
| G-0855 | `register_dataset` | ok | ok | ok | ok | ok | não |
| G-0856 | `dataset_balance` | ok | ok | ok | ok | ok | não |
| G-0857 | `record_expected_false_positives`, `render_false_positive_doc` | ok | ok | ok | ok | ok | não |
| G-0858 | `required_log_fields` | ok | ok | ok | ok | ok | não |
| G-0859 | `check_logsource_inventory` | ok | ok | ok | ok | ok | não |
| G-0860 | `attack_mapping` | ok | ok | ok | ok | ok | não |
| G-0861 | `parse_correlation_rule` | ok | ok | ok + nova | ok | **corrigido** | **sim** |
| G-0862 | `correlation_windows` | ok | ok | ok | ok | ok | não |
| G-0863 | `backend_field_matrix` | ok | ok | ok + nova | ok | ok | **sim** |
| G-0864 | `unsupported_condition_operators` | ok | ok | ok | ok | ok | não |
| G-0865 | `convert_rule` | ok | ok | ok | ok | ok | não |
| G-0866 | `diff_conversion` | ok | ok | ok | ok | ok | não |
| G-0867 | `validate_conversion` | ok | ok | ok + nova | ok | **corrigido** | **sim** |
| G-0868 | `approve_rule`, `export_package__w3_18a` | ok | ok | ok + nova | ok | **corrigido** | **sim** |
| G-0869 | `change_state`, `rule_state` | ok | ok | ok | ok | ok | não |
| G-0870 | `retire_rule` | ok | ok | ok | ok | ok | não |
| G-0871 | `import_siem_alerts`, `list_alerts` | ok | ok | ok + nova | ok | **corrigido** | **sim** |
| G-0872 | `alert_frequency` | ok | ok | ok | ok | ok | não |
| G-0873 | `rules_without_alerts` | ok | ok | ok | ok | ok | não |
| G-0874 | `noisy_rules` | ok | ok | ok | ok | ok | não |
| G-0875 | `register_suppression`, `list_suppressions`, `active_suppressions` | ok | ok | ok | ok | ok | não |

## Lacunas corrigidas

1. **G-0861 — `group-by` vazio aceito como regra de correlação válida.**
   `parse_correlation_rule` aceitava `group-by: ""`, `[]` ou `["", null]` e
   devolvia `valid=True` com `group_by=[]`, contrariando o requisito documentado
   de que toda correlação declara agrupamento. Agora qualquer lista vazia de
   campos produz `missing correlation.group-by`; `correlation_windows` continua
   a recusar regras inválidas.
2. **G-0863 — backend personalizado não era aceito pelo formato documentado.**
   O discriminador exigia apenas a ausência da chave `fields`, então
   `backend_field_matrix(rules, {"name": "custom", "fields": [...]})` falhava
   com `backend must not be empty`, e um mapa com um backend chamado `fields`
   também falhava. A distinção agora usa a forma da declaração (chave `name`
   textual ou valor de chave de especificação que não seja nome/mapeamento),
   mantendo os formatos de mapa nome → declaração, lista e string.
3. **G-0867 — conversão com perda era validada como equivalente.**
   `validate_conversion` reavaliava os campos originais das cláusulas
   renderizadas, inclusive as cláusulas descartadas por modificador não
   suportado; por isso uma conversão `re` → `elasticsearch` era reportada como
   `valid=True`. Novo avaliador `_eval_rendered_selection` trata ramos sem
   representação na consulta como não correspondentes e `valid` agora exige
   `dropped == 0`. O campo `dropped` (contagem) foi acrescentado ao relatório.
4. **G-0868 — `state=` permitia burlar a máquina de estados.**
   `approve_rule(..., state="test")` aprovava uma regra ainda em `draft` e
   gravava diretamente `approved`, pulando a transição `draft → test`. O estado
   informado passa a ser conferido com o registro; divergência levanta
   `DetectionLifecycleError`. O fluxo legítimo `draft → test → approved` segue
   funcionando.
5. **G-0871 — uma linha malformada abortava toda a importação.**
   IDs de alerta ou de regra vazios levantavam exceção antes do laço de
   descarte, impedindo a importação das demais linhas válidas. Agora essas
   linhas entram em `skipped` com o motivo, alinhadas ao tratamento já usado
   para timestamp inválido, duplicata e item não-mapeamento.

Nenhuma dessas correções adiciona rede, execução de consulta, classificação
automática de regras ou aprovação externa. Os itens G-0851..G-0853 permanecem
no validador local, não reimplementados.

## Testes de regressão

Arquivo novo: `tests/test_w10_gap_18a.py` (8 testes).

- `test_g0861_empty_group_by_is_rejected`
- `test_g0863_single_custom_backend_declaration`
- `test_g0863_backend_named_fields_and_string_alias`
- `test_g0867_dropped_clause_invalidates_conversion`
- `test_g0867_lossless_conversion_remains_valid`
- `test_g0868_state_override_cannot_skip_testing`
- `test_g0871_malformed_rows_are_skipped_not_fatal`
- `test_module_remains_stdlib_only_and_offline`

Comando executado (somente testes afetados):

```sh
python3 -m unittest tests.test_sigma_validator tests.test_w3_18a tests.test_w3_18b tests.test_w10_gap_18a -q
```

Resultado: **99 testes, 0 falhas**. A suíte completa não foi executada.

## Hash

```
c23904af1374412defafaa33bcfb9fb5e314ae06fbfa907a09d042774e4d3590  garbage_intel/detection_lifecycle.py
a07674d5d2509a86d119c15a18ffc4ef6050f29a2f27c993beaef15758cc2539  tests/test_w10_gap_18a.py
```
