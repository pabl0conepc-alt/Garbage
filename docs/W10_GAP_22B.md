# W10_GAP_22B — Fechamento de lacunas de G-1076..G-1100

Branch: `orchestration/w10-w3-22b` (sem merge). Base: `orchestration/wave-3`.
O módulo `garbage_intel/data_workbench.py`, os testes `tests/test_w3_22b.py` e
`docs/W3_22B.md` não existiam nesta base: foram restaurados de
`orchestration/w7-restore-lost` (idênticos a `orchestration/w3-22b`, onde foram
publicados por `b56cbb5`). Conferência feita com
`git show orchestration/w7-restore-lost:garbage_intel/data_workbench.py` e
`git show orchestration/w3-22b:...`. Nenhum módulo foi duplicado: as correções
foram aplicadas ao módulo existente.

Critérios verificados por ideia: implementação presente, documentação, teste,
operação offline/pura e respeito aos não-objetivos (somente biblioteca padrão,
sem rede, subprocesso, consulta a pessoas, alteração de `api.py`, `web/`,
`db.py` ou APIs existentes; nenhuma gravação sem caminho/conexão fornecida pelo
chamador e nenhuma correção silenciosa de dados).

## Auditoria por ID

| ID | Implementação | Doc | Teste | Offline | Não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-1076 | `exact_groups`, `approximate_groups`, `deduplicate` | Sim (`W3_22B.md`) | Sim (`test_w3_22b.py`) | Sim | Somente relatórios; entradas intactas | OK |
| G-1077 | `DedupKeyPolicy` | Sim | Sim | Sim | Chaves declarativas, sem reescrita | OK |
| G-1078 | `external_id_collisions` | Sim | Sim | Sim | Sem consulta externa; `content_conflict` informativo | OK |
| G-1079 | `nested_values`, `nested_lookup`, `query_nested`, `TraversalLimit` | Sim | Sim | Sim | Profundidade/itens limitados | OK |
| G-1080 | `parse_time_range`, `filter_by_time`, `resolve_timezone` | Sim | Sim | Sim | Timezone explícito, sem relógio local implícito | OK + lacuna corrigida |
| G-1081 | `time_window_aggregation` | Sim | Sim | Sim | Contagens por janela, sem mutação | OK |
| G-1082 | `DatasetRegistry`, `SavedQueryStore` | Sim | Sim | Sim (URI `mode=ro`) | Somente cópias registradas; SHA-256 opcional | OK |
| G-1083 | `classify_sql`, `SqlSafety`, `_read_only_authorizer` | Sim | Sim | Sim (banco descartável) | Nenhuma escrita/ATTACH/função desconhecida | OK + lacuna corrigida |
| G-1084 | `explain_query` | Sim | Sim | Sim (progress handler) | DB aberto em `mode=ro` | OK |
| G-1085 | `IndexRequestBoard` | Sim | Sim | Sim | `pending` até conexão do chamador | OK |
| G-1086 | `field_cardinality`, `recurring_filter_fields` | Sim | Sim | Sim | Estimativas sobre dados do chamador | OK |
| G-1087 | `tokenize_identifier`, `build_prefix_index`, `prefix_search` | Sim | Sim | Sim | Prefixos e saída limitados | OK |
| G-1088 | `SynonymDictionary` | Sim | Sim | Sim | Persistência local em JSON, sem serviços | OK |
| G-1089 | `regex_search` e NFA limitado | Sim | Sim | Sim | Sem `re` com backtracking; falha fechada | OK + lacuna corrigida |
| G-1090 | `parse_event_query`, `run_event_query`, `evaluate_event_query` | Sim | Sim | Sim | Sem `eval`/`exec` | OK + lacuna corrigida |
| G-1091 | `validate_query`, `validate_sql`, `validate_event_query` | Sim | Sim | Sim | Validação estática antes da execução | OK |
| G-1092 | `export_query_result` | Sim | Sim | Sim (escrita atômica no `path` do chamador) | Envelope versionado com SHA-256 | OK |
| G-1093 | `dataset_quality` | Sim | Sim | Sim | Relatório; nenhum registro alterado | OK + lacuna corrigida |
| G-1094 | `schema_snapshot`, `schema_diff` | Sim | Sim | Sim | Snapshot por importação, sem escrita | OK |
| G-1095 | `DriftMonitor` | Sim | Sim | Sim | `data_corrected=False`, `auto_corrected=False` | OK |
| G-1096 | `IngestionCostTracker` | Sim | Sim | Sim | Modelo tarifário configurável | OK |
| G-1097 | `MemoryBudget`, `IngestionJob`, `run_ingestion_job` | Sim | Sim | Sim | Cancelamento cooperativo; nenhuma thread morta | OK |
| G-1098 | `BatchRunner` | Sim | Sim | Sim (checkpoint atômico no `path` do chamador) | Retomada por offset, sem reprocessar | OK + lacuna corrigida |
| G-1099 | `ParserContract`, `invoke_parser`, `ParserResult` | Sim | Sim | Sim | Diagnósticos em vez de exceções | OK |
| G-1100 | `document_parser`, `document_parsers` | Sim | Sim | Sim | Markdown gerado de contratos locais | OK |

## Lacunas corrigidas

1. **G-1083** — `classify_sql` aceitava `WITH x AS (...) INSERT/UPDATE/DELETE/REPLACE ...`:
   a compilação com `EXPLAIN` em banco descartável não expunha as ações de
   escrita ao autorizador e a checagem só examinava a palavra inicial
   (`WITH`). Agora o enunciado mascarado é varrido por palavras-chave de
   mutação em qualquer posição; `WITH ... SELECT`, identificadores com
   `update_time` e literais `'insert'` continuam aceitos.
2. **G-1080** — `filter_by_time` aplicava `start_dt.tzinfo` (sempre UTC) a
   timestamps ingênuos dos registros, descartando o `tz` explícito informado.
   Passa a resolver `zone = resolve_timezone(tz)` e a interpretar esses valores
   nela; timestamps com offset continuam normalizados para UTC.
3. **G-1090** — `!=` em campo multivalorado era tratado como "algum elemento
   difere" (`[1, 2] != 1` casava). Passa a ser a negação da igualdade sobre o
   campo, mantendo `=`, `~` e `=~` com semântica de existência.
4. **G-1093** — `dataset_quality` calculava `missing = registros - valores`,
   produzindo contagem negativa quando um campo aninhado tinha vários valores
   no mesmo registro. Agora `present`/`missing` contam registros e
   `value_count` preserva a quantidade de valores.
5. **G-1098** — `BatchRunner` reiniciava a numeração dos lotes em `0` após a
   retomada, duplicando identificadores no estado persistido. O índice agora é
   derivado de `start // batch_size`.
6. **G-1089** — `regex_search` ignorava silenciosamente flags não suportadas
   (por exemplo `x`) e escapes desconhecidos (`\1` virava literal `1`),
   contrariando a falha fechada declarada. `m` agora afeta `^`/`$`; outras
   flags geram `reason='unsupported_flag'` e escapes de letras/dígitos não
   listados geram `reason='pattern_limit'`.

Nenhuma assinatura pública, constante de limite ou versão de formato foi
alterada. Ideias já implementadas não foram duplicadas. Nenhum documento
proibido (README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/
INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi editado.

## Testes

Somente o módulo afetado foi executado:

```
python -m unittest discover -s tests -p 'test_w3_22b.py' -v
Ran 34 tests ... OK
```

Os 6 testes de regressão em `GapClosureTests` cobrem cada lacuna acima com
dados sintéticos e arquivos temporários, sem rede, subprocesso ou serviços.
