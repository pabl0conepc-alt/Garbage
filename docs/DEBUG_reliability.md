# Depuração de confiabilidade (parser/cache/schema/deletion/bulk-import)

Escopo: `garbage_intel/parser_limits.py`, `parser_cache.py`, `schema_audit.py`,
`deletion_audit.py`, `bulk_import.py`, testes e docs associados. Sem rede, sem
dependências novas e sem alterações em `api.py`, `web/` ou docs proibidos.

Foram encontrados **5 bugs reais**. Cada repro abaixo falha no `HEAD` original e
passa após a correção (confirmado executando os testes novos contra uma árvore
limpa gerada com `git archive HEAD`).

| # | Bug | Severidade | Reprodução mínima | Causa | Correção | Teste de regressão | Arquivos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `check_number(int)` subconta dígitos e deixa inteiros gigantes passarem do limite | Alta | `check_number(10**18, Limits(max_number_digits=18))` retorna `18` em vez de levantar `LimitExceeded("number", 19, 18)`; `10**19` e `12345678901234567890` também retornam `18` | `_int_digits` somava 18 por chunk e acrescentava o chunk mais significativo **somente quando `digits == 0`**; a cada wrapping em `10**18` o último pedaço era descartado | Contar cada chunk como 18 dígitos e **sempre** somar `len(str(magnitude))` do pedaço final (`< 10**18`, sem converter o int gigante em str) | `ParserLimitsTests.test_int_digit_count_is_exact_across_chunks` | `garbage_intel/parser_limits.py`, `tests/test_parser_limits.py`, `docs/PARSER_LIMITS.md` |
| 2 | Rotação por symlink não detectada: arquivo novo é reimportado desde o byte 0 | Alta | `feed.jsonl` → `a.jsonl`, ler 1 registro; reposicionar o symlink para `b.jsonl`; `read_new()` devolve `{"id": 9}` em vez de `FileRotatedError` | O estado era indexado por `realpath(caminho)`; ao reposicionar o symlink o realpath muda, então a chave nova não encontrava o checkpoint e o arquivo era tratado como novo | Indexar por `abspath` do caminho usado pelo chamador (sem resolver symlink); `stat` continua seguindo o symlink para obter `st_dev/st_ino`. Estados antigos em `realpath` são adotados na primeira leitura; `reset()` remove ambas as chaves | `IncrementalReaderTests.test_detects_symlink_repoint_as_rotation` | `garbage_intel/bulk_import.py`, `tests/test_bulk_import.py`, `docs/BULK_IMPORT.md` |
| 3 | Relatório de exclusão incompleto/forjável: chaves além de `MAX_KEYS` some e a exclusão não é verificável | Média-Alta | Gerar `MAX_KEYS + 5` cache rows de um caso; `deletion_report()` grava `quantity` com todas elas mas só `MAX_KEYS` chaves; reinserir uma chave não listada e `verify_deletion_report(report, db)` continua `True` | `_make_record` truncava `keys` em 500 mas mantinha `quantity` com a contagem total; o verificador só checa as chaves listadas e não exige `quantity == len(keys)` | Dividir grupos grandes em vários registros encadeados de no máximo `MAX_KEYS` chaves (todas listadas) e rejeitar no verificador `quantity != len(keys)` | `DeletionAuditTests.test_large_group_records_every_key_and_detects_reintroduction` | `garbage_intel/deletion_audit.py`, `tests/test_deletion_audit.py`, `docs/DELETION_AUDIT.md` |
| 4 | Verificação de migração idempotente ignorava mudanças de SQL de trigger/índice/tabela | Média | Com `db.initialize` alterado para recriar `audit_drift` com SQL diferente a cada chamada, `check_idempotent_migrations()` devolve `consistent=True`, `second_run_differences=[]` | `_snapshot` guardava só os **nomes** de tables/indexes/triggers; `_differences` comparava conjuntos de nomes, então uma redefinição in-place era invisível | Snapshot passa a guardar `(nome, sql)` e `_differences` reporta `... changed: <nome>` quando a definição difere | `IdempotentMigrationTests.test_repeated_trigger_redefinition_is_detected` | `garbage_intel/schema_audit.py`, `tests/test_schema_audit.py`, `docs/SCHEMA_AUDIT.md` |
| 5 | Footer Parquet malformado vaza `TypeError` cru em vez de `BulkImportError` | Baixa-Média | Footer com campo 2 (`schema`) ou 5 (`key_value_metadata`) escalar: `read_parquet_metadata()` levanta `TypeError: 'int' object is not iterable` | `for element in fields.get(2) or []` e `for pair in fields.get(5) or []` assumem lista sem validar o tipo decodificado do Thrift | Validar que os campos 2, 4 e 5 são listas; caso contrário levantar `BulkImportError` com mensagem estável | `ParquetTests.test_rejects_malformed_footer_field_types` | `garbage_intel/bulk_import.py`, `tests/test_bulk_import.py`, `docs/BULK_IMPORT.md` |

## Hipóteses investigadas sem bug real

- **Chaves de cache colidindo / invalidação errada:** `make_key` usa `":".join`
  com dois digests hex de 64 chars; a decomposição pela direita é inequívoca
  (testado com `parser_version` contendo `:`). `invalidate()` por bytes exige
  `parser_version` e usa as mesmas opções; o comportamento com `options`
  diferentes é o contrato documentado, não uma falha. Nenhuma alteração.
- **LRU com limites errados:** modelo aleatório de 30 séries de 40 operações
  `put`/`get` comparou contagem **e** conjunto de chaves sobreviventes com um
  LRU de referência; nenhuma divergência. Nenhuma alteração.
- **Corrida:** todos os métodos públicos de `ParserCache` usam o mesmo
  `RLock`; escrita atômica via `mkstemp` + `os.replace`. Concorrência entre
  processos é explicitamente um não-objetivo documentado. Nenhuma alteração.
- **Orçamento de expansão não cumulativo:** `Budget.consume` acumula e
  `read_bounded` debita cada chunk; os testes de orçamento cumulativo e gzip
  bomb passam. Nenhuma alteração.
- **Purge que apaga evidência:** `deletion_audit` só usa `_TARGETS` fixo e
  parâmetros ligados; evidência, custódia e registros do caso não aparecem em
  nenhum `DELETE`. Nenhuma alteração.
- **Relatório forjável por assinatura ausente:** o módulo declara
  explicitamente que o hash não é assinatura nem Timestamp externo; o que era
  corrigível (cobertura incompleta das chaves) está no bug 3.

## Verificação

Somente os cinco módulos-alvo foram executados:

```
python -m unittest tests.test_parser_limits tests.test_parser_cache \
  tests.test_schema_audit tests.test_deletion_audit tests.test_bulk_import
Ran 65 tests ... OK
```
