# Telas das utilidades locais (`views-utilities.js`)

`web/views-utilities.js` expõe três telas para módulos que já existem no backend
e ainda não tinham interface:

| View | Registro | Módulo de origem |
| --- | --- | --- |
| Auditoria de schema | `G.views.schemaAudit` | `garbage_intel.schema_audit` |
| Auditoria de exclusão | `G.views.deletionAudit` | `garbage_intel.deletion_audit` |
| Cache de parser | `G.views.parserCache` | `garbage_intel.parser_cache` |

É JavaScript clássico em IIFE, dentro do namespace `window.GARBAGE`. Não há
módulos ES, CDN, `eval`, `innerHTML` nem dados de exemplo de pessoas. Os textos
de ajuda e os rótulos seguem o padrão PT-BR das outras telas.

## Contrato HTTP esperado

Os caminhos abaixo são os padrões usados pela view. Se a fiação escolher
outros caminhos, defina `window.GARBAGE_UTILITY_ENDPOINTS` em um arquivo
externo carregado **antes** de `views-utilities.js`, com as mesmas chaves:

```js
window.GARBAGE_UTILITY_ENDPOINTS = {
  schema: "/api/utilities/schema-audit",
  migrations: "/api/utilities/schema-audit/migrations",
  wal: "/api/utilities/schema-audit/wal",
  deletionVerify: "/api/utilities/deletion-audit/verify",
  deletionReport: "/api/utilities/deletion-audit",
  parserCache: "/api/utilities/parser-cache",
};
```

| Método | Caminho | Corpo | Resposta usada pela tela |
| --- | --- | --- | --- |
| GET | `/api/utilities/schema-audit` | — | Dicionário de `audit_schema()`: `consistent`, `expected_tables`, `actual_tables`, `missing_tables`, `unexpected_tables`, `expected_indexes`, `actual_indexes`, `missing_indexes`, `unexpected_indexes`, `missing_columns` (mapa `tabela -> colunas`), `reference_missing_tables`, `api_model_issues` (mapa `modelo -> {table, missing_fields}`). |
| GET | `/api/utilities/schema-audit/migrations` | — | Dicionário de `check_idempotent_migrations()`: `consistent`, `migration_count`, `duplicate_migration_descriptions`, `first_run_differences`, `second_run_differences`, `tables`, `indexes`. |
| GET | `/api/utilities/schema-audit/wal` | — | Dicionário de `wal_report()`: `journal_mode`, `page_size`, `page_count`, `freelist_count`, `database_size_bytes`, `wal_size_before_bytes`, `wal_size_after_bytes`, `shm_size_bytes`, `checkpoint`. |
| POST | `/api/utilities/deletion-audit/verify` | `{"report": <relatório>}` | `{"valid": true|false}` (ou `{"ok": ...}`) e, opcionalmente, `{"reasons": [...]}`. Deve chamar `verify_deletion_report()`; com o banco disponível, também confirma a ausência das linhas. |
| POST | `/api/utilities/deletion-audit` | `{"investigation_id": "...", "actor": "interface"}` | O relatório de `deletion_report()`, com `summary`, `artifacts`, `evidence_preserved` e `digest`. Esta rota **remove** caches, análises derivadas e resultados; a tela pede confirmação antes de chamá-la. |
| GET | `/api/utilities/parser-cache` | — | `stats()` mais as chaves em `keys`: `entries`, `total_bytes`, `max_entries`, `max_size_bytes`, `directory`, `keys: [{identifier, input_sha256, parser_version, options_sha256, created_at, last_access, size_bytes}]`, ordenadas da menor para a maior recência. |
| DELETE | `/api/utilities/parser-cache?identifier=<id>` | — | `{"removed": 1}` após `invalidate()` de uma chave exata. |
| DELETE | `/api/utilities/parser-cache` | — | `{"removed": n}` após `clear()`. |

As telas tratam erros inline (`G.inlineError`) e não assumem que a API está
disponível: se um endpoint não existir, o painel correspondente mostra o erro
de validação/404 sem quebrar a navegação. As três auditorias de schema e a
listagem do cache são carregadas automaticamente; a emissão de relatório e a
invalidação/limpeza de cache exigem confirmação (`G.confirm`).

## Privacidade

* A tela de auditoria de schema mostra apenas nomes de tabelas, índices,
  colunas e campos.
* A tela de exclusão mostra contagens, hashes e o ID da investigação — nunca
  as chaves de consulta (`keys`), que podem conter valores de pessoas, nem o
  ator que emitiu o relatório. A emissão usa o ator genérico `interface`.
* A tela de cache mostra somente hashes, versão do parser, datas e tamanhos.
  O payload cacheado nunca é lido ou exibido.
* Nenhum valor é enviado a terceiros: todas as chamadas usam `G.api` (fetch
  para a API local).

## Fiação (fora deste arquivo)

1. Registrar `views-utilities.js` em `web/index.html` e em
   `garbage_intel.api._STATIC_FILES`, **depois** de `app.js`.
2. Registrar rotas/navegação em `web/app.js` com os nomes exatos
   `schemaAudit`, `deletionAudit` e `parserCache`.
3. Implementar os endpoints da tabela acima em `garbage_intel/api.py`.
4. Validar com `node --check web/views-utilities.js` e com
   `python -m unittest tests.test_ui_assets -v`.

## Limitações

* O relatório de exclusão prova consistência interna (cadeia de provas e
  digest) e, se a API consultar o banco, a ausência das linhas. Não é
  assinatura digital nem cobre dados fora das tabelas listadas.
* `wal_report()` pode emitir um checkpoint `PASSIVE`; a view avisa que o
  arquivo WAL pode não diminuir, pois é reaproveitado.
* A emissão do relatório é permanente para caches, análises derivadas e
  resultados: evidências e registros do caso são preservados, mas a exclusão
  não pode ser desfeita.
