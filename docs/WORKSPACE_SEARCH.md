# Busca no workspace

`garbage_intel.workspace.global_search()` é a única entrada pública para a
busca global. Ela procura em casos, entidades, fontes, evidências,
observações, análises de arquivo e indicadores do próprio workspace. Não há
consulta a pessoas, usuários, vazamentos ou serviços externos: a busca é
local, somente leitura e usa apenas a biblioteca padrão.

## Motores

| Engine | Quando | Ordem dos grupos |
| --- | --- | --- |
| `fts5` | SQLite com FTS5 e tabela `search_index` presente | casos, entidades, fontes, evidências, observações, arquivos, indicadores |
| `like` | sem FTS5, sem índice, ou expressão MATCH inválida | mesmos grupos; `best` vazio |

O formato de resposta é idêntico nos dois casos: `query`, `engine`, `best`,
`groups`, `total` e `limit`. Cada grupo traz `key`, `label`, `total` e `items`.
Cada item tem `id`, `kind`, `title`, `title_marked`, `snippet`, `score` (0.0 no
fallback) e as chaves de navegação (`view`, `investigation_id`, `entity_id`,
`source_id`, `evidence_id`, `file_analysis_id`, `indicator_type`).

Consultas com menos de dois caracteres retornam `total: 0` e a mensagem
`Enter at least two characters to search.` O limite padrão vem de
`search.result_limit` e é fixado entre 1 e 20.

## Sintaxe de consulta (`fts_query`)

A entrada do usuário **nunca** chega ao FTS5 como sintaxe crua. A função
`fts_query(text)` devolve uma expressão MATCH segura:

- palavras e trechos entre aspas viram frases entre aspas; pontuação
  (`-`, `.`, `@`, `_`, `/`) fica dentro da frase;
- o último termo recebe `*` (correspondência por prefixo);
- `AND`, `OR` e `NOT` soltos são operadores; a mesma palavra entre aspas
  (`"OR"`) continua literal;
- parênteses balanceados agrupam expressões, com profundidade máxima de 3;
- no máximo 12 termos; caracteres de controle são removidos;
- parênteses sem par, operadores no início/fim e sequências inválidas são
  convertidos em termos literais;
- antes de usar a expressão, ela é compilada em uma tabela FTS5 temporária.
  Se falhar, a função usa a forma totalmente literal (termos apenas,
  separados por AND implícito).

Exemplos:

```python
fts_query("login-secure.example")        # '"login-secure.example"*'
fts_query('a "OR" NEAR(b)')              # '"a" "OR" "NEAR(b)"*'
fts_query("alpha OR beta")               # '"alpha" OR "beta"*'
fts_query("(alpha OR beta) AND gamma")   # '("alpha" OR "beta") AND "gamma"*'
fts_query("NOT beta")                    # '"NOT" "beta"*'  (NOT sem esquerda é literal)
fts_query("   ...   ")                   # ''
```

Operadores são opcionais: uma busca sem eles continua sendo uma AND
implícita entre todos os termos. Isso preserva o comportamento anterior para
consultas comuns e evita erros de sintaxe com entrada arbitrária.

## Ranking, destaque e snippet

O índice FTS5 usa `unicode61 remove_diacritics 2`; `Operação` é encontrada por
`operacao` e `Cobalto` por `cobal`. A pontuação vem de
`bm25(search_index, 0.0, 0.0, 8.0, 1.0)`: título pesa oito vezes o corpo, e
as colunas não indexadas (`kind`, `ref_id`) não influenciam. A ordem é
determinística (`score, kind, ref_id`) e `score` é devolvido como valor
positivo arredondado a três casas. `best` contém até oito acertos únicos
entre todos os grupos, sem repetir o mesmo `(kind, ref_id)`.

`title_marked` e `snippet` usam os marcadores `\x02` (abertura) e `\x03`
(fechamento). O snippet vem do corpo indexado (12 tokens); quando o corpo não
contém o termo, a função usa o título destacado para não devolver um trecho
sem sentido.

## Fallback LIKE

Sem índice FTS5, a busca divide a consulta com o mesmo analisador de termos,
escapa `%`, `_` e `\` via `search_pattern()` e exige que **todos** os termos
apareçam em pelo menos uma coluna do registro (AND entre termos). Assim,
`login secure` encontra `login-secure.example`, e `%` ou `_` digitados pelo
usuário são texto literal, não curinga.

O fallback também devolve `title_marked` e `snippet`: a marcação é
case-insensitive e insensível a acento (NFD + `casefold()`), com mapeamento de
posições para não deslocar o texto original. O snippet tem no máximo 160
caracteres, é centrado no primeiro acerto e usa `…` para indicar corte.

## Sincronização do índice

Os gatilhos `search_<tabela>_insert/update/delete` mantêm `search_index`
atualizado. `SEARCH_INDEX_SOURCES` descreve as seis origens indexadas e é um
espelho de `db.SEARCH_SOURCES` com a inclusão do objetivo do caso (migração
14), para que uma reparação não remova texto já indexado.

- `search_index_status(database)` — relatório somente leitura: `available`,
  `present`, `in_sync` e, por origem, `missing_triggers`, `indexed`,
  `records` e `in_sync`.
- `sync_search_index(database, force=False)` — recria gatilhos ausentes e
  reindexa as origens com contagem divergente; `force=True` também reconstrói
  origens com contagem saudável, útil quando o texto do índice foi alterado
  diretamente. Devolve `repaired` e o status final.
- `_ranked_search()` chama a mesma reparação antes de consultar. Portanto,
  uma linha apagada manualmente do índice é recuperada na próxima busca.

A reparação não cria tabelas nem colunas, não altera a versão de esquema e
não reindexa uma origem já sincronizada. Se a tabela `search_index` não
existir, a busca usa o fallback LIKE — a sincronização não a recria.

## Testes

`tests/test_workspace_search.py` cobre tokenização e limites, operadores e
expressões inválidas, ranking determinístico, marcação/snippet (inclusive
quando o corpo não casa), acentos e prefixos, fallback com caracteres
curinga, reparação de gatilhos e divergências, limite de resultados e o
bloqueio do módulo `global-search`.
