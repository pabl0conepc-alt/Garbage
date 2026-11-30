# Artefatos de navegador (área 06)

Leitura **somente leitura** de cópias de bancos de navegador fornecidas pelo
próprio proprietário dos dados. Cobertura:

| ID | Artefato | Função |
| --- | --- | --- |
| G-0251 | Histórico do Chromium (`History`) com validação de schema | `chromium_history()` + `validate_schema()` |
| G-0252 | `places.sqlite` do Firefox preservando a origem | `firefox_places()` |
| G-0253 | Downloads com caminho, estado e timestamps | `browser_downloads()` |

Módulo: `garbage_intel/browser_artifacts.py`. Somente biblioteca padrão
(`sqlite3`, `datetime`, `pathlib`). Sem integração com `api.py`, `web/` ou banco
do caso: a quem chama cabe decidir o que persistir.

## Uso permitido

O operador aponta explicitamente para uma **cópia** do banco (por exemplo,
`cp History /tmp/analise/History`). O módulo não procura perfis, não lê diretórios
de usuário automaticamente, não abre credenciais, cookies, sessões, formulários
ou senhas salvas, e não correlaciona os registros a pessoas. Somente dados
técnicos de navegação presentes no arquivo são devolvidos: URLs, títulos, horários
de visita, destino de download, bytes e estado. A autorização para coletar e
analisar a cópias é responsabilidade do operador.

## Garantia de não alteração

Toda conexão usa `sqlite3.connect(uri, uri=True)` com
`file://...?mode=ro&immutable=1` e `PRAGMA query_only = ON`:

- `mode=ro` impede escrita no arquivo;
- `immutable=1` impede a criação de arquivos `-journal`, `-wal` ou `-shm` ao
  lado da cópia (o SQLite não tenta recuperar transações nem bloqueios);
- `query_only` é uma segunda barreira contra escrita na própria conexão;
- toda conexão é fechada com `contextlib.closing`, mesmo em caso de erro.

Como `immutable=1` ignora sidecars WAL, faça um *checkpoint* ou copie o banco com
o WAL já integrado antes de analisá-lo; caso contrário, visitas recentes podem
não aparecer. O arquivo original nunca é modificado — apenas lido.

## API

### `validate_schema(path, expected_tables) -> dict`

Verifica, comparando sem diferenciar maiúsculas, se as tabelas esperadas existem
no `sqlite_master`. `expected_tables` deve ser um iterável de nomes não vazios
(uma *string* sozinha não é aceita).

- Tabelas faltando ou entrada malformada: levanta `ValidationError` (subclasse
  de `ValueError`) com os nomes ausentes.
- Sucesso: devolve `{"valid": True, "expected": [...], "present": [...],
  "missing": [], "tables": [...]}`; `tables` lista todas as tabelas do banco.

### `chromium_history(path, *, limit=None) -> list[dict]`

Exige a tabela `urls`. Se `visits` existir e tiver linhas, devolve **um registro
por visita**, com `urls` juntada por `visits.url = urls.id`; se não houver visitas,
usa as linhas agregadas de `urls` (`last_visit_time`, `visit_count`). Ordenação:
mais recente primeiro. Tabelas ausentes ou colunas obrigatórias faltando geram
`ValidationError`.

### `firefox_places(path, *, limit=None) -> list[dict]`

Exige `moz_places`. Com `moz_historyvisits` populada, devolve um registro por
visita (`place_id = moz_places.id`); sem visitas, usa `moz_places`. Ordenação:
mais recente primeiro. O campo `source` dos registros é sempre `"firefox"`,
mesmo quando o arquivo foi renomeado — a origem vem do schema, não do nome do
arquivo.

### `browser_downloads(path, *, limit=None) -> list[dict]`

Detecta o navegador pelo schema: `downloads` → Chromium; `moz_downloads` →
Firefox. Se as duas tabelas existirem, levanta `ValidationError` para não
atribuir uma origem incorreta; se nenhuma existir, lista as tabelas encontradas.
Aceita tanto os campos antigos do Firefox (`start_time`/`end_time` em
microssegundos) quanto os atuais (`tm_begin_seconds`/`tm_end_seconds` em
segundos).

`limit` é opcional nas três funções de leitura: inteiro positivo ou `None`
(sem limite).

## Esquema comum de saída

Todas as funções devolvem listas de dicionários com **exatamente** as mesmas
chaves, na ordem de `RECORD_FIELDS`; campos não aplicáveis são `None` e textos
ausentes são `""`:

| Chave | Conteúdo |
| --- | --- |
| `source` | `"chromium"` ou `"firefox"` — origem explícita, derivada do schema |
| `artifact` | `"history"` ou `"downloads"` |
| `id` | ID do registro principal (visita ou download) |
| `url_id`, `visit_id` | IDs da URL e da visita quando disponíveis |
| `url`, `title` | URL e título da página, ou URL de origem e nome do arquivo |
| `time`, `start_time`, `end_time` | eventos em ISO-8601 UTC (`...Z`) |
| `visit_count`, `typed_count` | contadores agregados do histórico |
| `transition`, `visit_type` | tipo de transição (Chromium) / visita (Firefox) |
| `referrer` | URL de referência do download (Chromium) |
| `target_path` | caminho de destino do download, exatamente como está no banco |
| `state` | estado normalizado (`complete`, `finished`, `failed`, `paused`…) |
| `received_bytes`, `total_bytes` | bytes recebidos e totais |
| `duration_us` | duração real da visita em microssegundos (Chromium `visit_duration`); vazio no Firefox |
| `session_id` | identificador de sessão do `moz_historyvisits` (Firefox), não uma duração |
| `hidden` | sinal de ocultação da URL no histórico |

Conversões de tempo:

- Chromium: microssegundos desde 1601-01-01 UTC (época FILETIME);
- Firefox `moz_places`/`moz_historyvisits` e downloads legados: microssegundos
  desde 1970-01-01 UTC;
- Firefox downloads modernos: segundos desde 1970-01-01 UTC;
- valores nulos, não positivos ou fora do intervalo representável viram `""`.

Estados são mapeados para texto (`unknown:<n>` quando o código não é conhecido),
e os tipos de visita/transição para os rótulos usuais do Chromium e do Firefox.

## Testes

Bancos SQLite sintéticos, criados em diretório temporário; nenhum perfil real é
lido. O teste de integridade compara bytes, hash SHA-256, tamanho e `mtime` antes
e depois das leituras e verifica que nenhum arquivo `-journal`/`-wal` aparece.

```sh
python3 -m unittest tests.test_browser_artifacts -v
```

## Limites

- Não há extração de senhas, cookies, tokens, autocomplete, caches ou conteúdo
  de páginas — apenas metadados de navegação/download.
- Não há identificação de pessoa, montagem de perfil ou enriquecimento externo.
- WAL não integrado é ignorado por `immutable=1`; bancos corrompidos geram
  `sqlite3.DatabaseError`.
- O módulo não registra nem exporta os dados automaticamente; isso depende de
  decisão e permissão do operador.
