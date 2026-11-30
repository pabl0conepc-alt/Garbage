# W10 — fechamento de lacunas do bloco G-0285..G-0300 (W3-06C)

Auditoria feita sobre `orchestration/wave-3`; para os três arquivos do bloco a
árvore é igual a `orchestration/w3-06c`, conferido com
`git show orchestration/w3-06c:garbage_intel/local_app_artifacts.py`,
`git show orchestration/w3-06c:tests/test_w3_06c.py` e
`git show orchestration/w3-06c:docs/W3_06C.md`. Nenhum módulo foi duplicado:
todos os 16 itens continuam em `garbage_intel/local_app_artifacts.py`. Os
auxiliares adjacentes (`browser_artifacts`, `browser_local_artifacts`,
`browser_profile_artifacts`, `schema_audit`, `redaction`) não implementam
nenhum destes IDs e permanecem intocados.

Legenda: **OK** = verificado; **corrigido** = lacuna fechada neste commit.
"Offline" = somente biblioteca padrão mais `garbage_intel.errors`, sem rede,
processo, execução de amostra ou escrita no artefato de origem.

## Matriz por ID

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0285 | `parse_sync_log()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | classifica apenas a cópia, sem consultar conta remota | OK |
| G-0286 | `parse_sync_log()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | `version_conflict` não é fundido com conflito genérico | OK |
| G-0287 | `parse_git_log()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | autor do reflog é descartado, nunca perfilado | OK |
| G-0288 | `parse_package_cache()` | `docs/W3_06C.md` | `tests/test_w3_06c_gaps.py` | OK | apenas nomes e versões de índice, sem conteúdo de pacotes | corrigido: `index_version` de exportação JSON entrou no resumo |
| G-0289 | `parse_proxy_export()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | credenciais mascaradas, segredos nunca devolvidos | OK |
| G-0290 | `parse_email_failure_log()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | falhas técnicas locais, sem ler perfis de pessoas | OK |
| G-0291 | `clock_skew_report()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | infere epoch sem ajustar os dados originais | OK |
| G-0292 | `relevant_apps_report()` | `docs/W3_06C.md` | `tests/test_w3_06c_gaps.py` | OK | inventário sem conteúdo e sem diretório pessoal exposto | corrigido: caminhos `root`/`path` e query `WALK` mascarados |
| G-0293 | `NavigationMaskPolicy.apply()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | mascara URL/caminho antes de compor o caso | OK |
| G-0294 | `ImportWindow` + `read_sqlite_rows()` | `docs/W3_06C.md` | `tests/test_w3_06c_gaps.py` | OK | janela/limite são aplicados, inclusive em tempo numérico | corrigido: epoch informado converte colunas antes do filtro |
| G-0295 | `read_sqlite_rows()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | só `SELECT`, sem `LIMIT` do chamador, leitura `ro`/`immutable` | OK |
| G-0296 | `sqlite_schema_info()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | lê metadados do schema, nunca o conteúdo das linhas | OK |
| G-0297 | `write_fixture_profile()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | somente perfis `.invalid` em diretório temporário | OK |
| G-0298 | `sqlite_integrity()` | `docs/W3_06C.md` | `tests/test_w3_06c.py` | OK | sinaliza WAL ao lado da cópia, sem abrir sidecars | OK |
| G-0299 | `aggregate_report()` / `build_statistics()` | `docs/W3_06C.md` | `tests/test_w3_06c_gaps.py` | OK | descarta conteúdo e agora mascara caminhos nos metadados | corrigido: máscara aplicada a `read`/`schema_version`/`root` |
| G-0300 | `BrowserAdapter` / `ADAPTERS` / `detect_family()` | `docs/W3_06C.md` | `tests/test_w3_06c_gaps.py` | OK | família por schema e marcador, nunca por nome de arquivo | corrigido: heuristic de nome removido |

## Lacunas encontradas e correções

1. **G-0288 (resumo incompleto)** — exportações JSON com `index_version`
   dentro de `packages` geravam `summary.index_versions == []` quando não havia
   a chave `indexes`. O resumo agora reúne as duas origens.
2. **G-0292/G-0299 (não-objetivo de mascaramento)** — `relevant_apps_report()`
   devolvia `root`, `apps[].path` e a query `WALK` com `/home/<user>` intacto, e
   `aggregate_report()` preservava esses caminhos. Um helper único
   `_mask_report_paths()` mascara campos `path`/`root` em todos os relatórios,
   inclusive o modo agregado. A query SQL executada continua intacta para
   auditoria (G-0295).
3. **G-0294/G-0300 (janela ignorada em SQLite)** — `read_sqlite_rows()` filtrava
   `time_column` com `_parse_timestamp()`, que devolve `None` para epochs
   numéricos grandes; um histórico Chromium fora da janela era aceito. O novo
   parâmetro `epoch` converte o valor bruto antes de `window.accepts()`, e os
   adaptadores passam seu próprio epoch.
4. **G-0300 (detecção por nome)** — `_looks_electron()` aceitava qualquer arquivo
   com `electron` no nome, reclassificando um Chromium comum sem marcador.
   Agora somente um `Preferences`/`preferences.json`/`electron.json` válido com
   a chave `electron` autoriza o adaptador Electron.
5. **Verificação das cinco dimensões** — o suíte original exercitava os
   parsers, mas não garantia cobertura documental por ID, fronteira offline,
   ausência de duplicação, presença de não-objetivo por ID e enforcement dos
   não-objetivos. `tests/test_w3_06c_gaps.py` cobre essas dimensões como
   regressão.

## Testes de regressão

`tests/test_w3_06c_gaps.py` (12 testes) verifica:

- os 16 IDs em `docs/W3_06C.md` e uma linha com não-objetivo e veredito para
  cada ID em `docs/W10_GAP_06C.md`;
- um callable público por ID e nenhuma reapresentação dos nomes em módulos
  adjacentes;
- imports apenas da biblioteca padrão e ausência de chamadas de rede/processo
  no AST do módulo;
- os quatro comportamentos corrigidos e a manutenção dos não-objetivos de
  mascaramento, autor descartado e somente `SELECT`.

Comando executado (somente suítes afetadas):

```bash
python3 -m unittest tests.test_w3_06c tests.test_w3_06c_gaps -v
```

Resultado: **33 testes, OK**, sem rede, sem execução de amostras reais e sem
gravação fora de diretórios temporários.

O hash do commit desta correção é informado no relatório final da subtarefa.
