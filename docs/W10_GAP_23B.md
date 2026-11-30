# Lacunas W10 — bloco G-1118..G-1134 (`orchestration/wave-3`)

Branch `orchestration/w10-w3-23b`, base `orchestration/wave-3` em `9105383`,
sem merge. Para cada ID foram conferidos **(a)** implementação, **(b)**
documentação em `docs/W3_23B.md`, **(c)** teste nominal em
`tests/test_w3_23b.py`, **(d)** operação offline/somente biblioteca padrão e
**(e)** não-objetivos (nenhuma avaliação de expressão, rede, banco, processo,
pessoa contatada, cor, fonte remota ou dependência externa). A referência
canônica foi lida com `git show orchestration/w3-23b:...`; o módulo, o teste e
o documento da base são idênticos aos da branch de origem (SHA-256 de
`garbage_intel/workbench.py`: `8754ac58a75f12b17da49b50ed3987256c960e88675850a5c180857a49f343aa`).

Não foi criado módulo novo. A unificação W3 mesclou as funções deste bloco em
`garbage_intel/operator_workbench.py` (mantendo `workbench.py` por
compatibilidade), as três correções foram aplicadas **nos dois lares** da
mesma API. Nenhuma assinatura pública mudou.

## Verificação por ID

Legenda: **OK** = (a)–(e) conferidos e reprodução nominal executada;
**corrigido** = achado reproduzido e coberto por teste de regressão neste
branch; **pulado** = ideia já entregue no frontend, sem duplicação.

| ID | API / onde está | I | D | T | O/N | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-1118 | `render_snippet`, `SnippetLibrary`, `BUILTIN_SNIPPETS` | ok | ok | ok | ok — `{{var}}` é substituição de texto, nunca `eval` | OK |
| G-1119 | `render_exam_report`, `template_for_exam` | ok | ok | ok | ok — Markdown determinístico, sem recursos externos | **corrigido** (values de snippet podiam injetar títulos/pipes) |
| G-1120 | `PaneLayout`, `resize_pane`, `pane_pixels` | ok | ok | ok | ok — somas em milésimos, arquivo local explícito | OK |
| G-1121 | `focus_plan` | ok | ok | ok | ok — anunciar/preservar contexto sem eliminar regiões | OK |
| G-1122 | `web/app.js` (`commandActions`, `commandNavItems`) | ok | ok | ok (`test_ui_wiring`) | ok — ações locais declaradas | pulado — sem duplicação |
| G-1123 | `web/keyboard.js`, `docs/UI_KEYBOARD.md` | ok | ok | ok (`test_ui_assets`) | ok — conflitos detectados localmente | pulado |
| G-1124 | `web/keyboard.js` (navegação em tabelas/árvores) | ok | ok | ok (`test_ui_wiring`) | ok | pulado |
| G-1125 | `web/a11y.js` (`semanticText`) | ok | ok | ok (`test_ui_wiring`) | ok — leitura semântica local | pulado |
| G-1126 | `web/a11y.css`, `web/style.css`, `docs/UI_CONTRAST.md` | ok | ok | ok (`test_ui_assets`) | ok — sem fonte remota | pulado |
| G-1127 | `resolve_typography`, `cycle_font_scale`, `typography_css` | ok | ok | ok | ok — escala e densidade independentes; nenhuma cor | OK |
| G-1128 | `configure_columns`, `project_rows` | ok | ok | ok | ok — entrada não mutada; colunas ocultas não vazam | OK |
| G-1129 | `TableQuery`, `apply_query`, `QueryStore` | ok | ok | ok | ok — JSON local selado por `digest` | OK |
| G-1130 | `compare_queries`, `FilterComparison` | ok | ok | ok | ok — comparação só dos filtros recebidos | OK |
| G-1131 | `selection_summary` | ok | ok | ok | ok — ids duplicados/ausentes são erros | OK |
| G-1132 | `copy_cell`, `ClipboardPayload` | ok | ok | ok | ok — payload inerte; a cópia é feita pelo chamador | OK |
| G-1133 | `export_table`, `write_export` | ok | ok | ok | **corrigido** — injeção de fórmula em CSV/TSV e corte no meio de linha | **corrigido** (2 achados) |
| G-1134 | `web/print.css`, `docs/UI_PRINT.md` | ok | ok | ok (`test_ui_wiring`) | ok — folha local, sem navegação | pulado |

## Lacunas corrigidas

1. **G-1133 — injeção de fórmula em CSV/TSV (W4-AUDIT-08, achado 7).**
   `export_table()` escrevia via `csv.writer` células começando com `=`, `+`,
   `-` ou `@` (inclusive após espaços). Uma planilha interpretava `=1+1`,
   `+SUM(A1)`, `-2+3` e `@cmd` como fórmula. Agora `_export_csv_cell()`
   prefixa `'` nesses valores, no cabeçalho e nas linhas, em CSV e TSV.
   Portado de `git show 4e49ed1:garbage_intel/workbench.py` (branch
   `orchestration/w6-fix-06`, não mesclada em `wave-3`).
2. **G-1133 — truncamento malformado (mesmo achado).** Com `max_chars`, o texto
   era cortado em `size_limit - 1`, no meio de uma linha CSV, embora
   `truncated=True`. Agora `_export_truncate()` recua até a última quebra de
   linha; a linha parcial é descartada e o artefato restante permanece
   analisável.
3. **G-1119 — quebra da promessa de texto inerte no snippet do relatório**
   (probe local desta auditoria). Os campos de seção passavam por `_inline()`
   (pipes escapados, `\r`/`\n` viram espaço), mas os valores repassados a
   `render_snippet()` não: `source="imagem\n## INJECTED | pipe"` produzia um
   título Markdown novo dentro do snippet e um pipe bruto. Antes da
   substituição, os valores agora passam pelo mesmo `_inline()`, preservando
   as quebras de linha do *corpo* do snippet e a detectabilidade de campos
   ausentes.

As correções 1 e 2 são idênticas às da branch `w6-fix-06`; a 3 é inédita e
decorre da verificação de não-objetivo "texto de operador é inerte".

## Testes

Novo arquivo: `tests/test_w10_gap_23b.py` (5 testes, com subtestes para os dois
módulos e os três defeitos). Antes das correções, executado contra os arquivos
originais recuperados de `HEAD`: **8 falhas** (4 prefixos de fórmula em
CSV/TSV, 2 truncamentos, 2 injeções em snippet), com os 2 testes de auditoria
passando — nenhum teste é tautológico. Somente as suítes afetadas foram
executadas neste branch:

```
python3 -m unittest tests.test_w10_gap_23b tests.test_w3_23a tests.test_w3_23b tests.test_w3_23c
Ran 92 tests in 0.712s
OK
```

## Invariantes

- **Offline:** os dois módulos continuam com imports apenas da biblioteca
  padrão (`csv`, `hashlib`, `json`, `os`, `re`, `tempfile`, `collections.abc`,
  `dataclasses`, `io`, `pathlib`, `typing`, mais `html` no módulo unificado);
  nenhum `socket`/`urllib`/`requests`/`subprocess`, `eval`/`exec`, leitura de
  banco ou serviço externo. O teste de auditoria valida isso por AST.
- **Não-objetivos:** nenhuma expressão é avaliada, nenhuma identidade é
  inferida, nenhum arquivo é escrito implicitamente (apenas `save_pane_layout`,
  `QueryStore.save` e `write_export`, sempre com caminho explícito do
  chamador), nenhuma cor/fonte remota ou dependência foi introduzida. Os IDs
  G-1122..G-1126 e G-1134 continuam apenas no frontend; nenhum `web/` foi
  tocado.
- Nenhum documento protegido foi editado (README, TESTING, ARCHITECTURE,
  API_REFERENCE, ROADMAP, DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT*,
  DEVELOPMENT_STATUS). Nenhum merge foi feito.

## Hashes (SHA-256, conteúdo final)

| Artefato | Hash |
| --- | --- |
| `garbage_intel/workbench.py` | `e062e18484c84bfafc22faf5bc08cf8c3fbb608ca200c58d0a254ca8ae9dff02` |
| `garbage_intel/operator_workbench.py` | `971638a584da3923bb32b443d2094c691a3666d873c1d713d513805ad13f2aff` |
| `tests/test_w10_gap_23b.py` | `c656a08605e426984497f858ecf971524ec3a61ff7b53127dc48af4691fef82c` |

O hash deste commit é `git rev-parse HEAD` em `orchestration/w10-w3-23b`
(comunicado ao orquestrador na resposta final; auto-referência evitada aqui).
