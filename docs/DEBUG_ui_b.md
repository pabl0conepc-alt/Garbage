# Debug UI-B — a11y / hexview / registro de assets

Auditoria de bugs reais em `web/a11y.js`, `web/a11y.css`, `web/hexview.js`,
`web/hexview.css`, `web/style.css` e no registro de arquivos estáticos da API.
Sem CDN, framework, rede ou mudança visual fora dos estados de alto contraste.
Método: análise estática + DOM simulado em Node (`tests/ui_b_js_checks.js`) +
testes Python de assets (`tests/test_ui_assets.py`).

## Bugs confirmados (9)

| # | Sev. | Bug / repro | Causa | Correção | Teste de regressão | Arquivos |
|---|------|-------------|-------|----------|--------------------|----------|
| 1 | **ALTA** | `/hexview.css` devolve 404; `ensureStyles()` injeta o `<link>` mas o visualizador fica sem altura de viewport, sem scroll e sem grade virtualizada. Repro: `GET /hexview.css` → 404 antes da correção. | Arquivo existe em `web/` mas não estava em `api._STATIC_FILES`; `_dispatch` só serve nomes desse mapa. | Registrar `hexview.css` como `text/css; charset=utf-8`. | `test_assets_referenced_from_javascript_are_served` (varre literais de asset em todo JS); conferido também por GET HTTP → 200. | `garbage_intel/api.py` |
| 2 | **ALTA** | Alto contraste não aplicava sua paleta: `--text-primary` resolvia para `#0B0B0C` (texto escuro sobre fundo escuro). Repro: comparar especificidade — `html.a11y-high-contrast` = (0,1,1) perde para `:root:not([data-theme="contrast"])` = (0,2,0) de `style.css`. | Especificidade insuficiente no bloco de tokens de `a11y.css`; a ordem de carregamento não compensa especificidade menor. | Trocar os seletores do bloco por `:root.a11y-high-contrast` / `:root[data-a11y-contrast="true"]` (0,2,0); com a folha carregada depois, os tokens vencem. | `test_high_contrast_preserves_selection_and_hex_markers` verifica os novos seletores. | `web/a11y.css` |
| 3 | **MÉDIA** | Preferência de alto contraste some após recarregar: ligar o checkbox, recarregar → volta ao tema normal. | `restoreHighContrast()` existia, mas não tinha nenhum chamador. | Chamar `restoreHighContrast()` na inicialização do módulo, logo antes de expor `G.a11y`. | `test_high_contrast_preference_is_restored_on_load` (garante chamada fora da definição). | `web/a11y.js` |
| 4 | **MÉDIA** | Busca hexadecimal com “Ignorar maiúsculas” ligada casa `41` com byte `61`. Repro: bytes `41 61`, modo hex, query `41`, checkbox ligado → ocorrências nos offsets 0 e 1. | `runSearch()` passava `state.ignoreCase` a `findAll()` independentemente do modo; `fold()` altera bytes literais do padrão hex. | `parseAscii()` devolve `ignoreCase: Boolean(ignoreCase)`; `parseHex()` devolve `ignoreCase: false`; `runSearch()` usa `parsed.ignoreCase`. | `test_hexview_dom_regressions` (DOM simulado) + asserções puras em `parseQuery`. | `web/hexview.js` |
| 5 | **MÉDIA** | Enter no campo de busca pula a 1ª ocorrência e, se o usuário já navegava, reinicia a busca. Repro: bytes `41 00 41 00 41`, digitar `41` e dar Enter antes dos 150 ms de debounce → seleção vai para offset 2, não 0. | `runSearch()` já chama `gotoMatch(0)`; o handler de Enter chamava `gotoMatch(matchIndex + 1)` logo depois. | Assinatura da busca (valor/modo/case); com assinatura igual, `enterMatchIndex()` só avança/retrocede; com busca nova, `runSearch()` vai à 1ª. | `test_hexview_dom_regressions` (Enter imediato → offset 0; Enter seguinte → 2; Shift+Enter → 0) + `enterMatchIndex` puro. | `web/hexview.js` |
| 6 | **MÉDIA** | Vazamento de listener: cada visita ao hexview deixa um handler `keydown` em `#view-root` (elemento persistente). Repro: renderizar + `destroy()` → `mount.listeners.keydown.length === 1`; ao voltar de view, `/` é interceptado e foca um input desanexado. | Listener anônimo do atalho `/` registrado no `mount`; `destroy()` removia só `pointerup`/`pointercancel` do `document`. | Handler nomeado `slashShortcut` + `mount.removeEventListener("keydown", slashShortcut)` no `destroy()`. | `test_hexview_dom_regressions` conta os listeners antes/depois do `destroy()`. | `web/hexview.js` |
| 7 | **MÉDIA** | Texto selecionado fica invisível em alto contraste (branco sobre branco). | Paleta corrigida no item 2 passa a usar `--selection: #ffffff` junto de `--text-primary: #ffffff` em `::selection`. | `--selection: #000000` no bloco de alto contraste (fundo escuro, texto branco). | `test_high_contrast_preserves_selection_and_hex_markers`. | `web/a11y.css` |
| 8 | **BAIXA** | Em alto contraste, ocorrências de busca e cursor do hexview perdem a marcação; só a ocorrência atual (outline) continua visível. | Marcadores usam `box-shadow`, e a regra global do alto contraste aplica `box-shadow: none !important`. | Regras específicas com `outline` para `.hv-byte.is-match` e `.hv-byte.is-cursor` dentro do alto contraste (outline não é removido). | `test_high_contrast_preserves_selection_and_hex_markers`. | `web/a11y.css` |
| 9 | **BAIXA** | Trocar bytes por linha desloca a rolagem em uma linha. Repro: `scrollTop = 48` (linha 1), trocar 16 → 8 resultava em `scrollTop = 96` (linha 3); esperado 72 (linha 2). | `changeBpr()` calculava a primeira linha com `scrollTop / ROW_HEIGHT`, ignorando os 24 px do cabeçalho sticky. | Descontar `HEADER_HEIGHT` antes de calcular `firstRow` e somá-lo ao novo `scrollTop`. | `test_hexview_dom_regressions` assere `scrollTop === 72`. | `web/hexview.js` |

## Verificado e descartado (sem falha real)

- `csvFrom()` já duplica aspas e colapsa `\s+` (inclui `\r`/`\n`) dentro das células: sem quebra de linha por conteúdo; delimitador `;` com BOM UTF-8 é consistente.
- `downloadCSV()` usa Blob de mesma origem, `revokeObjectURL` após 1 s e texto via `textContent`; nome do arquivo é constante — sem injeção de HTML.
- CSP do servidor (`default-src 'self'`) já cobre os assets locais; `hexview.css` é carregado por `<link>` same-origin, não por inline style.
- `[hidden] { display: none !important }` global em `style.css` impede que `display:flex` de `.a11y-csv-area` ignore o atributo `hidden`.
- Cálculo de contraste (luminância relativa, composição alpha, limiares 4.5/3 e 24 px/18,66 px bold) está correto; fundos com imagem/gradiente são ignorados de propósito (sem chute).
- `style.css` não contém seletores que conflitem com `.hv-*` ou `.a11y-*`; nenhuma alteração foi necessária.
- `audit()` agrupa por tela e respeita `data-a11y-ignore`; nenhum falso positivo/negativo confirmado nas verificações de alt, nome acessível, rótulo e ordem de títulos.

## Validação executada

- `node --check` em todos os `web/*.js` e no harness: OK.
- `python3 -m unittest tests.test_ui_assets -v`: 6 testes, OK.
- `python3 -m unittest tests.test_e2e.FrontendContractTests -v`: 3 testes, OK.
- `GET /hexview.css` em servidor local: 200 `text/css; charset=utf-8`.

Total: 9 bugs (2 altos, 5 médios, 2 baixos).
