# Debug UI-A — ferramentas e telas operacionais

Escopo: `web/tools.js`, `web/views-ops.js` e integração em `web/app.js`,
`web/index.html`, `garbage_intel/api.py` (`_STATIC_FILES`). Sem CDN, sem rede,
CSP mantida como `script-src 'self'`.

## Bugs encontrados

| # | Bug | Sev. | Repro | Causa | Correção | Teste de regressão | Arquivos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B1 | Botões de exploração continuam habilitados após JSON inválido; “Copiar JSON” copia `null` e avisa sucesso | Média | Analisar `{"a":1}`, trocar por `{invalid`, submeter, clicar em “Copiar JSON” | `analyze()` só habilitava os controles no sucesso; o `catch` zerava `parsed` mas não os desabilitava, e o handler de cópia não verificava `parsed` | `enableTools(false)` no caminho de erro e guard `if (parsed === null) return` no botão de copiar | `test_ui_a_smoke`: botão desabilitado após erro e nenhum toast de cópia | `web/tools.js`, `tests/ui_a_smoke.js` |
| B2 | Filtro antigo esconde um novo JSON carregado de arquivo | Média | Filtrar por `nomatch`, depois carregar `{"ok":true}` via arquivo | `filter.value` sobrevivia à troca de documento; `refresh()` aplicava o termo antigo e a árvore ficava vazia | `filter.value = ""` no sucesso de `analyze()` | `test_ui_a_smoke`: filtro vazio e uma folha visível após carregar arquivo | `web/tools.js`, `tests/ui_a_smoke.js` |
| B3 | Textarea oculto vazado quando `execCommand("copy")` lança | Baixa | Navegador sem permissão em que `execCommand` lança; chamar `copyText()` repetidamente | `area.remove()` estava depois de `execCommand`, dentro do mesmo `try`; exceção pulava a remoção | `finally { area?.remove(); }`, além de evitar `window` indefinido fora do navegador | `test_ui_a_smoke`: `document.body.children` inalterado após falha | `web/tools.js`, `tests/ui_a_smoke.js` |
| B4 | Resposta obsoleta da busca ATT&CK sobrescreve a mais recente | Média | Enviar `OLD`, enviar `NEW`, resolver `NEW` e depois `OLD` | Debounce e submissão podem deixar duas requisições em voo; não havia identificação da requisição vigente | Contador `attackSeq`; respostas (e erros) com sequência defasada são descartadas | `test_ui_a_smoke`: só `NEW_RESULT` aparece na tabela | `web/views-ops.js`, `tests/ui_a_smoke.js` |
| B5 | Promise não tratada se o diálogo de confirmação falhar ao cancelar execução | Baixa | `G.confirm` rejeita (ex.: `showModal` indisponível) e o botão “Cancelar” é clicado | `await G.confirm(...)` ficava fora do `try` de `cancelRun()` | `try/catch` ao redor do diálogo, com toast de erro | `test_ui_a_smoke`: toast `error` com a mensagem da falha | `web/views-ops.js`, `tests/ui_a_smoke.js` |
| B6 | “Interrompido” aparece sem valor quando `stopped === false` | Baixa | Abrir tela de operações com uma verificação ao vivo não interrompida | `kvList` mantém `false`, mas `append()` descarta `false`, gerando `<dd>` vazio | Renderizar `item.stopped ? "Sim" : "Não"` | `test_ui_a_smoke`: `<dd>` com `Não` | `web/views-ops.js`, `tests/ui_a_smoke.js` |

## Verificações sem bug

- Nenhum uso de `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write` em
  `tools.js` ou `views-ops.js`: todas as strings da API viram nós de texto via
  `G.el`. Links externos usam `rel="noopener noreferrer"`.
- CSP inalterada: `default-src 'self'; script-src 'self'; ...`. Todos os
  `<script>`, `<link>` e `<img>` locais de `index.html` estão em `_STATIC_FILES`
  e existem em disco.
- Rotas: as 31 views registradas em `web/*.js` correspondem exatamente às
  entradas de `G.NAV`/`G.EXTRA_VIEWS`. `#/ops` e `#/tools*` rendem sem erro no
  harness.
- Ordem de carregamento: `app.js` (define `G`, componentes e `G.views`) vem
  antes de `views-ops.js` e `tools.js`; os três utilitários registram
  `G.views.toolsTimestamp`, `toolsSubnet`, `toolsJson`.
- Abas de `renderSubnet` (IPv4/IPv6) renderizam e trocam de formulário; sem
  listeners acumulados entre trocas (os nós antigos são descartados).
- Divergência doc↔código não encontrada em `FERRAMENTAS_OPERADOR.md` nem na
  tabela de rotas de `DEVELOPMENT.md`.

Fora do escopo deste agente (outro wave): `web/hexview.css` não está em
`_STATIC_FILES`; não foi alterado aqui.

## Como validar

```sh
node --check web/*.js tools/*.js
python3 -m unittest tests.test_ui_assets -v
node tests/ui_a_smoke.js
```
