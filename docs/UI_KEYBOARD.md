# Teclado: atalhos configuráveis e navegação (G-1123 / G-1124)

Este documento descreve o módulo frontend autocontido de teclado
(`web/keyboard.js`). Ele cobre os incrementos **G-1123** (atalhos
configuráveis e detecção de conflito) e **G-1124** (navegação por teclado em
tabelas e árvores), além da ajuda de atalhos.

## Promessa local

Arquivo único, JavaScript clássico (sem `import`/`export`), sem framework, sem
CDN, sem `fetch`/`XMLHttpRequest` e sem busca de pessoas. A única preferência
gravada é o mapa de atalhos em `localStorage`, sob a chave
`garbage.keyboard.shortcuts.v1`. Nenhum dado é enviado para a API local ou para
a rede. Se o armazenamento estiver bloqueado (por exemplo, `file://`), o módulo
continua funcionando apenas em memória.

## Integração

O módulo é autocontido e registrado como:

- `window.GARBAGE.keyboard` — API pública;
- `window.GARBAGE.views.keyboard` — renderizador da ajuda.

Para integrá-lo é necessário incluir `<script src="/keyboard.js" defer></script>`,
registrar `keyboard.js` em `api._STATIC_FILES` e adicionar a rota `keyboard` na
navegação. Isso é feito em um passe de integração separado: este módulo **não
altera** `app.js`, `index.html` nem `style.css`. O namespace é criado com
segurança se o script carregar antes do núcleo. Os estilos são injetados por
uma `<style id="gkeyboard-styles">` gerada pelo próprio módulo, com variáveis
do tema e fallback — nenhum arquivo de CSS é modificado.

Os atalhos já usados pela aplicação devem ser declarados para que o detector
de conflito possa protegê-los:

```js
G.keyboard.declareExternal([
  { id: "search", combo: "Ctrl+K", label: "Pesquisa e comandos" },
  { id: "help",   combo: "?",      label: "Ajuda da aplicação" },
]);
```

Quando um atalho externo é declarado, o atalho configurável correspondente
fica inativo (o módulo não chama `preventDefault` para ele), deixando a
aplicação tratá-lo.

## API

```js
G.keyboard.VERSION                    // "1.0.0"
G.keyboard.defaults()                 // cópia dos atalhos padrão
G.keyboard.actions()                  // cópia dos atalhos efetivos
G.keyboard.get(id)                    // definição de um atalho
G.keyboard.setShortcut(id, combo)     // => { ok, combo?, error?, type? }
G.keyboard.clearShortcut(id)          // remove a combinação
G.keyboard.reset()                    // restaura os padrões e persiste
G.keyboard.validate(id, combo)        // validação sem mutação
G.keyboard.conflicts()                // => Array<{ type, combo, ids, detail }>
G.keyboard.declareExternal(list)      // declara atalhos ocupados pela aplicação
G.keyboard.clearExternal()
G.keyboard.external()                 // => Array<{ combo, id, label }>
G.keyboard.isReserved(combo)          // true se pertence ao navegador/sistema
G.keyboard.parseCombo(texto)          // => { id, mods, key } | null
G.keyboard.comboFromEvent(event)      // => id canônico
G.keyboard.formatCombo(id)            // => rótulo para exibição
G.keyboard.install() / uninstall() / installed()
G.keyboard.onAction(handler)          // => função de cancelar inscrição
G.keyboard.observe(root)              // marca tabelas/árvores; devolve a contagem
G.keyboard.setExpanded(item, true)    // aria-expanded + evento gkeyboard:expand
G.keyboard.activateItem(item, key)    // evento gkeyboard:activate (cancelável)
G.keyboard.openHelp(secao?) / closeHelp() / helpOpen()
G.keyboard.render(root, options)      // monta o painel no elemento recebido
```

### Atalhos padrão

| Ação | Combinação | Finalidade |
| --- | --- | --- |
| `help` | `?` | Abre a ajuda de atalhos |
| `configure` | — | Abre a ajuda na seção de configuração |
| `context-primary` | — | Publica `gkeyboard:action` para a tela ativa |
| `context-secondary` | — | Publica `gkeyboard:action` para a tela ativa |

Ações sem combinação padrão existem para que a integração possa atribuir
atalhos próprios sem conflitar com as teclas já usadas pelo `app.js`.
`Alt+K`, por exemplo, não consta da lista de combinações reservadas.

### Sintaxe das combinações

`parseCombo()` aceita `Ctrl+K`, `cmd+shift+P`, `⌘K`, `Mod+K` (Ctrl em
Linux/Windows, ⌘ em macOS) e `?`. Modificadores podem vir em qualquer ordem;
o id canônico é sempre `ctrl+alt+shift+meta+tecla`, nessa ordem. Caracteres
deslocados como `?`, `!` e `:` já incorporam o Shift e não o duplicam. A tecla
`+` literal escreve-se `Plus`; `Espaço`, `Setas`, `PgUp` e `PgDn` também são
aceitos. Um id inválido é recusado sem alterar a configuração.

## Detecção de conflito (G-1123)

`conflicts()` recalcula a lista após cada mutação e devolve três tipos.
`setShortcut()` acrescenta as falhas de validação `invalid`, `fixed` e
`missing`:

| Tipo | Quando ocorre |
| --- | --- |
| `reserved` | a combinação pertence ao navegador/sistema ou é tecla fixa de árvore |
| `duplicate` | dois atalhos configuráveis usam a mesma combinação |
| `external` | a combinação foi declarada pela aplicação via `declareExternal()` |

Qualquer atalho envolvido em conflito é **desativado** no despacho e a
combinação anterior permanece. A ajuda mostra os conflitos e também avisos de
combinações salvas que foram ignoradas na carga (configuração corrompida ou
desatualizada). `gkeyboard:conflict` é publicado em `window` quando uma
tentativa de reatribuição é recusada.

### Proteção dos atalhos do navegador

O despacho global (`document` → `keydown`) ignora a tecla e **não** chama
`preventDefault()` quando:

- a combinação está na lista de reservadas (Ctrl/⌘ + C, V, X, A, Z, S, P, O,
  N, T, W, Q, R, F, H, L, U, I, J, K, B, D, G; F1/F3/F4/F5/F6/F11/F12;
  Alt+setas; Ctrl/⌘+Shift+I/J/C/N/T/P/Z; Ctrl+Tab, Ctrl+0/± (zoom);
  Ctrl+Alt+Del; Tab, Enter, Espaço, Esc e `*`);
- apenas um modificador foi pressionado;
- o evento já foi tratado (`defaultPrevented`), está em composição de IME ou
  é repetição automática;
- o foco está em campo de texto, `contenteditable` ou dentro de um diálogo
  modal.

No modo de captura da tela de configuração, uma combinação reservada é
recusada sem `preventDefault`: o atalho do navegador continua funcionando e
nenhuma mudança é gravada. `Esc` cancela a captura.

## Navegação em tabelas e árvores (G-1124)

A navegação é delegada no `document` e só atua quando o alvo do evento está
dentro de um container marcado com `data-kbd-nav="table"` ou
`data-kbd-nav="tree"`, ou com `role="grid"`, `role="treegrid"` ou
`role="tree"`. `G.keyboard.observe(root)` marca automaticamente `<table>` e
`[role="tree"]` que ainda não foram marcados; é uma opção de integração, não
uma mutação automática da página. Itens de árvore usam `role="treeitem"` com
`aria-level` (lista plana) ou `role="group"` aninhado.

| Tecla | Tabela | Árvore |
| --- | --- | --- |
| ↑ / ↓ | linha anterior / seguinte | item anterior / seguinte visível |
| ← / → | célula anterior / seguinte | fecha o nó ou vai ao pai / abre o nó ou vai ao primeiro filho |
| Home / End | primeira / última célula | primeiro / último item visível |
| PgUp / PgDn | salta 5 linhas | salta 5 itens |
| Enter / Espaço | ativa a linha | ativa o item |
| `*` | — | abre todos os irmãos visíveis |

`Tab` e `Shift+Tab` permanecem com o navegador; nenhuma combinação com Ctrl,
Alt ou ⌘ é capturada pela navegação. Os itens usam *roving tabindex*: o item
ativo recebe `tabindex="0"`, os demais `-1`, e os valores originais são
restaurados quando o foco sai do container. Itens ocultos, `aria-hidden` e
descendentes de nós com `aria-expanded="false"` são ignorados.

Abertura/fechamento publica `gkeyboard:expand` no item com
`detail: { item, expanded, id }`. Ativação publica `gkeyboard:activate` com
`detail: { item, id, combo }`; se o evento não for cancelado, o módulo clica
no primeiro botão/link dentro do item. Isso permite que a tela integre a
ação sem que o módulo precise conhecer o `app.js`.

## Eventos publicados em `window`

| Evento | `detail` |
| --- | --- |
| `gkeyboard:action` | `{ id, label, combo, event }` |
| `gkeyboard:change` | `{ action, combo }` |
| `gkeyboard:conflict` | `{ action, combo, type, error }` |
| `gkeyboard:reset` | `{}` |

`G.keyboard.onAction(handler)` recebe o mesmo `detail` de `gkeyboard:action`
sem depender de eventos DOM.

## Ajuda

`G.keyboard.openHelp()` abre um `<dialog>` modal com a lista de atalhos, o
botão **Alterar** (captura da próxima tecla), **Limpar**, **Restaurar
padrões**, a tabela de navegação e os conflitos. `G.views.keyboard(root)`
monta o mesmo conteúdo em um elemento já existente, para uso como rota da
aplicação. A ajuda é gerada no navegador e não faz auditoria de rede.

## Não-objetivos

- Não substitui o gerenciador de foco nativo nem o comportamento de `Tab`.
- Não intercepta atalhos do navegador ou do sistema operacional.
- Não digita em campos nem altera valores de formulário.
- Não busca pessoas, não consulta serviços externos e não faz chamadas de rede.
- Não modifica `app.js`, `index.html`, `style.css` nem outros módulos web.

## Validação

`node --check web/keyboard.js` passa sem erros. Um teste de smoke com stubs de
DOM cobre parsing, normalização de `?`, lista de reservadas, conflitos
(duplicado, reservado, externo), persistência em memória, renderização do
painel e abertura/fechamento da ajuda. Não há suíte de navegador automatizada
neste incremento, conforme `DEVELOPMENT_STATUS.md`.
