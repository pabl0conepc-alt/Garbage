# Auditoria de acessibilidade por tela (`tools/a11y_audit.js`)

Script clássico, autocontido e **somente leitura**. Pode ser colado no console
do navegador com a interface GARBAGE aberta, ou carregado por automação de
navegador. Não usa framework, CDN, `fetch`, `XMLHttpRequest` nem qualquer
outro acesso à rede; não navega, não clica e não altera o DOM. O único efeito
local opcional é o download de um CSV montado em memória.

A ferramenta complementa o painel `web/a11y.js` (que acha problemas na tela
atual): aqui a auditoria percorre as rotas da navegação e devolve um relatório
agrupado **por tela**, com nível de severidade e de confiança por achado.

## Uso

```js
const report = await garbageA11yAudit();                 // todas as rotas da navegação
const one = await garbageA11yAudit(["#/monitors"]);      // rotas escolhidas
const page = garbageA11yAuditPage();                     // tela atual (arranjo de problemas)
page.screens                                             // visão agrupada por tela
garbageA11yAuditScreens();                               // só os grupos por tela
const csv = garbageA11yAuditCSV(report);                 // CSV local, com BOM
garbageA11yAuditDownloadCSV(report);                     // download local (sem rede)
```

`await garbageA11yAudit(rotas, opcoes)` aceita `opcoes.wait` (espera em ms após
cada troca de `location.hash`, padrão `1200`) e `opcoes.root` (escopo da
auditoria, padrão `document`). Rotas sem `#` são normalizadas para `#/rota`.
Rotas repetidas são ignoradas.

### API exposta

| Nome | Retorno |
| --- | --- |
| `garbageA11yAudit(rotas?, opcoes?)` | Objeto `{ "#/rota": [problemas] }`; cada arranjo tem `.screens`, e o relatório tem `.screens` e `.summary` (propriedades não enumeráveis, para compatibilidade com o formato antigo) |
| `garbageA11yAuditPage(opcoes?)` | Arranjo de problemas da tela atual, com `.screens` anexado |
| `garbageA11yAuditScreens(opcoes?)` | `[{ key, label, count, issues }]` da tela atual |
| `garbageA11yAuditReport(rotas?, opcoes?)` | Alias explícito de `garbageA11yAudit` |
| `garbageA11yAuditCSV(dados)` | Texto CSV (aceita relatório, página, grupos ou arranjo de problemas) |
| `garbageA11yAuditDownloadCSV(dados, nome?)` | Dispara download local; devolve o CSV ou `null` sem `Blob`/`URL` |
| `garbageA11yAudit.utils` | Funções puras (`csvCell`, `contrast`, `luminance`, `parseColor`, `normalizeRoute`, `accessibleName`, `hasFieldLabel`, `screenFromHash`) — úteis em teste Node sem DOM |

Cada problema traz `rule`/`code`, `type`, `severity` (`high`/`medium`/`low`),
`confidence` (`high`/`low`), `message`, `hint`, `element`, `selector`, `detail`,
`details`, `screen` e `screenLabel`. A chave da tela vem de `data-a11y-screen`,
`data-screen`, `#view-root[data-view]`, `dialog`, navegação ou, na falta de
marcador, do `location.hash`. Telas sem problemas também aparecem no relatório
com `count: 0`.

## Verificações

| Código | O que detecta |
| --- | --- |
| `control-name` | Botão, link, `input[type=button\|submit\|reset]`, aba, item de menu ou `summary` sem nome acessível |
| `field-label` | Campo sem rótulo programático (`placeholder` **não** conta) |
| `image-alt` | `<img>` ou `input[type=image]` sem `alt` |
| `duplicate-id` | `id` repetido entre elementos visíveis |
| `positive-tabindex` | `tabindex` maior que zero |
| `heading-order` | Primeiro título da tela não é `h1`, ou salto de mais de um nível |
| `contrast` | Texto abaixo de 4,5:1 (3:1 para texto grande) |
| `link-empty` | `href` vazio ou `#` |
| `link-anchor` | `href="#id"` aponta para id inexistente no DOM |
| `link-route` | `#/rota` ausente da navegação (heurística, `confidence: low`) |
| `link-scheme` | `href` com esquema executável (`javascript:`, `vbscript:`) |
| `link-new-tab` | `target="_blank"` sem `rel="noopener"` |
| `table-caption` | Tabela de dados sem `<caption>`, `aria-label`, `aria-labelledby` ou título anterior |
| `table-header` | Tabela com células de dados e nenhum `<th>`/`role=columnheader`/`role=rowheader` |
| `table-scope` | `<th>` no corpo da tabela sem `scope` ou `headers` |
| `tree-name` | `role=tree`/`treegrid` sem nome acessível |
| `treeitem-name` | `role=treeitem` sem texto visível, `aria-label` ou `aria-labelledby` |
| `tree-expanded` | `treeitem` que contém `role=group` sem `aria-expanded` |

## Falsos positivos e falsos negativos

| Situação | Como a ferramenta lida |
| --- | --- |
| Texto dentro de `aria-hidden`, `[hidden]` ou descendente oculto "dando nome" a um botão | O nome acessível usa apenas texto visível; `aria-labelledby` é tratado à parte (a especificação permite referenciar elementos ocultos) |
| `placeholder` ou texto de ajuda confundido com rótulo | Não conta como rótulo; `label[for]`, `<label>` envolvedor, `aria-label` e `aria-labelledby` contam |
| `input[type=button\|submit\|reset\|image]` acusado como campo de formulário | É verificado como controle (nome pelo `value`), não como campo |
| Imagem decorativa (`alt=""`), `role=presentation`/`none` ou `aria-hidden` | Ignorada pela regra `image-alt` |
| Elementos ocultos, `template`, `dialog` fechado, `[inert]` ou o próprio painel (`data-a11y-ignore`) | Ignorados em todas as regras, inclusive em `id` duplicado e `tabindex` |
| Título pulado "globalmente" entre telas diferentes | O nível anterior é acompanhado por tela, não pelo documento inteiro |
| Controles desabilitados, `aria-disabled` e label de input desabilitado | Isentos da regra de contraste, como na WCAG |
| Contraste calculado sobre imagem/gradiente ou com opacidade parcial | Imagens/gradientes são ignorados em vez de chutar uma cor; resultados com transparência/opacidade são marcados `confidence: low` |
| Link que se "valida sozinho" como rota conhecida | Rotas conhecidas vêm apenas da navegação; links fora dela são marcados com `confidence: low` |
| `data:` usado para exportação offline | Não é tratado como esquema perigoso; apenas `javascript:` e `vbscript:` são |
| Tabela de layout | `role=presentation`/`none` a isenta; tabelas com `<caption>`/nome não geram `table-caption` |
| Verificação de links quebrados fora da página | Não há requisições: apenas âncoras locais e esquemas são avaliados; links HTTP externos **não** são testados |

## CSV e neutralização de fórmulas

`garbageA11yAuditCSV` gera CSV com BOM UTF-8, delimitador `;`, CRLF e todas as
células entre aspas. Antes de escapar as aspas duplas, cada célula é higienizada:

1. caracteres de controle (`\x00`–`\x1f`, exceto tabulação tratada abaixo) são removidos;
2. quebras/ espaços são normalizados para um único espaço e as bordas são aparadas;
3. se o resultado começa com `=`, `+`, `-`, `@`, tabulação, CR ou LF, um `'` é prefixado —
   por exemplo `=SUM(A1:A2)` vira `'=SUM(A1:A2)`;
4. aspas duplas internas são duplicadas (`"` → `""`).

Assim uma descrição ou seletor que comece com `=`, `+`, `-` ou `@` não é
interpretado como fórmula pelo LibreOffice/Excel. A mesma rotina está
disponível isoladamente em `garbageA11yAudit.utils.csvCell`. Nenhum dado é
enviado: `garbageA11yAuditDownloadCSV` usa `Blob` + `URL.createObjectURL` e
revoga a URL local em seguida.

## Validação

- `node --check tools/a11y_audit.js` — sintaxe OK.
- Teste Node simples com um DOM mínimo (sem framework) cobrindo as 18 regras,
  os casos de falso positivo/negativo acima, o agrupamento por tela, o contraste
  preto/branco (21:1) e a neutralização de `=`, `+` e `@` no CSV — OK.
- O módulo é carregável via `require()` apenas para esse teste; no navegador ele
  é um IIFE comum que registra as funções em `window`.

Não há suíte automática em navegador real: a verificação visual continua
manual, como registrada em `DEVELOPMENT_STATUS.md`.
