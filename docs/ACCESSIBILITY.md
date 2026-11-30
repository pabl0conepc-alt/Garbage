# Acessibilidade local

Este documento descreve o módulo frontend de acessibilidade da estação
(`web/a11y.js` + `web/a11y.css`). Ele cobre os incrementos **G-1125**
(leitor semântico de evidências), **G-1126** (alto contraste monocromático)
e **G-1149** (painel de falhas por tela).

## Promessa local

O módulo não contém `fetch`, `XMLHttpRequest`, CDN, framework, fonte remota
nem busca de pessoas. Toda a auditoria é feita com `getComputedStyle` e
`getBoundingClientRect` no DOM carregado. O único arquivo gerado é um CSV
montado com `Blob` e `URL.createObjectURL` a pedido do operador. A preferência
de alto contraste é gravada somente em `localStorage`. Nenhum resultado é
enviado para a API local ou para a rede.

## Integração

O módulo é autocontido e registrado como:

- `window.GARBAGE.a11y` — API pública;
- `window.GARBAGE.views.a11y` — renderizador da tela.

É necessário incluir `<script src="/a11y.js" defer></script>` e
`<link rel="stylesheet" href="/a11y.css">` na página, além de registrar a
rota `a11y` na navegação. Isso é feito em um passe de integração separado;
este módulo não altera `app.js`, `index.html` nem `style.css`. O namespace é
criado com segurança se o script carregar antes do núcleo.

## API

```js
G.a11y.audit(options)             // => Array<{ key, label, count, issues }>
G.a11y.render(root)               // monta o painel e já executa a auditoria
G.a11y.applyHighContrast(enabled) // liga/desliga; sem argumento alterna
G.a11y.highContrastEnabled()      // => boolean
G.a11y.restoreHighContrast()      // reaplica a preferência local salva
G.a11y.semanticModel(root)        // => modelos de tabelas e listas
G.a11y.semanticText(root)         // => texto estruturado em pt-BR
G.a11y.renderSemanticInto(node, root)
G.a11y.csvFrom(groups)            // => CSV com BOM, delimitador ';'
G.a11y.downloadCSV(groups)        // download local, sem rede
```

`audit()` aceita `root` (padrão: `document`), `minTarget` (padrão: 24 px),
`contrastNormal` (4.5:1) e `contrastLarge` (3:1). Cada problema traz `code`,
`type`, `severity`, `message`, `hint`, `selector`, `details`, `screen`,
`screenLabel` e `size`. A agrupação por tela usa `data-a11y-screen`,
`data-screen`, `#view-root[data-view]`, `dialog` e navegação; o painel se
exclui com `data-a11y-ignore`.

### Verificações

| Código | O que detecta |
| --- | --- |
| `img-alt` | `<img>` sem atributo `alt` |
| `button-name` | botão sem texto, `aria-label`, `aria-labelledby` ou `title` |
| `field-label` | campo sem `<label>` associado ou nome acessível |
| `contrast` | contraste abaixo de 4.5:1 (3:1 para texto grande), calculado por luminância relativa WCAG |
| `heading-order` | primeiro título não é `h1` ou salto de nível maior que um |
| `target-size` | alvo clicável abaixo de 24 × 24 px (links inline têm exceção) |

O cálculo de contraste compõe fundos translucenties até o primeiro fundo
opaco. Elementos com gradiente ou imagem de fundo, opacidade parcial, estado
oculto ou `aria-hidden` são ignorados: melhor omitir um resultado do que
afirmar um contraste que não pode ser medido localmente. A auditoria é
heurística e não substitui um teste com leitor de tela real.

## Leitor semântico (G-1125)

`semanticText()` percorre tabelas e listas na ordem do DOM e emite, para cada
estrutura, título → tipo e contagem → cabeçalhos → linhas ou itens
posicionados (`Linha 2 de 5. Tipo: …`). Estruturas marcadas com
`data-a11y-evidence`, `data-evidence`, classe ou legenda relacionada a
evidências têm prioridade; se não houver marcação, todas as tabelas e listas
de primeiro nível são usadas. A saída é determinística, sem áudio automático
e sem dados de terceiros. `renderSemanticInto()` converte o mesmo modelo em
`<h3>`, `<p>` e `<ol>` com `li` numerados, adequado para navegação por teclado
e leitor de tela.

## Alto contraste (G-1126)

`applyHighContrast(true)` aplica `a11y-high-contrast` e
`data-a11y-contrast="true"` em `<html>`, grava a preferência em `localStorage`
e dispara `a11y:contrastchange`. `a11y.css` redefine superfícies, bordas e
texto apenas em preto, branco e cinza, desativa desfoques, sombras e
texturas, mantém foco com `outline` visível e transforma as cores funcionais
e de visualização em tons neutros — a legenda textual continua presente.
O modo não depende de `data-theme` e pode ser revertido com
`applyHighContrast(false)`.
