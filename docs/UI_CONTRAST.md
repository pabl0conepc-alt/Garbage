# Contraste e acessibilidade visual da interface

Documento do incremento de interface da wave 2. Escopo: `web/a11y.css` e
**adições no fim** de `web/style.css`. Nenhum layout existente foi alterado,
nenhum arquivo de código foi criado e nenhum recurso externo (CDN, fonte,
imagem remota) foi introduzido.

## O que mudou

### 1. Contraste monocromático e alto contraste sem cores decorativas

`web/a11y.css` já continha o modo de alto contraste (G-1126), mas suas
declarações de tokens perdiam para o tema claro do fim de `web/style.css`,
que usa `:root:not([data-theme="contrast"])` — seletor mais específico.
O novo bloco no fim de `a11y.css` reaplica a paleta com o seletor
`:root:is([data-a11y-contrast="true"], .a11y-high-contrast)` e `!important`,
cobrindo também `.rail`, `.display-menu`, `.graph-stage`, `.board-stage`,
`.geo-stage`, `.query-bar`, `.graph-toolbar` e `.graph-controls`.

A paleta continua estritamente preto, branco e cinza. Todos os tons usados
como texto ou dado foram elevados para `#8c8c8c` ou mais claros:

| Cor | Contraste sobre `#000` |
| --- | --- |
| `#ffffff` | 21,00:1 |
| `#e6e6e6` | 16,83:1 |
| `#cccccc` | 13,08:1 |
| `#b3b3b3` | 10,02:1 |
| `#999999` | 7,37:1 |
| `#8c8c8c` | 6,25:1 |
| `#808080` (grade) | 5,32:1 |

Também são neutralizados no alto contraste: ondulações de fundo (`html` e
`graph-stage`), gradientes do dock, glifos coloridos dos avisos, o ponto
verde decorativo `aria-hidden`, fundos claros de diálogos/tooltips e a
seleção de texto (fundo branco com texto preto, para não sumir). A preferência
de sistema `@media (prefers-contrast: more)` recebe a mesma base
monocromática, sem depender do botão local.

### 2. Foco visível

Bloco acrescentado ao fim de `web/style.css`: todo elemento focalizável
(`a[href]`, `button`, campos, `summary`, papéis ARIA e `tabindex`) recebe
`outline: 2px solid currentColor` com `outline-offset: 2px`. Usar
`currentColor` mantém o anel monocromático e garante contraste nos dois temas,
inclusive onde a folha antiga definia `outline: none`. Controles SVG
(`chart-hit`, `matrix-cell`, `timeline-dot`, `attack-cell`, `geo-marker`,
`sniper-node`) recebem traço de 2 px no foco, pois `outline` não é
renderizado de forma consistente em SVG. Em `forced-colors: active`, o anel
usa a cor de sistema `Highlight`.

### 3. Alvos de toque

Sob `@media (pointer: coarse)`, um pseudo-elemento `::after` transparente
estende a área clicável de botões, links e `summary` em 6 px por lado (12 px
no total), sem alterar posição ou tamanho visual. Links dentro de texto
corrente ficam de fora, conforme a exceção WCAG 2.2 (2.5.8), e `summary`
com seta própria preserva seu pseudo-elemento. Campos e botões nativos também
recebem `touch-action: manipulation`. O rótulo do filtro do painel de
acessibilidade é um `<label>` e recebe a mesma expansão em `a11y.css`.

### 4. Movimento reduzido

Além das regras parciais já existentes, o fim de `style.css` cobre todos os
elementos e pseudo-elementos para `prefers-reduced-motion: reduce` e para o
interruptor local `data-reduce-motion="true"`: animações com duração
`0.01ms`, uma iteração, transições `0.01ms` e `scroll-behavior: auto`.

## Validação

Executada neste worktree, sem alterar arquivos de teste:

- `python3 -m unittest tests.test_ui_assets -q` — 2 testes OK.
- Chaves `{`/`}` balanceadas em `style.css` e `a11y.css`.
- Navegador local (API `garbage_intel serve` com banco temporário em
  `/tmp/opencode`) com `tools/a11y_audit.js` e `GARBAGE.a11y.audit()`:
  0 problemas de contraste/nome/alvo nas telas `overview`, `intel`, `graph`,
  `board` e `tools`, com o alto contraste ligado.
- Varredura de todas as cores calculadas (`color`, `background-color`,
  bordas, `fill`, `stroke`) dos elementos do corpo com alto contraste ligado:
  0 valores com canais RGB diferentes. Antes do ajuste de cascata havia seis
  valores decorativos restantes (dock, busca, contador, ponto verde, toast e
  diálogo de comandos).
- Foco por teclado: `outline` de 2 px com cor igual à do texto e
  `outline-offset: 2px`, inclusive em botões que antes usavam `outline: none`.
- Emulação `pointer: coarse` (iPhone 15): `::after` com `inset: -6px`,
  `position: absolute` e `touch-action: manipulation`.
- Emulação `prefers-reduced-motion`: `transition-duration` e
  `animation-duration` igual a `0s` e rolagem `auto`.

## Limitações e não-objetivos

- A auditoria local é heurística: mede `getBoundingClientRect`, portanto pode
  continuar sinalizando um controle pequeno cuja área de clique foi ampliada
  por pseudo-elemento. O anel de foco e o contraste são verificados por
  estilo calculado, não por leitor de tela real.
- Animações SMIL em SVG (`<animate>`, `<animateTransform>`) não são
  controladas por CSS; não foram modificadas.
- Nenhuma destas regras altera larguras, alturas, espaçamentos ou ordem de
  elementos. Cores funcionais continuam distinguíveis por texto/legenda, não
  apenas por cor.
