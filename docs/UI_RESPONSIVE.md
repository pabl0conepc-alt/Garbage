# Camada responsiva da interface (`web/responsive.css`)

Folha suplementar e isolada para telas pequenas. Ela cobre lacunas que
`web/style.css` não tratava — áreas seguras completas, contenção de largura e
rolagem de tabelas — sem reescrever o design system. Mantém a paleta
monocromática, os tokens de tema/densidade e a navegação existente (rail fixo
no desktop, gaveta com `body.nav-open` no celular, abas de área roláveis).

Não há JavaScript, CDN, fontes ou imagens novas. Nenhum arquivo proibido
(`TESTING`, `ARCHITECTURE`, `API_REFERENCE`, `ROADMAP`, `DATABASE_SCHEMA`,
`INSTALLATION`, `PLANO_OSINT`) foi alterado.

## Arquivos desta frente

| Arquivo | Conteúdo |
| --- | --- |
| `web/responsive.css` | Nova camada responsiva (somente CSS). |
| `docs/UI_RESPONSIVE.md` | Este documento. |

`web/style.css` e `web/app.js` não foram alterados.

## Integração (fora desta frente)

O arquivo foi criado de forma autônoma, seguindo o padrão das frentes que
introduziram `a11y.css`: a ligação com a página é feita na fusão, para não
disputar `index.html` com as outras frentes paralelas. Para ativá-lo:

1. Em `web/index.html`, adicionar após `a11y.css`:

   ```html
   <link rel="stylesheet" href="/responsive.css">
   ```

   A ordem importa: `style.css` → `a11y.css` → `responsive.css`. O trecho de
   recuperação de stylesheet em `app.js` continua apontando para `style.css`
   e não é afetado.

2. Em `garbage_intel/api.py`, registrar em `_STATIC_FILES`:

   ```python
   "responsive.css": "text/css; charset=utf-8",
   ```

Sem esses dois passos o arquivo existe, mas não é servido nem aplicado.

## Breakpoints

| Intervalo | Ajuste |
| --- | --- |
| Base (`@media screen`) | `text-size-adjust`, `min-width/max-width: 0/100%` nas regiões de layout, mídia contida, hashes com quebra segura e contêineres de tabela com rolagem no eixo X. |
| `≤ 1080px` | Margem lateral fluida no miolo e nas abas de área (`clamp(12px, 3.2vw, 28px)`), antes da transição para celular. |
| `≤ 760px` | Mesmo limite do drawer existente. Areas seguras aplicadas a `.view-root`, `.area-tabs-host`, `.rail`, menu de exibição, botão de navegação, `skip-link`, toast e diálogo de comandos; título fluido; cabeçalhos e barras com `flex-wrap`; métricas em `auto-fit`; tabelas com largura mínima. |
| `≤ 480px` | Botões de ação esticam para preencher a linha e células de tabela com menos padding. |
| `≤ 380px` | Métricas em uma coluna. |
| `≤ 500px` de altura em paisagem | Redução apenas do espaçamento vertical; sem mudança no rail. |
| `@media print` | Cancela rolagem e largura mínima para não recortar tabelas impressas. |

Os limites `760px`, `420px` e `340px` já presentes em `style.css` permanecem
vigentes; esta folha usa `760px` para alinhar-se ao drawer e adiciona apenas
os intervalos que faltavam.

## Áreas seguras

Os quatro insets são lidos uma única vez em variáveis `--rs-safe-*` e
combinados com `max()`/`calc()`, de modo que em dispositivos sem notch o
valor é `0px` e o layout continua idêntico. Exemplos:

- `.view-root` e `.area-tabs-host` reservam o topo e as laterais;
- `.rail`, `.mobile-nav-toggle`, `.skip-link`, `.toast` e o menu de exibição
  ficam afastados de notch, ilha dinâmica e barra de gestos;
- `.command-dialog` limita a altura a `100dvh` descontando topo e base.

Nada disso altera `transform`, `visibility`, `z-index` ou `body.nav-open`,
portanto abrir/fechar a navegação segue exatamente como antes.

## Tabelas roláveis

`.table-wrap` (usado pelos resultados do Sniper) não tinha regra de rolagem;
agora ele e os contêineres já existentes (`.table-scroll`, `.attack-scroll`,
`.graph-timeline`) compartilham:

- `overflow-x: auto` e `max-width: 100%`;
- `overscroll-behavior-inline: contain` para o gesto não balancear a página;
- `-webkit-overflow-scrolling: touch` para inércia no iOS;
- barra fina na cor `--border`, sem introduzir cor nova;
- `.data-table` com `min-width: 540px` em telas pequenas para preservar a
  legibilidade das colunas.

Em impressão a rolagem é desligada e `min-width` volta a zero.

## Verificação

Na fusão, com a folha ligada, conferir em larguras 1440, 1024, 768, 390 e
320 px (incluindo emulação de notch/paisagem):

1. rail vira gaveta em `≤ 760px` e o botão de navegação abre/fecha normalmente;
2. nenhum elemento provoca rolagem horizontal na página;
3. tabelas largas rolam dentro do painel, inclusive os grupos do Sniper;
4. conteúdo não fica sob a barra de gestos ou o relógio da ilha dinâmica;
5. temas padrão e `contrast` continuam monocromáticos;
6. `data-reduce-motion="true"` e `prefers-reduced-motion` seguem respeitados
   (esta folha não adiciona animações);
7. impressão mostra as tabelas inteiras, sem cortes.

## Não-objetivos

- Não mexer em `style.css`, `app.js`, `index.html` ou `api.py` nesta frente.
- Não introduzir palette, gradientes coloridos, framework, CDN ou fonte.
- Não recriar a navegação nem mudar rotas, ícones ou rótulos.
- Não alterar testes, fixtures nem a documentação protegida.
