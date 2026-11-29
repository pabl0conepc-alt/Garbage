# Impressão do caderno de análise (G-1134)

`web/print.css` é uma folha de estilos **autônoma** para imprimir o caderno de
análise em papel A4, em preto e branco. Ela não usa CDN, fontes externas,
imagens, JavaScript nem recursos de rede, e não altera o comportamento da
aplicação em tela: todas as regras vivem dentro de `@media print` (exceto o
`@page`, que só vale para mídia paginada).

Escopo desta entrega: apenas o arquivo novo `web/print.css` e este documento.
A integração no HTML é deixada para o passe de integração.

## Integração

Carregue a folha **depois** de `/style.css`, para que as regras de papel
sobrescrevam o tema escuro e as regras de impressão antigas:

```html
<link rel="stylesheet" href="/style.css">
<link rel="stylesheet" href="/print.css">
```

Não é preciso `media="print"`: a folha já é inerte em tela. Se o integrador
preferir, `media="print"` também funciona.

### Cabeçalho com caso e data

O cabeçalho do caderno é gerado por CSS a partir de dois atributos do `<body>`:

```html
<body data-print-case="Incidente 2026-011" data-print-date="2026-11-29">
```

- `data-print-case` — identificador ou nome do caso/investigação.
- `data-print-date` — data de emissão do caderno (texto livre, use ISO 8601).

Regras de exibição:

| Atributos presentes | Cabeçalho gerado |
| --- | --- |
| caso e data | `CADERNO DE ANÁLISE · <caso> · <data>` |
| só caso | `CADERNO DE ANÁLISE · <caso>` |
| só data | `CADERNO DE ANÁLISE · <data>` |
| nenhum | sem bloco gerado; vale o cabeçalho existente da página |

O texto é escapado pelo navegador como conteúdo de atributo, não é HTML e não
é executado. Se a página já tem `.page-heading`, `.case-header`, `.print-header`
ou o `<header>` do relatório (`report.js`), esse bloco também é formatado como
cabeçalho de caderno; não é necessário duplicar os dados nesse caso.

Além do cabeçalho do documento, navegadores com suporte a *margin boxes*
imprimem `GARBAGE · Caderno de análise` no topo e `página / total` no rodapé de
cada folha. Onde não há suporte, esses textos simplesmente não aparecem — o
cabeçalho com caso/data continua no início do documento.

## O que a folha faz

- **Esconde a interface:** navegação lateral, abas, menus, diálogos, botões,
  toasts, painel do assistente, painel de acessibilidade e controles de
  gráficos/mapas. O conteúdo dos painéis permanece.
- **Fluxo contínuo:** `app-shell`, `main-shell`, `view-root` e `report-main` perdem
  altura fixa, rolagem, margens, sombras e fundo escuro; o papel fica branco.
- **Preto e branco:** variáveis de tema são redefinidas para branco/preto/cinza,
  textos e bordas são forçados a `#000`, imagens e SVG viram escala de cinza e
  `print-color-adjust: economy` evita fundos coloridos desnecessários.
- **Quebras controladas:** títulos não ficam sozinhos no fim da página
  (`break-after: avoid`), cartões e blocos curtos não são divididos
  (`break-inside: avoid`) e painéis longos podem fragmentar sem perder
  conteúdo. `orphans`/`widows: 3` evitam linhas órfãs em parágrafos.
  Use `class="print-break"` (ou `data-print-break`) em um bloco para forçar o
  início dele em uma página nova; use `class="print-avoid"` para impedir que um
  bloco seja cortado.
- **Tabelas sem corte:** `thead` repete no topo de cada página, `tfoot` no fim,
  cada `<tr>` é mantida inteira, células quebram palavras longas em vez de
  transbordar e contêineres roláveis (`.table-scroll`, `.table-wrap`) passam a
  mostrar a tabela inteira.
- **Hashes e código:** `pre`, `code`, `.hash` e `.mono` usam monoespaçada local,
  quebra por palavra e tamanho reduzido, para não estourar a largura da folha.
- **Links externos:** `http://` e `https://` ganham o URL entre parênteses, já
  que o destino não é clicável no papel.

## Limites e não-objetivos

- A folha não insere dados no DOM: caso e data precisam vir dos atributos
  descritos acima ou do cabeçalho já renderizado pela aplicação.
- Não há numeração de seções, sumário, marcadores d'água, assinatura,
  criptografia ou geração de PDF — a impressão é feita pelo navegador.
- Não há download de fontes, imagens, ícones, CSS ou scripts externos.
- `margin boxes` e `counter(page)` dependem do motor de impressão do
  navegador; a folha degrada sem eles.
- Controles de formulário e valores digitados em campos não são transformados
  em texto impresso: o caderno é pensado como saída de leitura das seções já
  renderizadas.
- Este passe **não** modifica `index.html`, `style.css`, `report.js` nem
  qualquer outro arquivo de código; a integração é um passe separado.

## Validação

1. Carregue a página com `/print.css` depois de `/style.css`.
2. Abra a visualização de impressão (`Ctrl+P` / `⌘P`), papel A4, sem escala.
3. Confira: sem navegação, cabeçalho com caso/data, títulos acompanhados do
   texto, tabelas com cabeçalho repetido e linhas inteiras, gráficos em cinza.
4. Verifique que nada muda na tela depois de fechar a visualização.

Não há testes automatizados específicos para CSS neste passe; a verificação é
visual, feita na visualização de impressão do navegador.
