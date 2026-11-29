# Visualizador hexadecimal (G-1111 / G-1112)

Ferramenta local de inspeção de bytes, implementada em `web/hexview.js` com
estilos em `web/hexview.css`. Não depende de frameworks, CDN ou do restante do
`app.js`: registra `G.hexview` (API pura) e `G.views.hexview` (tela).

- **G-1111** — visualizador de texto hexadecimal com busca por bytes.
- **G-1112** — destaque de offsets selecionados em hex, texto e estrutura.

## Uso

A tela é aberta pela rota `#/hexview` depois que o passe de integração registra
a view. Selecione um arquivo local: ele é lido com `FileReader.readAsArrayBuffer`
e mantido em memória. Nenhuma requisição HTTP é feita, nenhum conteúdo é
executado e nenhum parser de formato é aplicado.

Colunas clássicas: `OFFSET`, hexadecimal (8/16/24/32 bytes por linha) e ASCII.
Bytes fora de `0x20..0x7E` aparecem como `.` na coluna de texto.

### Busca por bytes

O campo aceita hexadecimal (`48 65 6C 6C 6F`, `48:65:6C`, `0xDEADBEEF`) ou
texto (`Hello`). No modo **Automático**, uma sequência formada apenas por pares
de dígitos hexadecimais é tratada como hexadecimal; use o seletor **ASCII**
quando precisar buscar uma palavra como `face`. A opção "Ignorar maiúsculas"
só afeta o ASCII (A–Z). Buscas sobrepostas são contadas. `Anterior` / `Próxima`
percorrem as ocorrências e movem a seleção até o byte encontrado.

O destaque aparece simultaneamente na coluna hex e na coluna de texto: ocorrências
comuns recebem sublinhado, a ocorrência atual recebe contorno.

### Seleção e estrutura

Clique ou arraste sobre um byte para selecionar um intervalo; `Shift` estende a
seleção. A mesma faixa é destacada nas três visualizações:

1. coluna hexadecimal;
2. coluna de texto ASCII;
3. mapa de estrutura (execuções de texto imprimível, zero e binário).

O mapa é compacto (no máximo 3.000 segmentos); regiões muito fragmentadas são
agrupadas como "região mista". Clicar em um segmento seleciona toda a faixa.
Ele é uma visão de densidade de bytes, não uma interpretação de formato.

### Teclado

Com a grade focada:

| Tecla | Ação |
| --- | --- |
| `←` / `→` | byte anterior / próximo |
| `↑` / `↓` | linha anterior / próxima |
| `PageUp` / `PageDown` | página de linhas |
| `Home` / `End` | início / fim da linha (`Ctrl` = início/fim do arquivo) |
| `Shift` + movimento | estende a seleção |
| `Ctrl+C` | copia o hexadecimal da seleção |
| `Esc` | reduz a seleção ao byte atual |
| `/` (fora de campos) | foca a busca; `Esc` na busca devolve o foco à grade |

Botões copiam o offset do cursor, o hex da seleção e o texto ASCII da seleção.
O resultado aparece em uma região `role="status"`. A cópia usa a Clipboard API
com fallback local por `document.execCommand("copy")`.

## Virtualização e limites

A grade mantém uma janela de linhas (`ROW_HEIGHT = 24px`, 6 linhas de overscan)
dentro de um contêiner rolável; o espaçador tem a altura total do arquivo e as
linhas visíveis são reposicionadas com `transform`. Somente essa janela entra no
DOM. A memória ainda é proporcional ao tamanho do arquivo, pois o `ArrayBuffer`
é carregado por completo. A busca guarda no máximo 20.000 offsets e sinaliza
quando o limite é atingido.

## Integração

O passe de integração deve apenas adicionar `<script src="/hexview.js" defer></script>`
ao `index.html`. O próprio `hexview.js` injeta o `<link>` para `/hexview.css`
(derivado do `src` do script), sem estilos inline — compatível com
`script-src 'self'; style-src 'self'`. Não há `fetch`, `eval`, `innerHTML` nem
código de rede no módulo. Nenhum dado de pessoas é coletado ou inferido.

## Validação

`node --check web/hexview.js`. As funções puras (`formatOffset`, `parseQuery`,
`findAll`, `classifyRuns`) são exportadas via `module.exports` para testes sem
DOM.
