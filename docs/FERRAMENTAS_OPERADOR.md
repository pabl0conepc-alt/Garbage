# Ferramentas offline do operador

Três utilitários puramente técnicos da área 23 do catálogo de ideias, reunidos
na área **Ferramentas** da interface (`#/toolsTimestamp`, `#/toolsSubnet`,
`#/toolsJson`). Todos rodam no navegador, sem backend, sem rede e sem
dependências externas. Nenhum deles consulta pessoas ou serviços externos.

## G-1113 — Conversor de timestamp

Aceita epoch numérico (segundos, milissegundos, microssegundos ou
nanossegundos) e datas ISO 8601. A unidade automática infere pelo número de
dígitos (≤10 s, 11–13 ms, 14–16 µs, ≥17 ns). A conversão exata usa `BigInt`,
inclusive para frações de segundo; a prévia de timezone usa `Intl` com os
dados ICU já presentes no navegador (UTC, fuso local, São Paulo, Nova York,
Londres, Berlim, Tóquio e Sydney). Valores fora da faixa do `Date` mostram
apenas os campos exatos, com aviso.

## G-1114 — Calculadora de sub-redes

Blocos IPv4 e IPv6 em notação CIDR (sem prefixo, assume-se /32 ou /128).
Para IPv4: máscara, wildcard, rede, primeiro/último utilizável, broadcast,
totais, escopo inferido e representação binária. Para IPv6: notação
comprimida e expandida, máscara, rede, primeiro/último endereço e total em
128 bits. IPv4 embutido (`::ffff:192.0.2.1`) é aceito. O escopo é inferido
por intervalos conhecidos (RFC 1918, CGNAT, link-local, multicast etc.) e
não representa consulta a registros.

## G-1115 — Visualizador de JSON

Árvore recolhível com `<details>`, contagem de filhos por nó, filtro por
chave/valor, expandir/recolher tudo e botões para copiar caminhos
(`$.chave[0]["chave com espaço"]`), valores e o JSON completo. Arquivos
`.json` são lidos localmente (limite de 5 MB). A árvore é limitada a 3000 nós
e 32 níveis para evitar travamento; o limite é sinalizado na interface.

## Implementação

Lógica e telas em `web/tools.js`, sob o namespace `G.tools` e três views em
`G.views`. A lógica pura também é exportada via `module.exports` para
verificação em Node. As funções de conversão não chamam `fetch` nem abrem
conexões.
