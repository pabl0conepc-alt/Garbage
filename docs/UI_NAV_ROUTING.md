# Roteamento e navegação do workspace

O shell (`web/app.js`) usa um roteador de fragmento de URL (hash). Não há
framework, módulos ES novos nem dependências externas: tudo vive no namespace
global `G` e respeita a CSP `script-src 'self'`.

## Formato da rota

```
#/<view>/<param1>/<param2>...?<query>
```

- `<view>` é a chave em `G.views` (uma função renderizadora registrada pelos
  scripts de view).
- Cada `<param>` é um segmento do caminho, codificado com `encodeURIComponent`
  e devolvido **decodificado** ao renderizador (`G.views[view](root, params)`).
  Uma barra dentro de um parâmetro vira `%2F`, para não confundir com separador.
- A `<query>` começa no primeiro `?` e fica intacta em `location.hash`. Views
  que precisam dela (por exemplo `hashQuery()` em Feeds e o filtro de técnica
  do ATT&CK) continuam lendo diretamente de `location.hash`; o roteador também
  expõe o valor bruto em `G.state.currentQuery`.

Exemplos:

| Hash | View | Params | Query |
| --- | --- | --- | --- |
| `#/overview` | `overview` | `[]` | `""` |
| `#/entities/abc` | `entities` | `["abc"]` | `""` |
| `#/entities/a%2Fb%20c` | `entities` | `["a/b c"]` | `""` |
| `#/multisearch?filter=all` | `multisearch` | `[]` | `"filter=all"` |

`go(...parts)` é a forma recomendada de navegar em código:

```js
G.go("entities", entityId);        // -> #/entities/<id>
G.go("sniper/history");            // aceito por compatibilidade
G.go("attack", "?technique=T1059"); // -> #/attack?technique=T1059
G.go();                            // -> #/overview
```

Os argumentos podem vir separados ou como um caminho com barras; ambos são
normalizados em segmentos. Um argumento final começando com `?` é tratado como
query string. Parâmetros vazios (`""`, `null`, `undefined`) são ignorados.
Chamar `go()` com a rota atual força um redesenho sem criar outra entrada no
histórico.

## Rota padrão e normalização

`parseRoute()` aceita um hash explícito (ou `location.hash`) e devolve
`{ view, params, query, canonical }`. Se o fragmento estiver vazio (`""`, `#`,
`#/`) ou se o primeiro segmento não corresponder a um renderizador em
`G.views`, a view cai para `G.DEFAULT_VIEW` (`overview`), sem parâmetros e sem
query. Antes de renderizar, `route()` alinha a URL com a forma canônica usando
`history.replaceState`, de modo que:

- um marcador antigo ou um hash digitado incorretamente abre a visão geral;
- a correção não cria uma entrada "inválida" no histórico;
- `replaceState` não dispara `hashchange`, logo não há recursão;
- rotas válidas com query preservam a query ao serem normalizadas.

`G.parseRoute()` e `G.buildHash()` são expostos para inspeção e para outros
scripts que precisem montar URLs do mesmo jeito.

## Histórico, Voltar e Avançar

- `go()` troca `location.hash`, o que registra uma nova entrada no histórico.
- Links da navegação e das abas usam `href` com hash, então também geram
  entradas normais.
- `hashchange` atende mudanças de fragmento por link, digitação ou Voltar;
  `popstate` atende entradas criadas por `history.pushState` (por exemplo, cada
  consulta do multisearch). Ambos passam por `handleHistoryNavigation()`, que
  agenda **uma** renderização por frame (`requestAnimationFrame`) quando os
  dois eventos ocorrem para o mesmo passo de Voltar/Avançar.
- A comparação não é feita por hash: uma view pode ter avançado o histórico com
  `pushState` sem redesenhar. Voltar até um hash já visto antes continua
  restaurando a tela correta.

`G.refreshView()` (equivalente a `route()`) redesenha a view atual sem mexer no
histórico; é o que os botões "Atualizar" e a tecla `R` usam.

## Consistência de `G.EXTRA_VIEWS`

`G.ALL_VIEWS` reúne os itens de `G.NAV` e `G.EXTRA_VIEWS` e é a única fonte de:

- `G.VIEW_LABELS` (breadcrumb, título da página e descrição de ações do
  assistente);
- `G.VIEW_GROUPS` (grupo do item: `group` para views extras, o rótulo da área
  para itens da dock);
- paleta de comandos: a view extra `compare`, por exemplo, aparece em
  "pesquisa", e não em "configurações";
- abas de área e destaque da dock: `extraHomeFor()` resolve o `home` da view
  extra (com a exceção de um caso aberto, que pertence à visão geral) e
  `navGroupForView()` usa essa mesma resolução para mostrar as abas.

Assim, uma view alcançável apenas pela paleta também tem rótulo, grupo, aba e
destaque coerentes, e qualquer nova entrada em `G.EXTRA_VIEWS` só precisa de
`view`, `label`, `icon`, `module`, `group` e `home`.

## Validação

```bash
node --check web/app.js
python3 -m unittest tests.test_ui_assets tests.test_e2e.FrontendContractTests
```

Os testes de assets verificam que os scripts continuam servidos pela API, que
os ícones e renderizadores das entradas de navegação existem e que os caminhos
`/api/...` chamados pela interface possuem rota no backend.
