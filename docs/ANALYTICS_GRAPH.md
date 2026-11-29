# Analytics e grafo: limites, consistência e paridade

Este documento descreve o contrato compartilhado entre os agregados de
analytics (`garbage_intel/analytics.py`) e os helpers de grafo
(`garbage_intel/native.py`, `native/cpp/garbage_graph.cpp`). Python é a
referência; o C++ é opcional e só é usado quando a biblioteca é carregada com o
ABI correto.

## Limites compartilhados

`GRAPH_MAX_NODES = 5000` e `GRAPH_MAX_EDGES = 15000` são definidos uma única
vez em `native.py`. `entities.graph_payload()` importa essas constantes para
recortar o grafo exibido, e os helpers Python e C++ usam os mesmos números.

- `native.canonical_graph()` aplica os limites **antes** de escolher o backend.
  Native e fallback, portanto, recebem exatamente o mesmo grafo limitado.
- Quando um limite é excedido, são mantidos os nós mais conectados (empate
  resolvido pela ordem de aparição) e, em seguida, as primeiras arestas entre
  eles, na ordem de entrada. O recorte é determinístico.
- O campo `truncated` nos resultados de `graph_metrics()`, `graph_analytics()`
  e `shortest_path()` informa `{nodes_total, edges_total, nodes_shown,
  edges_shown}`, ou `None` quando nada foi recortado.
- O C++ rejeita `node_count > GI_GRAPH_MAX_NODES` ou
  `edge_count > GI_GRAPH_MAX_EDGES` com código `-2`. É uma segunda linha de
  defesa para chamadores diretos da biblioteca; o pacote nunca envia entradas
  acima dos limites.

## Canonicalização das entradas

Linhas de nós e arestas não são confiáveis como índices diretos:

- IDs de nós repetidos são preservados apenas na primeira aparição. Sem isso,
  `graph_metrics()` contava nós fantasmas enquanto `graph_analytics()`
  sobrescrevia as chaves do mesmo ID no dicionário de saída.
- Arestas com ponto final fora do conjunto de nós são descartadas.
- Auto-loops e arestas paralelas são preservados: `graph_metrics()` deve
  continuar reportando `edges`, `self_loops`, `reciprocal_edges`, `degree_sum`
  e `density` sobre as relações gravadas.
- Com a canonicalização, vale sempre
  `metrics["nodes"] == len(analytics["nodes"]) == len(índice de shortest_path)`,
  e `max_degree_node` é uma chave do dicionário de nós.

## Semântica das métricas

| Métrica | Grafo usado |
| --- | --- |
| `nodes`, `edges`, `degree_sum`, `max_degree`, `self_loops`, `reciprocal_edges`, `isolates`, `density` | multigrafo direcionado gravado (auto-loops e duplicatas contam) |
| `components` | mesmo grafo, tratado como não direcionado para conectividade |
| `degree` (analytics) | grafo simples não direcionado, normalizado por `n-1` |
| `betweenness` | Brandes não ponderado, normalizado por `(n-1)(n-2)` |
| `harmonic` | closeness harmônico, dividido por `n-1` |
| `communities`, `modularity` | Louvain determinístico no grafo simples não direcionado |

Invariantes verificadas em `tests/test_analytics_graph.py`:
`degree_sum == 2 * edges`, `reciprocal_edges <= edges`, `self_loops <= edges`,
`components <= nodes`, `0 <= density <= 1`, e a soma dos tamanhos das
comunidades distintas é igual a `nodes`.

## Grafos vazios e desconexos

- Grafo vazio: todas as contagens e `density` são zero, `analytics["nodes"]`
  é vazio e `shortest_path()` devolve `engine="none"`, `path=[]`, `hops=None`.
- O backend C++ também é usado quando `node_count == 0`: o campo `engine` não
  muda só porque o grafo está vazio.
- Nós isolados contam como componentes e comunidades próprias, com
  centralidade zero e `modularity = 0` quando não há arestas.
- Componentes desconexos recebem rótulos de comunidade diferentes e um caminho
  entre eles não existe (`hops=None`).

## Paridade nativo × Python

`graph_metrics()`, `graph_analytics()` e `shortest_path()` aceitam os mesmos
argumentos em ambos os backends e devolvem o mesmo conteúdo, com exceção do
campo `engine` (`cpp-native` ou `python-fallback`). Os testes forçam o fallback
trocando `_CPP` e `_CPP_ANALYTICS` temporariamente e comparam os dicionários.

Dois detalhes historicamente quebravam essa paridade e agora estão cobertos:

1. IDs duplicados e arestas pendentes eram tratados de forma diferente entre a
   contagem de métricas e a saída por nó.
2. `sum()` do Python 3.12+ usa soma compensada; a modularidade ficava uma ULP
   diferente da acumulação em C++ e, em valores exatamente no meio de uma
   casa decimal, arredondava para `0.365313` de um lado e `0.365312` do outro.
   `_modularity()` agora acumula da esquerda para a direita, como o C++.

Os testes de paridade são ignorados quando `native/build/libgarbage_cpp.so`
não existe; os testes de consistência do fallback sempre rodam.

## Integração com analytics

`workspace_analytics()` continua devolvendo os totais SQL completos em
`totals` (sem recorte) e agora inclui `graph`, com os fatos do **mesmo**
escopo do grafo que a visão renderiza:

```json
"graph": {
  "engine": "cpp-native",
  "nodes": 3, "edges": 1, "components": 2, "isolates": 1,
  "self_loops": 0, "reciprocal_edges": 0, "degree_sum": 2,
  "density": 0.25, "truncated": null
}
```

`graph_summary()` usa `graph_payload(..., compute_analytics=False)`: busca
apenas as métricas baratas e não calcula centralidade, que é necessária somente
na tela de grafo. Assim, um total maior que `graph.nodes`/`graph.edges` não é
uma contradição: os totais são ilimitados e `truncated` explica o recorte do
grafo.

`GET /api/graph` mantém `metrics` e `analytics` inalterados para chamadores
existentes; `compute_analytics` é um parâmetro novo com valor padrão `True`.

## Verificação

```sh
GARBAGE_NATIVE_DIR="$PWD/native/build" python3 -m unittest tests.test_analytics_graph -v
```

Sem biblioteca nativa, o mesmo comando roda os testes de fallback e ignora os
de paridade.
