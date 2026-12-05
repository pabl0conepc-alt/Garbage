# Carving offline: blocos e assinaturas

Módulo: `garbage_intel/carving.py`. Área de catálogo **Carving**. Reutiliza a
varredura de assinaturas de `garbage_intel/modules/embedded_scan.py`
(`python_scan`) sobre bytes já fornecidos pelo analista. Não depende de nada
além da biblioteca padrão.

**Não há extração, execução nem gravação.** Nenhuma função recorta um arquivo,
executa o conteúdo analisado ou escreve no disco: os bytes ficam em memória e
todo resultado é um valor Python simples e determinístico. O módulo não abre
socket, não usa banco de dados e não toca em `api.py` ou `web/`.

## Entrada e limites

- `data` (e `other`, em `correlate_carved_blocks`) deve ser
  `bytes`, `bytearray` ou `memoryview`; qualquer outro tipo levanta
  `ValidationError`.
- `MAX_CARVE_BYTES = 64 MiB`: buffers maiores são recusados.
- `block_size`: inteiro entre `1` e `MAX_CARVE_BLOCK_SIZE = 1 MiB`
  (padrão `4096`); booleano, texto, zero ou negativo levantam
  `ValidationError`.
- `signatures`: iterável de nomes curtos conhecidos (`gzip`, `pdf`, `pem`,
  `zip`, ... — os nomes de `embedded_scan.KINDS`). `None` significa todas;
  lista vazia, nome desconhecido ou string solta levantam `ValidationError`.
- `MAX_CARVE_HITS = 4096`: o número de hits guardados é limitado. O campo
  `truncated` avisa quando a varredura ou a lista de hits atingiu o limite.
- `MAX_CARVE_LINES = 128`: limite de linhas da explicação.

Um hit significa "estes bytes parecem o início de X". Não significa que o
objeto embutido esteja completo, válido ou seja malicioso.

## API

### `track_carved_blocks(data, *, block_size=4096, signatures=None) -> dict`

Acompanha os hits do buffer, agrupados por bloco:

```python
{
  "data_size": 5000, "block_size": 4096, "block_count": 2,
  "signatures": [...],                       # filtro resolvido, ordenado
  "hits": [{"offset": 10, "signature": "gzip", "block": 0}, ...],
  "count": 3,
  "counts_by_signature": {"gzip": 1, "pdf": 1, "pem": 1},
  "blocks_with_hits": [0, 1],
  "truncated": False
}
```

`block` é `offset // block_size`; os hits saem ordenados por offset (e tipo).

### `correlate_carved_blocks(data, other, *, block_size=4096, signatures=None) -> dict`

Compara dois buffers pela chave `(offset, signature)`:

```python
{
  "block_size": 4096, "data_size": 5000, "other_size": 200,
  "matched": [{"offset": 10, "signature": "gzip"}],
  "missing": [...],                          # só em data
  "extra": [...],                            # só em other
  "counts": {"data_hits": 2, "other_hits": 2,
             "matched": 1, "missing": 1, "extra": 1},
  "identical": False,
  "truncated": False
}
```

Duplicatas contam; `identical` só é `True` quando não há `missing` nem
`extra`. Com `truncated=True`, a comparação cobre apenas os hits reportados.

### `explain_carving(data, *, block_size=4096, signatures=None) -> dict`

Explicação determinística dos hits:

```python
{
  "summary": str,
  "lines": [str, ...],
  "facts": {"data_size", "block_size", "block_count", "hit_count",
            "unique_signatures", "most_common_signature", "first_offset",
            "last_offset", "blocks_with_hits", "hits_per_block",
            "per_block": [{"block", "hits", "signatures"}, ...],
            "truncated"},
  "reason_codes": [str, ...]                 # ordenado, sem duplicatas
}
```

`most_common_signature` desempata em ordem alfabética; `first_offset` e
`last_offset` são `None` sem hits. Códigos: `signature_hits`,
`no_signature_hits`, `multiple_signatures`, `executable_signatures`,
`container_signatures` e `hits_truncated`. A mesma entrada produz a mesma
saída.

### `export_carving(data, *, block_size=4096, signatures=None, fmt="json") -> str`

- `json`: o resultado completo de `track_carved_blocks` com chaves ordenadas.
- `jsonl`: um hit por linha, ordenado por offset, terminado em `\n`
  (string vazia sem hits).
- Qualquer outro `fmt` levanta `ValidationError`.

### `carving_report(data, *, block_size=4096, signatures=None) -> dict`

Relatório por assinatura e por bloco, com totais e problemas:

```python
{
  "data_size": int, "block_size": int, "block_count": int,
  "counts_by_signature": {"gzip": 1, ..., "zip": 0},  # todas as selecionadas
  "blocks": [{"block": 0, "offset": 0, "size": 4096,
              "hits": 2, "signatures": ["gzip", "pdf"]}, ...],
  "totals": {"hits": 3, "blocks_with_hits": 2,
             "block_count": 2, "signatures": 3},
  "problems": [str, ...]
}
```

`problems` registra buffer vazio, nenhuma assinatura encontrada ou lista de
hits truncada. Só blocos com hits entram em `blocks`, então a saída continua
limitada mesmo com `block_size=1`.

### `compare_carved_blocks(data, other, *, block_size=4096, signatures=None) -> dict`

Compara dois buffers por bloco e por assinatura:

```python
{
  "block_size": 4096,
  "left": {"data_size": int, "block_count": int, "hits": int},
  "right": {...},
  "blocks": {"added": [...], "removed": [...], "changed": [...]},
  "signatures": {"added": [str], "removed": [str],
                 "changed": [{"signature", "before", "after", "delta"}]},
  "counts": {"left_hits", "right_hits", "added_blocks",
             "removed_blocks", "changed_blocks"},
  "identical": bool,
  "truncated": bool
}
```

Um bloco entra em `added` só quando aparece em `other`, em `removed` só quando
aparece em `data`, e em `changed` quando ambos têm hits mas o conjunto de
assinaturas difere. `identical` só é `True` sem nenhuma diferença;
`truncated` cobre `MAX_CARVE_CHANGES` e varreduras limitadas.

### `index_carved_blocks(data, *, block_size=4096, signatures=None, signature=None, block=None) -> dict`

Índice em memória, limitado por hit, assinatura e bloco:

```python
{
  "data_size": int, "block_size": int, "block_count": int,
  "signatures": [...],
  "by_signature": {"gzip": {"count", "offsets", "blocks", "truncated"}, ...},
  "by_block": {0: ["gzip", "pdf"], ...},
  "query": {"signature": str | None, "block": int | None},
  "matches": [...], "count": int, "truncated": bool
}
```

`signature` e `block` filtram `matches`; assinatura desconhecida ou bloco
negativo levanta `ValidationError`. Nada é persistido ou gravado.

## Uso

```python
from garbage_intel.carving import (
    carving_report, correlate_carved_blocks, explain_carving,
    export_carving, track_carved_blocks,
)

data = open("amostra.bin", "rb").read()
tracked = track_carved_blocks(data, block_size=512, signatures=["pdf", "zip"])
print(export_carving(data, fmt="jsonl"))
print(explain_carving(data)["summary"])
diff = correlate_carved_blocks(data, open("outra.bin", "rb").read())
report = carving_report(data)
```

## Testes

```sh
python3 -m unittest tests.test_carving -v
```

Os testes são sintéticos: buffers montados em memória com cabeçalhos mágicos
válidos. Cobrem entrada válida, entrada malformada, determinismo e os limites
(tamanho do buffer, número de hits e linhas).
