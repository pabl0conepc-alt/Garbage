# Importação de resultados CAPA (catálogo área 17)

Módulo: `garbage_intel/capa_import.py` (somente biblioteca padrão).
Testes: `tests/test_capa_import.py`.

| ID | Entrega |
| --- | --- |
| G-0801 | Importar JSON do CAPA normalizando capacidades com `rule`, `namespace`, `attack`, `evidence` (endereços e descrições) e `confidence` explícito |
| G-0802 | Exibir evidências sem tratar a regra como confirmação absoluta |
| G-0803 | Comparar CAPA entre versões de uma amostra (`added`, `removed`, `unchanged`) |

## Regra de segurança

O módulo **apenas lê JSON**. Não abre, descompacta, importa, carrega nem
executa a amostra; `meta.sample.path` é guardado como metadado textual para
referência. Nenhuma regra é tratada como prova definitiva: uma correspondência
é um indício para revisão humana. O campo `confidence` é copiado do relatório
(`unknown` quando ausente) — nunca é inferido do nome da regra — e toda saída
carrega `limitation` com esse aviso.

## API

### `import_capa_json(data) -> dict`

Aceita um `dict` já parseado, uma `str` ou `bytes` com JSON. Lê tanto o formato
completo do CAPA (`result.capabilities`) quanto um objeto com `capabilities` no
topo, inclusive uma lista plana de capacidades.

```python
from garbage_intel.capa_import import import_capa_json

relatorio = import_capa_json(json_text)
for capacidade in relatorio["capabilities"]:
    print(capacidade["rule"], capacidade["confidence"], capacidade["evidence"])
```

Cada item de `capabilities` contém:

| Campo | Tipo | Conteúdo |
| --- | --- | --- |
| `rule` | `str` | Nome da capacidade/regra que correspondeu |
| `namespace` | `str` | Namespace declarado no `meta` (vazio se ausente) |
| `attack` | `list[str]` | IDs ATT&CK (`T1112`, `T1071.001`), sem nomes de marketing |
| `evidence` | `list[dict]` | Pares `{"address": ..., "description": ...}` do texto do relatório |
| `confidence` | `str` | Valor explícito do relatório em minúsculas; `unknown` se ausente |
| `limitation` | `str` | Aviso de que a regra é um indício, não uma confirmação |

O resultado do documento inclui ainda `tool`, `version`,
`sample` (`md5`, `sha1`, `sha256`, `path`), `total`, `warnings` e `limitation`.
Entradas com formato inesperado viram avisos em `warnings` em vez de quebrar o
import. Árvores de correspondência e listas de evidências têm limites
defensivos (`MAX_TREE_NODES`, `MAX_EVIDENCE_ITEMS`) para relatórios hostis.

### `capability_evidence(capability) -> dict`

Prepara uma capacidade para exibição, mantendo regra, evidência e confiança
separadas:

```python
from garbage_intel.capa_import import capability_evidence

vista = capability_evidence(relatorio["capabilities"][0])
# vista["addresses"], vista["descriptions"], vista["evidence"]
# vista["confirmed"] is False e vista["is_confirmation"] is False
```

Além dos campos normalizados, devolve `addresses`, `descriptions`, `summary`,
`limitation` e os indicadores explícitos `confirmed=False` e
`is_confirmation=False`. A confiança e a limitation da capacidade são
preservadas; exibir a evidência nunca eleva a confiança.

### `compare_capa(old, new) -> dict`

Aceita relatórios importados ou JSON bruto (o mesmo formato de
`import_capa_json`). A identidade de uma capacidade é `(namespace, rule)`.

```python
from garbage_intel.capa_import import compare_capa

diff = compare_capa(relatorio_antigo, relatorio_novo)
# diff["added"], diff["removed"], diff["unchanged"], diff["changed"]
# diff["counts"], diff["limitation"]
```

- `added`: capacidades presentes apenas na versão nova.
- `removed`: capacidades presentes apenas na versão antiga.
- `unchanged`: mesmas regras com evidência, ATT&CK e confiança idênticos.
- `changed`: mesma regra, mas evidência/ATT&CK/confiança diferentes (campo
  extra com `old` e `new`).

Todas as listas são ordenadas por namespace e regra para saída determinística.
Uma mudança de confiança ou de endereço é mudança de evidência, não prova de
comportamento novo.

## Testes

```
python3 -m unittest tests.test_capa_import -v
```

Os 8 testes usam apenas relatórios CAPA sintéticos montados em memória; nenhum
binário, arquivo ou processo é envolvido.
