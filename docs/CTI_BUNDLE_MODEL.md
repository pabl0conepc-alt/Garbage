# Modelo CTI compartilhado, limites e canonicidade (ETAPA 004/T001)

Módulo: `garbage_intel/cti_bundle_model.py`. É a base importada por todos os
demais módulos de CTI (STIX/TAXII, MISP e OpenCTI). Somente biblioteca padrão:
sem subprocesso, sem rede, sem banco de dados, sem execução de dados fornecidos
pelo analista e sem escrita em disco. Os registros não contêm campos de pessoas
(autor, proprietário, usuário, *username* ou e-mail): o modelo guarda apenas os
objetos CTI declarados. Correlação ocorre somente entre objetos CTI, nunca
entre pessoas.

## `CtiBundle`

```python
from garbage_intel.cti_bundle_model import CtiBundle

bundle = CtiBundle(
    source="export-do-analista",       # proveniência; não dispara leitura
    objects=[{"type": "indicator", "id": "indicator--1"}],
    collections={"taxii-colecao": [{"type": "malware", "id": "malware--1"}]},
    declared_digests={"bundle.json": "a" * 64},
)
```

Campos e tipos (exatamente estes, nesta ordem):

| Campo | Tipo | Significado |
| --- | --- | --- |
| `source` | `str \| None` | rótulo de proveniência; no modo filesystem é o arquivo/diretório lido |
| `objects` | `list[dict]` | objetos CTI principais (SDO/SCO, eventos MISP, entidades OpenCTI) |
| `collections` | `dict[str, list[dict]]` | nome declarado da coleção → objetos da coleção |
| `declared_digests` | `dict[str, str]` | rótulo (por exemplo, nome de arquivo) → digest declarado pelo analista |

O modelo não interpreta esquemas de terceiros: readers (`cti_bundle_reader.py`)
normalizam STIX 2.1, MISP e OpenCTI para estas quatro colunas antes de
alimentar os módulos seguintes. Os objetos são cópias independentes: alterar o
bundle devolvido nunca altera a entrada do chamador.

Ao construir o bundle, chaves de pessoa/conta (`author`, `owner`, `username`,
`e-mail`, `firstName`, variantes com espaços, separadores ou caracteres
invisíveis como `auth\u200bor`, e aliases aninhados) são removidas
recursivamente de objetos e coleções. As chaves são normalizadas (compactação
Unicode, separadores e caixa, camelCase), de modo que variantes disfarçadas
não atravessem o filtro. Referências declaradas de objetos CTI
(`created_by_ref`, `x_opencti_created_by_ref`) e tipos observáveis
(`user-account`, `email-addr`, `email-message`) permanecem — não são campos de
pessoa. A entrada do chamador nunca é alterada.

## `coerce_bundle(source)`

Aceita quatro formas e sempre devolve uma **cópia nova e delimitada**:

1. `CtiBundle` — campos copiados; nenhum arquivo é aberto.
2. `Mapping` com as chaves acima — chaves ausentes usam os padrões; `source` é
   apenas metadado, **nenhum arquivo é lido**; chaves desconhecidas geram
   `ValidationError` com código `UNKNOWN_FIELD` (inclui `author`, `owner`,
   `user`, `username` e `email` — o modelo não registra pessoas).
3. `str` ou `bytes`/`bytearray`/`memoryview` contendo **JSON** — um objeto JSON
   com as chaves acima, ou um array JSON como atalho para `{"objects": [...]}`.
   JSON malformado gera `INVALID_JSON`; JSON que não é objeto/array gera
   `NOT_OBJECT`.
4. `str` que nomeia um arquivo existente ou qualquer `os.PathLike` — modo
   filesystem, **somente leitura**. Um arquivo `.json` é lido como um bundle;
   um diretório é lido como coleções: `bundle.json` fornece proveniência,
   objetos e digests, e cada outro `*.json` vira uma coleção nomeada pelo
   caminho relativo sem a extensão.

No modo filesystem, entradas são ordenadas, *symlinks* e arquivos especiais são
ignorados, arquivos são abertos com `O_RDONLY | O_NOFOLLOW` e contagens/tamanhos
são verificados **antes** da leitura. Nada é criado, modificado ou removido. O
diretório informado define a única árvore autorizada; `..`, alvos absolutos e
*symlinks* que saem dela são recusados com `ValidationError` e código
`PATH_ESCAPE`.

Uma `str` ambígua é resolvida assim: se existe arquivo ou diretório com esse
nome, é caminho; caso contrário é JSON. Um caminho inexistente termina em
`BUNDLE_NOT_FOUND`; texto que não é JSON termina em `INVALID_JSON`.

Erros de argumento: tipo inesperado → `TypeError`; conteúdo malformado →
`ValidationError` (`ValueError`) com código estável; excesso de limites →
`CtiLimitError`.

## Limites

| Constante | Valor | Aplicação |
| --- | --- | --- |
| `MAX_OBJECTS` | 20000 | quantidade total de objetos (principais + coleções), coleções e digests |
| `MAX_BYTES` | 10485760 | soma do tamanho canônico de objetos, nomes de coleções, digests e proveniência; também limita JSON de entrada e arquivos lidos |
| `MAX_NESTING` | 32 | profundidade máxima durante cópia e canonicalização |

`check_bytes`, `check_counts` e `check_limits` permitem que os outros módulos
reapliquem os mesmos limites antes de alocar dados. `MAX_CANONICAL_BYTES`
(4 × `MAX_BYTES`) e `MAX_PATH_DEPTH` delimitam saída e travessia de diretórios.

## Canonicidade e id estável

```python
from garbage_intel.cti_bundle_model import canonical, stable_id

canon = canonical({"b": [1, 2], "a": {"y": "z", "x": 1}})
# '{"a":{"x":1,"y":"z"},"b":[1,2]}'
ident = stable_id({"a": {"x": 1, "y": "z"}, "b": [1, 2]})  # igual ao de cima
```

`canonical(obj)` gera JSON determinístico com `sort_keys=True` e separadores
`,`/`:` (sem espaços). Bytes são hex-codificados sob a chave
`__cti_bundle_model_bytes__`, para que bytes e texto nunca colidam; dataclasses
são expandidas por nome de campo; `set`/`frozenset` são ordenados pela forma
canônica. Chaves de mapeamento que imitam essas tags são escapadas com `~` para
que bytes e conjuntos não possam ser forjados por um documento fornecido pelo
analista (o escaping é injetivo: `"~k"` e `"~~k"` produzem textos distintos).
A entrada é somente lida (cópia profunda do chamador permanece igual).
Tipos não suportados e chaves não-texto geram `TypeError`; floats não finitos e
ciclos geram `ValueError`; profundidade acima de `MAX_NESTING` gera
`CtiLimitError`.

`stable_id(obj)` é `sha256(canonical(obj).encode("utf-8")).hexdigest()` e é a
base para deduplicação e comparação entre bundles.

## Resultado e códigos de razão

```python
from garbage_intel.cti_bundle_model import Result, issue, reason

result = Result(valid=False, issues=[issue("E_OBJECT_DIGEST", "mismatch")],
                notes=[], totals={"objects": 1})
result.as_dict()
# {'valid': False, 'issues': ['E_OBJECT_DIGEST: mismatch'], 'notes': [],
#  'totals': {'objects': 1}}
```

`Result.as_dict()` devolve uma cópia JSON-amigável e independente. `issue()`
monta cadeias estáveis `CODIGO: detalhe`; `reason()` extrai o código. Os módulos
seguintes reutilizam essa convenção para que CLI, API e relatórios contem
achados sem interpretar mensagens.

`validate_bundle(source)` converte problemas de conteúdo em `Result` com
`valid=False` e uma issue por código de razão; tipos inválidos continuam
levantando `TypeError` e excesso de limites continua levantando `CtiLimitError`
(falha fechada). `bundle_totals(bundle)` devolve contagens e medições de bytes
para relatórios.

Códigos de razão emitidos por este módulo: `UNKNOWN_FIELD`, `INVALID_JSON`,
`NOT_OBJECT`, `BUNDLE_NOT_FOUND`, `PATH_ESCAPE`, `UNREADABLE_FILE`,
`INVALID_FILE_TYPE`, `UNREADABLE_DIR`, `FILE_CHANGED`. Erros de limite usam
`CtiLimitError.kind` (`objects`, `collections`, `digests`, `bytes`, `depth`,
`canonical_bytes`).

## Verificação

```sh
python3 -m unittest tests.test_cti_bundle_model -v
```

Os testes usam apenas memória e `tempfile.TemporaryDirectory`: nenhum host é
contatado, nenhum processo é iniciado e nenhum arquivo fora do diretório
temporário é alterado.
