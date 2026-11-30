# Modelo Git compartilhado, limites e canonicidade (ETAPA 002/T001)

Módulo: `garbage_intel/git_model.py`. É a base importada por todos os demais
módulos Git. Somente biblioteca padrão: sem subprocesso, sem rede, sem banco de
dados, sem execução de dados fornecidos pelo analista e sem escrita em disco.
Os registros não contêm campos de pessoas (autor, *committer*, usuário,
*username* ou e-mail): o modelo guarda apenas dados brutos e declarados.

## `GitSource`

```python
from garbage_intel.git_model import GitSource

source = GitSource(
    root=None,                       # proveniência; não dispara leitura
    objects={"a" * 40: b"blob 3\x00abc"},
    refs={"HEAD": "ref: refs/heads/main"},
    packed_refs=None,
    packs={"pack-exemplo.idx": b"..."},
)
```

Campos e tipos (exatamente estes, nesta ordem):

| Campo | Tipo | Significado |
| --- | --- | --- |
| `root` | `str \| None` | caminho absoluto de proveniência no modo filesystem; `None` no modo memória |
| `objects` | `dict[str, bytes]` | id do objeto → payload bruto |
| `refs` | `dict[str, str]` | nome da ref → valor declarado (OID ou `ref: ...`) |
| `packed_refs` | `str \| None` | texto de `packed-refs`, quando existe |
| `packs` | `dict[str, bytes]` | nome do arquivo (`.idx`/`.pack`) → bytes do arquivo |

Valores byte-like (`bytearray`, `memoryview`) são convertidos para `bytes` na
entrada; o dicionário do chamador nunca é alterado.

## `coerce_source(source)`

Aceita três formas e sempre devolve uma **cópia nova e delimitada**:

1. `GitSource` — campos copiados; nenhum arquivo é aberto.
2. `Mapping` com as chaves acima — chaves ausentes usam os padrões; `root` é
   apenas metadado, **nenhum arquivo é lido**; chaves desconhecidas geram
   `ValidationError` com código `UNKNOWN_FIELD`.
3. `str` ou `os.PathLike` — modo filesystem, **somente leitura**. Resolve um
   diretório `.git`, um worktree com `.git/` ou um arquivo ponteiro
   `gitdir: ...`. Carrega:
   - objetos soltos em `objects/xx/<38 hex>` com chave de 40 hex (outros nomes
     viram caminho relativo, para que os módulos seguintes possam relatá-los);
   - `objects/pack/*.idx` e `*.pack` em `packs`, com o prefixo `pack/`;
   - `HEAD` e `refs/**` em `refs`; `packed-refs` em `packed_refs`.

No modo filesystem, entradas são ordenadas, *symlinks* e arquivos especiais são
ignorados, arquivos são abertos com `O_RDONLY | O_NOFOLLOW`, e contagens/tamanhos
são verificados **antes** da leitura. A raiz informada é preservada em `root`,
mesmo quando o `.git` real está aninhado. Nada é criado, modificado ou removido.

Erros de argumento: tipo inesperado → `TypeError`; caminho inexistente, não-Git
ou ponteiro inválido → `ValidationError` (`ValueError`); excesso de limites →
`GitLimitError`.

## Limites

| Constante | Valor | Aplicação |
| --- | --- | --- |
| `MAX_OBJECTS` | 20000 | quantidade de objetos (e de arquivos de pack) |
| `MAX_BYTES` | 10485760 | soma de payloads de objetos, packs e `packed-refs` |
| `MAX_REFS` | 5000 | quantidade de refs |

`check_bytes`, `check_counts` e `check_limits` permitem que os outros módulos
reapliquem os mesmos limites antes de alocar dados. `MAX_CANONICAL_BYTES`,
`MAX_CANONICAL_DEPTH` e `MAX_PATH_DEPTH` delimitam saída, recursão e travessia.

## Canonicidade e id estável

```python
from garbage_intel.git_model import canonical, stable_id

canon = canonical({"b": [1, 2], "a": {"y": "z", "x": 1}})
# '{"a":{"x":1,"y":"z"},"b":[1,2]}'
ident = stable_id({"a": {"x": 1, "y": "z"}, "b": [1, 2]})  # igual ao de cima
```

`canonical(obj)` gera JSON determinístico com `sort_keys=True` e separadores
`,`/`:` (sem espaços). Bytes são hex-codificados sob a chave
`__git_model_bytes__`, para que bytes e texto nunca colidam; dataclasses são
expandidas por nome de campo; `set`/`frozenset` são ordenados pela forma
canônica. A entrada é somente lida (cópia profunda do chamador permanece igual).
Tipos não suportados e chaves não-texto geram `TypeError`; floats não finitos,
ciclos e profundidade excessiva geram `ValueError`/`GitLimitError`.

`stable_id(obj)` é `sha256(canonical(obj).encode("utf-8")).hexdigest()`.

## Resultado e códigos de razão

```python
from garbage_intel.git_model import Result, issue, reason

result = Result(valid=False, issues=[issue("E_OBJECT_DIGEST", "mismatch")],
                notes=[], totals={"objects": 1})
result.as_dict()
# {'valid': False, 'issues': ['E_OBJECT_DIGEST: mismatch'], 'notes': [],
#  'totals': {'objects': 1}}
```

`Result.as_dict()` devolve uma cópia JSON-amigável e independente. `issue()`
monta cadeias estáveis `CODIGO: detalhe`; `reason()` extrai o código. Os módulos
seguintes reutilizam essa convenção para que CLI, API e relatórios contem
achados sem depender de texto traduzido. Códigos usados neste módulo:
`UNKNOWN_FIELD`, `ROOT_NOT_FOUND`, `ROOT_NOT_GIT`, `INVALID_GITDIR_POINTER`,
`UNREADABLE_DIR`, `UNREADABLE_FILE`, `INVALID_FILE_TYPE`, `FILE_CHANGED`.
Limites não viram/issues silenciosos: eles lançam `GitLimitError` (falha
fechada). `validate_source()` converte problemas de argumento em `Result`, mas
preserva `TypeError` e `GitLimitError`; `source_totals()` fornece contagens e
bytes para relatórios.

## Verificação

```bash
python3 -m unittest tests.test_git_model -v
```
