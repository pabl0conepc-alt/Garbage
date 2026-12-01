# Inventário, classificação e índice Git offline (ETAPA 002 / T004)

Módulo: `garbage_intel/git_inventory.py`. Fecha os verbos *inventariar*,
*classificar* e *indexar* sobre objetos, refs e packs já exportados pelo
analista. Somente biblioteca padrão: sem subprocesso, sem rede, sem SQL, sem
`db.py`, sem escrita em disco e sem execução de bytes fornecidos. A entrada é
sempre lida via `git_model.coerce_source` e nunca é alterada. Nenhum registro
contém campos de pessoas (autor, *committer*, usuário, *username* ou e-mail).

Testes: `python3 -m unittest tests.test_git_inventory -v`.

## Entradas

Os três verbos aceitam a mesma entrada: um `GitSource`, um `Mapping` com as
chaves `root`/`objects`/`refs`/`packed_refs`/`packs`, ou um caminho (resolvido
pelo `coerce_source`, em modo somente leitura). `classify_git` e `index_git`
também aceitam o relatório produzido por `inventory_git` ou `classify_git`.

```python
from garbage_intel.git_inventory import (
    inventory_git, classify_git, index_git, query_git_index,
)

inventory = inventory_git(source)
classes = classify_git(inventory)
index = index_git(classes)

for record in query_git_index(index, category="blob"):
    print(record["key"], record["provenance"])
```

Cada verbo devolve um `GitReport`: um `dict` serializável com acesso por
atributo (`report.valid`, `report.issues`, `report.notes`, `report.totals`) e
`as_dict()`. `to_result()` converte o relatório para `git_model.Result` quando
o módulo compartilhado está disponível; os dados específicos do verbo ficam
como atributos extras do `Result`.

## `inventory_git(source)`

Catálogo estável, deduplicado e ordenado por `key`. `key` é uma das formas
`object:<oid>`, `ref:<nome>` ou `pack:<nome>`; `identity` é um identificador
determinístico derivado de poucos campos (via `stable_id`/`canonical` quando
disponíveis). Cada registro traz:

| Campo | Significado |
| --- | --- |
| `key` / `kind` / `label` | chave estável, tipo de registro e rótulo legível |
| `oid`, `object_type`, `size`, `payload_size` | campos lidos do cabeçalho do objeto |
| `name`, `target`, `targets`, `symbolic`, `sources` | campos de refs |
| `object_ids` | OIDs lidos do índice de pack, quando disponível |
| `provenance` | mapa `campo -> origem`, ordenado (ver abaixo) |
| `reason_codes` | códigos que explicam como o registro foi classificado |

`objects`, `refs` e `packs` também são expostos como listas separadas, além de
`catalog`. `totals` traz contagens e bytes. `valid` é `False` quando há
`issues`.

### Proveniência por campo

| Origem | Exemplo de valor em `provenance` |
| --- | --- |
| Objeto solto | `objects[<oid>]`, `objects[<oid>]:header`, `objects[<oid>]:body` |
| Leitor de objeto | `read_loose_object` (tipo/size confirmados pelo leitor) |
| Ref solta / HEAD | `refs[refs/heads/main]`, `refs[HEAD]` |
| `packed-refs` | `packed-refs` |
| Pack | `packs`, `packs[pack-exemplo.idx]` |
| Índice de pack | `read_pack_index(packs[pack-exemplo.idx])` |

Refs duplicadas entre `refs` e `packed-refs` geram **um único** registro com
proveniência das duas origens e nota `REF_DUPLICATE_SOURCE`. Se os alvos
divergirem, o valor solto é preservado (`LOOSE_REF_WINS`), ambos ficam em
`targets` e a questão `REF_CONFLICTING_TARGETS` é registrada — nunca se inventa
uma identidade. Objetos indexados em packs e também exportados soltos são
mesclados: a proveniência ganha a chave `pack:<nome>` e o código `OBJECT_IN_PACK`.

## `classify_git(value)`

Devolve `categories`, `counts` e `by_category`. Cada linha tem `key`,
`category`, `reason_code`, `reason_codes`, `detail`, `oid`, `ref`, `identity` e
`provenance`. As categorias são determinísticas:

| Categoria | Regra | `reason_code` |
| --- | --- | --- |
| `commit`, `tree`, `blob`, `tag` | tipo declarado no cabeçalho do objeto | `OBJECT_TYPE_HEADER` |
| `pack` | registro do tipo `pack` | `PACK_RECORD` |
| `ref` | registro do tipo `ref` (inclui tags e HEAD) | `REF_HEAD`, `REF_TAG_NAMESPACE`, `REF_REMOTE_NAMESPACE`, `REF_NAMESPACE`, `REF_SYMBOLIC_TARGET` |
| `unknown` | cabeçalho ilegível ou tipo de registro imprevisto | `OBJECT_TYPE_UNKNOWN`, `RECORD_KIND_UNKNOWN` |

Uma ref em `refs/tags/*` continua categorizada como `ref` (`detail = "tag"`);
um objeto anotado `tag` continua `tag`. Subtipos nunca são inferidos do
conteúdo do payload, que não é lido nem retido.

## `index_git(value)`

Índice somente de dicionários, pronto para `json.dumps(report.as_dict())`.
`index` contém `version` (`GIT_INDEX_VERSION = 1`), `keys`, `by_key`, `by_oid`,
`by_ref`, `by_category` e `by_source`. Todos os mapas são ordenados e não
contêm bytes. OIDs indexam tanto o objeto quanto as refs que os apontam, o que
permite correlação sem banco de dados. Nenhum esquema é criado ou alterado.

`query_git_index(index_or_report, *, key=, oid=, ref=, category=, source=)`
aceita o relatório inteiro ou o mapa `index`; filtros combinam-se com AND e o
resultado é uma lista de registros ordenada por `key`. Um nome de ref pode ser
passado como `refs/heads/main` ou `ref:refs/heads/main`.

## Códigos, limites e segurança

Issues e notas são registros com `code`, `subject`, `message` (e `severity` nas
issues). Códigos estáveis incluem `OBJECT_HEADER_MALFORMED`,
`OBJECT_TYPE_UNKNOWN`, `OBJECT_SIZE_MISMATCH`, `OBJECT_NOT_BYTES`,
`ZLIB_TRAILING_BYTES`, `PACKED_REF_LINE_MALFORMED`, `REF_INVALID_TARGET`,
`REF_CONFLICTING_TARGETS`, `REF_DUPLICATE_SOURCE`, `PACK_NOT_BYTES`,
`PACK_INDEX_READ`, `PACK_INDEX_UNAVAILABLE`, `PACK_OBJECT_NOT_EXPORTED`,
`SOURCE_COERCED`, `INTEGRITY_DEFERRED`, `CLASSIFIED_FROM_INVENTORY`,
`INDEX_BUILT` e `OBJECT_IN_PACK`.

Limites compartilhados: `MAX_OBJECTS = 20000`, `MAX_REFS = 5000`,
`MAX_BYTES = 10485760`. Dados malformados viram issues com código; tipos de
argumento inválidos levantam `TypeError`/`ValueError`; entradas acima dos
limites levantam `GitLimitError`. A verificação criptográfica de digests não
acontece aqui (`INTEGRITY_DEFERRED`): ela pertence a `verify_git_integrity`.
Nenhuma afirmação de assinatura, confiança externa, autoria ou autenticidade é
produzida por estes verbos.
