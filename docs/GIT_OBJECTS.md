# Objetos soltos e índice/pack Git (ETAPA 002/T002)

Módulo: `garbage_intel/git_objects.py`. Camada de objetos do domínio Git
offline. Consome **apenas bytes já fornecidos pelo analista** por meio de um
`GitSource`, de um `Mapping` ou de um caminho somente leitura normalizado por
`garbage_intel.git_model.coerce_source`.

Nada aqui executa `git`, abre rede, escreve arquivos, interpreta conteúdo como
código ou infere pessoas (autor, *committer*, usuário, e-mail). Somente
biblioteca padrão: `zlib`, `hashlib`, `struct` e os tipos de `git_model`.

## Visão geral

| Função | Entrada | Saída | Objetivo |
| --- | --- | --- | --- |
| `read_loose_object(oid, data, *, hash_size=None, max_bytes=None)` | id em hex e bytes comprimidos | `ObjectRead` | Infla um objeto solto, analisa o cabeçalho e verifica o digest |
| `read_pack_index(data, *, hash_size=None, max_bytes=None)` | bytes de um `.idx` v2 | `PackIndex` | Lê fanout, tabela de SHAs ordenada, CRC e deslocamentos 32/64 bits |
| `read_pack_entry(index, pack_data, *, oid=None, offset=None, source=None, max_depth=32, max_bytes=None)` | índice + bytes do `.pack` | `PackEntry` | Resolve um objeto e cadeias `OFS_DELTA`/`REF_DELTA` com limite de profundidade |
| `read_pack_entries(index, pack_data, ...)` | índice + `.pack` | `list[PackEntry]` | Resolve todas as entradas, em ordem de OID |
| `collect_objects(source, ...)` | `GitSource`/`Mapping`/caminho | `dict[str, ObjectRead \| PackEntry]` | Decodifica todos os objetos da fonte, chaveados por OID |
| `read_objects(source, ...)` | idem | `Result` | Agrega issues/notes/totals no contrato compartilhado |
| `object_id(kind, body, hash_size=20)` | tipo + corpo | `str` | OID Git canônico (SHA-1 ou SHA-256) do conteúdo |

`read_loose_object` também aceita `bytearray`/`memoryview`; a entrada é copiada,
nunca alterada. `oid` deve ter 40 (SHA-1) ou 64 (SHA-256) dígitos hex;
`hash_size` pode forçar 20 ou 32. Exatamente um de `oid`/`offset` deve ser
informado em `read_pack_entry`.

### Registros retornados

- `ObjectRead`: `oid`, `kind`, `size`, `body`, `valid`, `issues`, `notes`,
  `totals`, `hash_algorithm`, `computed_oid`, `hash_verified`.
- `PackIndex`: `version`, `hash_size`, `entries` (`PackIndexEntry`: `oid`,
  `offset`, `crc32`), `pack_checksum`, `index_checksum`, `valid`, `issues`,
  `notes`, `totals`, além dos índices `by_oid` e `by_offset`.
- `PackEntry`: campos do `ObjectRead` más `offset`, `depth`, `base_ref`,
  `computed_oid`, `hash_verified`, `offset_requested`.

Todos possuem `as_dict()`, determinístico e limitado: o corpo bruto **não** é
serializado, apenas um `preview` hexadecimal dos primeiros 64 bytes.

## Verificação criptográfica

O digest é calculado sobre `"<tipo> <tamanho>\0" + corpo`, exatamente como o
Git faz, usando SHA-1 para OIDs de 40 hex e SHA-256 para OIDs de 64 hex. Em
objetos soltos o digest é comparado com o OID declarado. Em packs, quando o
OID é conhecido pela tabela do índice, o objeto resolvido é comparado com ele;
quando a consulta é por deslocamento, o OID é **derivado** do conteúdo e
`hash_verified` permanece `False`.

Trata-se de **evidência de integridade local**, não de assinatura, não de âncora
de confiança externa e não de atribuição de autoria. Um objeto que passa nessa
verificação apenas confirma que o conteúdo bate com o nome declarado na fonte
examinada.

## Delta de pack

O cabeçalho de cada objeto codifica tipo (bits 4-6) e tamanho (varint de 7
bits). Tipos diretos: `commit(1)`, `tree(2)`, `blob(3)`, `tag(4)`. Tipos de
delta: `OFS_DELTA(6)` e `REF_DELTA(7)`.

- `OFS_DELTA`: a distância até a base é lida como varint invertido e subtraída
  do deslocamento atual.
- `REF_DELTA`: a base é um OID bruto; procura-se primeiro no próprio índice,
  depois nos objetos soltos e em outros pares `.idx`/`.pack` da mesma fonte.

O corpo de delta é inflado com limite e aplicado por instruções de cópia
(`0x80`, com `cp_size == 0` significando 65536) e inserção. A resolução usa
profundidade máxima configurável (`max_depth`, padrão 32) e detecta ciclos.
Exceder o limite ou detectar um ciclo produz issue com código
`DELTA_DEPTH_EXCEEDED` / `DELTA_CYCLE`; nenhuma exceção vaza para o chamador.

Quando a base de um `REF_DELTA` está em outro pacote da mesma fonte, a
resolução **não** reinicia o estado: o conjunto de visitados e o orçamento de
profundidade são compartilhados entre pacotes (`_ResolutionContext`), e os
deslocamentos são marcados com a identidade do pacote. Assim, dois pacotes que
se referenciam ciclicamente geram `DELTA_CYCLE` em vez de `RecursionError`, e
uma cadeia longa que atravessa pacotes ainda para em `DELTA_DEPTH_EXCEEDED`.

Cada objeto é inflado apenas até o próximo deslocamento indexado (ou até o
checksum do pack, para o último objeto). O cabeçalho do próximo objeto não é
interpretado como dado trailing do objeto atual; notes de
`*_TRAILING_COMPRESSED_DATA` só aparecem quando há bytes extras dentro da
região real do objeto.

## Índice v2

São aceitos apenas índices com magic `\xfftOc` e versão 2. A ordem das tabelas é:

1. magic + versão (8 bytes);
2. fanout: 256 inteiros big-endian de 32 bits, cumulativos;
3. `N * hash_size` bytes de nomes SHA ordenados;
4. `N` CRC32 de 32 bits;
5. `N` deslocamentos de 32 bits — bit alto ligado indica índice na tabela de
   64 bits;
6. `M` deslocamentos de 64 bits;
7. checksum do pack e checksum do índice (`hash_size` bytes cada).

O tamanho do hash é detectado pelo comprimento exato do arquivo e conferido
pelo checksum do índice; também pode ser fixo por `hash_size`. O leitor valida
monotonicidade do fanout, o bucket de cada nome, a ordem estritamente
crescente da tabela SHA e a faixa dos deslocamentos.

## Limites e erros

Os limites compartilhados de `git_model` são `MAX_OBJECTS = 20000`,
`MAX_BYTES = 10485760` e `MAX_REFS = 5000`. A inflação usa
`zlib.decompressobj.decompress(..., max_length)` com teto de saída, então um
objeto que expande demais é barrado **antes** de ser acumulado em memória.

- Argumento com tipo inválido → `TypeError` ou `ValueError` (por exemplo oid
  não hexadecimal, `max_depth` negativo, `oid` e `offset` simultâneos).
- Entrada acima dos limites → `GitLimitError`, sempre com `kind` canônico
  (`bytes`, `objects`, `packs`, `refs`) e `detail` descritivo.
- Conteúdo malformado, truncado ou inconsistente → `valid = False` e issue em
  `issues`; nunca exceção.

As issues e notes usam o formato `CODIGO: chave=valor ...` de
`git_model.issue`, portanto `git_model.reason()` devolve o código estável.
Códigos recorrentes: `ZLIB_ERROR`, `TRUNCATED_ZLIB_STREAM`, `TRAILING_DATA`,
`BAD_OBJECT_HEADER`, `SIZE_MISMATCH`, `HASH_MISMATCH`, `BAD_INDEX_MAGIC`,
`UNSUPPORTED_INDEX_VERSION`, `BAD_FANOUT`, `BAD_SHA_ORDER`,
`INDEX_CHECKSUM_MISMATCH`, `BAD_OBJECT_OFFSET`, `BAD_PACK_MAGIC`,
`PACK_CHECKSUM_MISMATCH`, `MISSING_DELTA_BASE`, `DELTA_DEPTH_EXCEEDED`,
`DELTA_CYCLE`, `DELTA_COPY_OUT_OF_RANGE`, `DELTA_RESULT_SIZE_MISMATCH`,
`INVALID_OBJECT_ID` (chave de objeto não-hex em uma fonte filesystem;
`read_objects` registra a issue em vez de abortar).

## Exemplo

```python
from garbage_intel.git_objects import read_loose_object

# bytes soltos são exatamente o conteúdo zlib comprimido de ".git/objects/xx/yyyy"
resultado = read_loose_object(oid, dados_comprimidos)
print(resultado.valid, resultado.kind, resultado.hash_verified)
print(resultado.issues)   # [] quando íntegro
print(resultado.as_dict())  # serializável, sem o corpo bruto
```

## Verificação

Os testes usam somente bytes construídos à mão com `zlib`, `hashlib` e
`struct` — nenhum subprocesso, repositório real ou arquivo de fixture externo:

```
python3 -m unittest tests.test_git_objects -v
```
