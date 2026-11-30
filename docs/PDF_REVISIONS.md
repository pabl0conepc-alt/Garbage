# Revisões de PDF (G-0351, G-0352, G-0353)

`garbage_intel/pdf_revisions.py` inspeciona a cadeia de revisões de um PDF em
bytes, sem gravar arquivo, sem dependências externas e sem rede. Ele cobre:

- **G-0351**: localizar `startxref`/`%%EOF`, ler tabelas xref clássicas e xref
  streams, validar offsets e contagem de objetos.
- **G-0352**: reconstruir a cadeia de revisões incrementais sem alterar os
  bytes de entrada.
- **G-0353**: comparar revisões e listar IDs de objetos adicionados, removidos
  e alterados.

É uma biblioteca de análise local. Não há rota HTTP, persistência nem
integração com `api.py`: o chamador fornece `bytes`/`bytearray`/`memoryview`.

## Uso

```python
from garbage_intel.pdf_revisions import list_revisions, diff_revisions

revisions = list_revisions(pdf_bytes)
changes = diff_revisions(pdf_bytes)
```

Entradas inválidas (não bytes) levantam `garbage_intel.errors.ValidationError`.
Arquivos vazios ou sem `startxref` produzem `[]` em `list_revisions` e um
`diff` com `revision_count: 0`.

## `list_revisions(data) -> list[dict]`

Cada item representa um par `startxref`/`%%EOF`, em ordem crescente de
posição no arquivo (a revisão mais nova é a última). Os bytes de entrada
nunca são modificados.

| Campo | Significado |
| --- | --- |
| `index`, `revision` | Índice 0-based e número 1-based da revisão |
| `startxref` | Offset declarado pelo marcador |
| `xref_offset`, `eof_offset` | Offset real da seção xref e do `%%EOF` |
| `xref_type` | `table`, `stream` ou `unknown` |
| `prev`, `size`, `root` | Campos do trailer (`/Prev`, `/Size`, `/Root`) |
| `chain` | Offsets das seções xref seguidas, da mais nova para a mais antiga |
| `object_count`, `object_ids` | Objetos vivos após aplicar toda a cadeia `/Prev` |
| `objects_truncated` | `true` se `object_ids` foi cortado em 1000 itens |
| `new_object_count` | Objetos em uso declarados apenas nesta seção |
| `offset_errors` | `[{object, offset, reason}]` para entradas cujo offset não aponta para `N G obj` coerente |
| `count_errors` | `[{section_start, declared_count, parsed_count, reason}]` para contagens inconsistentes |
| `issues` | Avisos de parsing (filtro não suportado, correção de offset, cadeia truncada, etc.) |
| `offset_corrected` | `true` quando o offset declarado foi corrigido por busca local |
| `valid` | `false` se houver qualquer erro ou aviso |

A contagem efetiva aplica as seções da cadeia da mais antiga para a mais
nova; uma entrada livre na revisão nova remove o objeto das revisões
anteriores. Isso reproduz o comportamento de atualizações incrementais.

## `diff_revisions(data) -> dict`

Compara cada revisão com a anterior e devolve:

```json
{
  "revision_count": 2,
  "steps": [
    {
      "from": 1,
      "to": 2,
      "added": [4],
      "removed": [2],
      "changed": [3],
      "unchanged_count": 5,
      "added_truncated": false,
      "removed_truncated": false,
      "changed_truncated": false
    }
  ],
  "added": [4],
  "removed": [2],
  "changed": [3],
  "limitations": ["..."]
}
```

- `added`: ID presente na revisão nova e ausente na anterior.
- `removed`: ID vivo na anterior e livre/ausente na nova.
- `changed`: ID vivo nas duas, com impressão digital diferente.
- A impressão digital usa `(geração, SHA-256 dos bytes entre `obj` e o primeiro
  `endobj`)` para objetos normais e `(objstm, índice)` para objetos comprimidos.
  Assim, uma mudança de conteúdo conta como mudança mesmo quando o offset é
  o mesmo; uma simples relocação com bytes idênticos não conta.

## Tolerância e limites

- **Xref clássica**: seções `start count`, entradas de 10 + 5 dígitos com
  `n`/`f`, trailer com dicionário. Um offset declarado que erra por até 32
  bytes é corrigido para a seção xref mais próxima e sinalizado em `issues`.
- **Xref stream**: objetos `/Type /XRef` com `/W`, `/Index`, `/Size`; filtros
  `FlateDecode`, `ASCIIHexDecode` e `ASCII85Decode`; preditores PNG 10–15 com
  `BitsPerComponent = 8`. Outros preditores (por exemplo TIFF 2) são
  reportados em `issues` como limite, sem serem decodificados como PNG.
  `/Length` ausente ou incorreto é recuperado até `endstream`.
- **Híbrido**: `/XRefStm` no trailer é mesclado à mesma revisão; não conta
  como revisão extra.
- **Linearizado**: a xref da primeira página aponta via `/Prev` para a xref
  principal. Como revisões são contadas pelos pares `startxref`/`%%EOF`, um
  PDF linearizado com um único marcador continua sendo uma revisão.
- **Não suportado**: `LZWDecode`, `JPXDecode`, `Crypt`, PDFs cifrados e
  leitura do conteúdo de object streams (mudanças internas só aparecem quando
  o objeto muda de stream/índice). Marcadores dentro de streams compressíveis
  são descartados quando o offset não aponta para uma seção válida.
- **Limites de segurança**: no máximo 256 marcadores, 64 seções na cadeia,
  200.000 entradas, 8 MiB por stream descomprimido, 1 MiB por corpo de
  objeto e 1000 IDs por lista de saída. Excessos são reportados em
  `issues`/flags de truncamento, nunca expandidos sem limite.

## Testes

```sh
python3 -m unittest tests.test_pdf_revisions -v
```

Os testes usam PDFs sintéticos mínimos construídos em memória: xref clássica,
atualização incremental, três revisões com adição/remoção/mudança, offset
errado, contagem errada, correção de `startxref`, cadeia linearizada, xref
stream com e sem preditor, `/XRefStm`, filtro não suportado, entrada vazia e
imutabilidade dos bytes.
