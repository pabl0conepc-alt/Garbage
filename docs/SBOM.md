# Importação de SBOM (CycloneDX e SPDX)

`garbage_intel/sbom.py` lê listas de componentes de software (SBOM) em cinco
formatos e devolve sempre o mesmo modelo Python. É uma leitura **offline**:
nenhum adaptador abre socket, baixa esquema ou resolve referência externa.
Os esquemas declarados no módulo são regras locais, com URN próprio
(`urn:garbage:sbom:...`), não URLs a consultar.

| Item do catálogo | O que cobre |
| --- | --- |
| G-0651 | CycloneDX JSON validado contra `CYCLONEDX_JSON_SCHEMA` |
| G-0652 | CycloneDX XML normalizado sem perder campos desconhecidos |
| G-0653 | SPDX JSON, tag-value e RDF/XML em adaptadores independentes |

## API

```python
from garbage_intel.sbom import (
    import_cyclonedx_json, import_cyclonedx_xml,
    import_spdx_json, import_spdx_tag_value, import_spdx_rdf,
)

document = import_cyclonedx_json(bom_dict)   # também aceita str/bytes/bytearray
component = document.components[0]
```

Os cinco adaptadores devolvem `SbomDocument(format, version, name,
components, extra)`:

| Campo | Significado |
| --- | --- |
| `format` | `"CycloneDX"` ou `"SPDX"` |
| `version` | `specVersion` (ex.: `1.5`) ou `spdxVersion` (ex.: `SPDX-2.3`) |
| `name` | nome do SBOM; em CycloneDX, o nome de `metadata.component` quando existe |
| `components` | tupla de `Component`, na ordem em que aparecem no documento |
| `extra` | campos de nível de documento que não couberam nos campos acima |

`Component(name, version, purl, hashes, licenses, supplier, extra)` tem:

- `hashes`: tupla ordenada de pares `(algoritmo, valor)`; o algoritmo é
  canônico (`SHA-256`, `SHA-1`, `MD5`, `SHA3-256`, `BLAKE2b-256`, ...) e o
  valor é minúsculo. `SHA256` (SPDX) e `checksumAlgorithm_sha256` (RDF) viram
  `SHA-256`.
- `licenses`: tupla de IDs/expressões SPDX sem duplicatas, na ordem de
  aparição; `NOASSERTION`, `NONE` e vazios são descartados — ausência de
  licença declarada não é uma licença.
- `supplier`: nome do fornecedor; `Organization: Acme`, `Person: Ana` e
  `Tool: x` viram `Acme`, `Ana` e `x`; `NOASSERTION` vira `""`. Quando o
  fornecedor é `NOASSERTION`/ausente nos adaptadores SPDX, o `originator`
  declarado é usado como fornecedor; caso contrário ele é preservado em
  `extra`.
- `extra`: todo campo que não virou um dos campos acima, copiado (não é
  referência ao objeto de entrada). Inclui campos conhecidos não
  representados (`type`, `bom-ref`, `downloadLocation`, `publisher`,
  `originator`, `annotations`, `relationships`, ...) e campos desconhecidos.

`SbomDocument` e `Component` também aceitam leitura por chave
(`document["components"]`, `component["name"]`) e têm `as_dict()` para
serialização. Aliases: `bomFormat`/`specVersion`/`spdxVersion`/`documentName`.

### Componentes especiais

- CycloneDX `metadata.component` entra como primeiro componente, marcado em
  `extra["bom_location"] = "metadata.component"`.
- Componentes aninhados (`components` dentro de `component`) são achatados na
  ordem; o filho recebe `extra["parent_bom_ref"]` com o `bom-ref` do pai.

## Validação declarada

Os erros são `garbage_intel.errors.ValidationError` (subclasse de `ValueError`,
aliás `SbomError` no módulo). A validação é feita antes da normalização e não
usa bibliotecas de terceiros.

| Adaptador | Esquema | Versões aceitas | Obrigatórios |
| --- | --- | --- | --- |
| CycloneDX JSON | `CYCLONEDX_JSON_SCHEMA` | `1.4`, `1.5`, `1.6`, `1.7` | `bomFormat == "CycloneDX"`, `specVersion`, `version >= 1`; cada componente exige `name` |
| CycloneDX XML | `CYCLONEDX_XML_SCHEMA` | namespace `http://cyclonedx.org/schema/bom/<versão>` (ou atributo `specVersion`) | raiz `bom`, atributo `version`, `<name>` em cada componente |
| SPDX JSON | `SPDX_JSON_SCHEMA` | `SPDX-2.2`, `SPDX-2.3` | `spdxVersion`, `dataLicense`, `SPDXID`, `name`, `documentNamespace`, `creationInfo` (com `created` e `creators`); cada pacote exige `name` e `SPDXID` |
| SPDX tag-value | `SPDX_TAG_VALUE_SCHEMA` | `SPDX-2.2`, `SPDX-2.3` | `SPDXVersion`, `DataLicense`, `SPDXID`, `DocumentName`; cada pacote exige `PackageName` e `SPDXID` |
| SPDX RDF | `SPDX_RDF_SCHEMA` | `SPDX-2.2`, `SPDX-2.3` | raiz `RDF` no namespace RDF, `specVersion`, nome do documento; cada pacote exige `name` e `SPDXID` |

`CYCLONEDX_JSON_SCHEMA` e `SPDX_JSON_SCHEMA` usam um subconjunto de JSON
Schema implementado localmente (`type`, `required`, `properties`, `items`,
`enum`, `minLength`, `minimum`). Campos extras são aceitos — nunca são
rejeitados por não estarem no esquema, justamente para serem preservados.
Tipos inesperados, JSON inválido, XML malformado, namespace errado e versão
não suportada geram `ValidationError`.

## Formatos XML e tag-value

Elementos XML/RDF que não viraram campos do modelo são convertidos em
estruturas simples, com convenções explícitas:

| Convenção | Uso |
| --- | --- |
| `#text` | texto do elemento quando há também atributos ou filhos |
| `@attrs` | atributos do elemento |
| `@resource` | `rdf:resource` em SPDX RDF |
| prefixos `rdf:` e `spdx:` | atributos com namespace conhecido |
| nome do elemento (sem namespace) | chave dos filhos; filhos repetidos viram lista |

Exemplo: `<customThing flag="yes"><inner>a</inner><inner>b</inner></customThing>`
vira `{"@attrs": {"flag": "yes"}, "inner": ["a", "b"]}` em `extra`.
Atributos de namespace CycloneDX (como `bom-ref`) também ficam em `@attrs`.

Em tag-value, linhas `Chave: valor` são agrupadas por pacote; o início de um
`PackageName:` fecha o pacote anterior. Campos repetidos viram listas, linhas
`<text>` são acumuladas em `extra["_text"]` e comentários `#####` são
ignorados. `PackageChecksum: SHA256: <hex>` e
`ExternalRef: PACKAGE-MANAGER purl <purl>` são interpretados; SPDXID de
pacote é o `SPDXID:` que vem depois do `PackageName:`.

Em SPDX RDF, pacotes são encontrados por tag `Package` ou por
`rdf:type` com valor `...#Package`, inclusive quando o nó está fora do
`describesPackage`. Checksums, licenças (`rdf:resource` terminado em
`/licenses/<id>`), fornecedor (`Agent` com `name`), `SPDXID` (via `spdxId`
ou `rdf:about`) e `externalRef` são lidos dos elementos filhos.

## Independência dos adaptadores

Cada função pública tem seu próprio caminho de leitura:

- `import_cyclonedx_json` usa `json` + o validador de esquema local.
- `import_cyclonedx_xml` usa `xml.etree.ElementTree` + a versão do namespace.
- `import_spdx_json`, `import_spdx_tag_value` e `import_spdx_rdf` leem,
  respectivamente, JSON, linhas de texto e RDF/XML. O único código compartilhado
  entre eles é a normalização final de um mapa de campos SPDX; nenhum adaptador
  chama outro e nenhum converte o formato alheio.

Os testes em `tests/test_sbom.py` confirmam isso ao trocar `json.loads` e
`ET.fromstring` por funções que falham de propósito: os adaptadores alheios
continuam funcionando. Também verificam que nenhuma conexão de rede é aberta.

## Explicação do documento

`explain_document(document) -> dict` resume um `SbomDocument` já importado, sem
resolver, baixar ou executar nada. Devolve:

```python
{
  "summary": str,
  "lines": [str, ...],
  "facts": {
    "format", "version", "name",
    "components", "unique_purls", "duplicate_purls",
    "missing_version", "missing_supplier", "missing_license",
    "licenses",              # {id SPDX: quantidade}, ordenado
    "relationships",         # total
    "relationship_types",    # {tipo: quantidade}, ordenado
  },
  "reason_codes": [str, ...],  # ordenado
}
```

Relações contadas: SPDX JSON (`relationships[].relationshipType`), SPDX
tag-value (`Relationship: A TIPO B`) e CycloneDX (`dependencies[].dependsOn`,
contado como `DEPENDS_ON`). Formas desconhecidas em `extra` são ignoradas.
Códigos: `no_components`/`single_component`/`multiple_components`,
`duplicate_purls`, `missing_versions`, `missing_suppliers`, `missing_licenses`,
`multiple_licenses`, `relationships_present`/`no_relationships`. Um objeto que
não seja `SbomDocument` levanta `ValidationError`.

## Testes

```sh
python3 -m unittest tests.test_sbom -v
```

São 21 testes sintéticos: validação, normalização, campos desconhecidos,
preservação por cópia, independência dos adaptadores, equivalência do mesmo
componente representado nos cinco formatos e a explicação de pacotes/relações.
