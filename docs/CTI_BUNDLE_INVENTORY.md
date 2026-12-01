# Inventário, classificação e índice de objetos CTI (ETAPA 004/T003)

Módulo: `garbage_intel/cti_bundle_inventory.py`. Fecha os verbos *inventariar*,
*classificar* e *indexar* sobre objetos CTI já trazidos para o modelo
compartilhado (`cti_bundle_model.py`) pelos readers de
`cti_bundle_reader.py`. Somente biblioteca padrão: **sem SQL, sem import de
`db.py`, sem mudança de esquema**, sem rede, sem subprocesso, sem `eval`/`exec`
e sem escrita de dados de entrada. A entrada do chamador nunca é alterada.

Testes: `python3 -m unittest tests.test_cti_bundle_inventory -v` (53 testes).

## Contrato consumido

O módulo se liga a `cti_bundle_model` quando ele está em disco e usa
equivalentes locais mínimos enquanto o módulo compartilhado ainda não chega,
como em `docs/SERIES_CATALOG.md`. São reexportados `ValidationError`,
`CtiLimitError`, `canonical`, `stable_id`, `MAX_OBJECTS` (20000), `MAX_BYTES`
(10485760) e `MAX_NESTING` (32). `cti_bundle_reader` é opcional: quando
presente, seus readers são usados como adaptador de documentos STIX/MISP/OpenCTI
brutos e sua proveniência por campo é preservada.

Entrada aceita por todos os verbos: `CtiBundle`, mapeamento com as quatro chaves
do modelo, JSON em texto/`bytes`/`memoryview`, caminho de arquivo somente leitura
(por `coerce_bundle`), resultado de reader (`BundleReadResult`) ou um relatório
já produzido por este módulo. Tipos de argumento inválidos levantam
`TypeError`/`ValidationError`; entradas acima dos limites levantam
`CtiLimitError`.

## `inventory_cti(source)`

Devolve um `CtiInventory`: um `dict` serializável com acesso por atributo,
`as_dict()` e `to_result()` (para o `Result` compartilhado).

```python
from garbage_intel.cti_bundle_inventory import inventory_cti

report = inventory_cti(bundle)          # bundle: CtiBundle, dict, JSON, bytes ou caminho
report["catalog"]                       # entradas deduplicadas, ordenadas por object_id
report["by_id"] / report["by_type"]     # índices derivados
report["duplicates"]                    # contagem de ocorrências por objeto
report["catalog"][0]["field_provenance"]  # proveniência de cada campo
report.totals["objects_out"]            # contagens determinísticas
```

### Como a entrada é projetada

1. **Coerção.** `coerce_bundle` (ou o adaptador de reader) devolve uma cópia
   delimitada. Objeto não-mapeável vira issue `INVALID_OBJECT`; objetos de
   pessoa (`person`, `user-account`, `identity` com `identity_class=individual`)
   são excluídos com nota `PERSON_OBJECT_SKIPPED`.
2. **Allowlist.** Somente campos não-pessoais conhecidos de STIX/MISP/OpenCTI
   (mais campos customizados `x_*` sem marcador de pessoa) são lidos. O filtro
   é aplicado em **todos os níveis**: um contêiner permitido como `extensions`
   ou `external_references` não é porta de entrada para `username`/`email`.
   Aliases com separadores ou `camelCase` (`e-mail`, `e_mail`, `user_name`,
   `firstName`, `lastName`, `birth_date`, `contact_info`, `surname`) também são
   reconhecidos por comparação compacta e por tokens. `created_by_ref` é uma
   referência CTI, não um campo de pessoa, e é mantido. Chaves de pessoa em
   proveniência declarada por campo são igualmente descartadas.
3. **Proveniência por campo.** Rótulos declarados (`source`, `origin`,
   `provenance`, coleção, rótulo do bundle) e definições por campo vindas do
   reader são anexados a **cada campo** da projeção. Nada é inferido do valor:
   sem declaração, o rótulo é `undeclared`. JSON paths com posição
   (`$.objects[3].type`) são normalizados para `$.objects[*].type`, para que a
   ordem de entrada não mude o catálogo.
4. **Deduplicação.** A chave é o `id` declarado (inclui `standard_id`, `uuid` e
   `x_opencti_id`); quando não há id, é o SHA-256 dos campos permitidos sem
   campos de identidade. O representante de cada grupo é escolhido por chave
   determinística — nunca pela posição na entrada — e nenhum objeto é
   descartado: `occurrences` registra quantas entradas foram fundidas.
   O mesmo conteúdo sob ids diferentes gera `CONTENT_DUPLICATE_IDS`; o mesmo id
   com conteúdos diferentes gera `ID_CONFLICT`. Se um id declarado colidir com
   o digest de conteúdo de um objeto sem id, o segundo grupo recebe um sufixo
   determinístico derivado da chave do grupo (`OBJECT_ID_COLLISION`), para que
   `by_id` não perca entradas e consultas não devolvam duplicatas.
5. **Identidade.** `stable_id` usa o primitivo do contrato sobre o objeto
   original; `digest` é o SHA-256 canônico dos campos permitidos, e
   `content_digest` ignora campos de identidade. Todas as listas emitidas são
   ordenadas e conjuntos são ordenados pela forma canônica antes do hash, de
   modo que `PYTHONHASHSEED` não altera o resultado.

Cada entrada de `catalog` contém `entry_id`, `object_id`, `declared_id`,
`declared_type`, `stable_id`, `digest`, `content_digest`, `fields`,
`provenance`, `field_provenance`, `collections`, `stable_ids`, `digests`,
`occurrences`, `reason_codes` e `identity`.

## `classify_cti(source)`

Devolve um `CtiReport` com `classification` (e os apelidos `classes`, `value`),
`by_family`, `by_type`, `by_id`, `reason_codes` (contagens) e `totals`.

```python
from garbage_intel.cti_bundle_inventory import classify_cti

report = classify_cti(bundle)
rows = report["classification"]
# [{"object_id": ..., "family": "stix", "object_type": "indicator",
#   "reason_codes": ["STIX_SDO_TYPE", "STIX_TYPE_DECLARED", ...], ...}]
```

A decisão é determinística e usa **apenas nomes de campos e tipos declarados**;
não lê valores para adivinhar significado, não faz atribuição de autoria e não
afirma intenção. Toda entrada leva `CLASSIFICATION_NOT_ATTRIBUTION`.

Precedência (primeira que casa):

| Ordem | Família | Gatilho | Código principal |
| --- | --- | --- | --- |
| 1 | `opencti` | `type` normalizado `opencti-*` | `OPENCTI_NORMALISED_TYPE` |
| 2 | `misp` | `type` normalizado `misp-*` | `MISP_NORMALISED_TYPE` |
| 3 | `opencti` | campos `x_opencti_*` ou `standard_id` | `OPENCTI_EXTENSION_DECLARED` |
| 4 | `misp` | `Event`/`Tag`/`Galaxy`/`Object` ou `attribute_type` | `MISP_EVENT_STRUCTURE`, `MISP_TAG_STRUCTURE`, ... |
| 5 | `misp` | tipo de atributo MISP (`ip-dst`, `sha256`, ...) | `MISP_ATTRIBUTE_TYPE` |
| 6 | `stix` | `type` STIX declarado | `STIX_TYPE_DECLARED` |
| 7 | `unknown` | sem tipo; rótulo de fonte pode dar família fraca | `TYPE_MISSING`, `UNRECOGNISED_TYPE`, `SOURCE_LABEL_DECLARED` |

Códigos complementares descrevem a evidência: `STIX_SDO_TYPE`, `STIX_SCO_TYPE`,
`STIX_SRO_TYPE`, `STIX_MARKING_TYPE`, `STIX_BUNDLE_TYPE`,
`STIX_OBSERVED_DATA_TYPE`, `STIX_CUSTOM_TYPE`, `STIX_REFERENCE_FIELDS`,
`STIX_PATTERN_FIELD`, `STIX_EXTERNAL_REF`, `OPENCTI_ENTITY_TYPE`,
`MISP_ATTRIBUTE_FIELDS` etc. O vocabulário completo está em `REASON_CODES`.

## `index_cti(source)` e `query_cti_index(index, **critérios)`

`index_cti` devolve um `IndexResult` derivado do `Result` compartilhado. Seu
`value` é um documento JSON puro, com `schema = "cti-index/v1"`:

```python
from garbage_intel.cti_bundle_inventory import index_cti, query_cti_index

index = index_cti(bundle)
document = index.value                  # serializável com json.dumps
hits = query_cti_index(index, family="stix", field="value", value="example.test")
```

O documento traz `objects` (ordenados), `by_id`, `by_type`, `by_object_type`,
`by_family`, `by_source` e `by_field` — índices derivados, sem tabelas e sem
SQL. `digest` é o SHA-256 do documento sem o próprio `digest`; dois bundles
logicamente iguais, em ordens diferentes, produzem os mesmos bytes canônicos
(`canonical_index_bytes`). Nenhum id é advinhado a partir de pessoas.

Critérios de `query_cti_index`: `object_id`, `stable_id`, `type`, `family`,
`source`, `field`, `value`, `reason_code` e `limit` (padrão 50, máximo 1000).
Cada critério aceita uma string ou uma lista para OR. `field`/`value` filtram
campos não-pessoais declarados **em conjunto**: quando ambos são informados, o
valor é comparado somente nos campos nomeados, não em qualquer campo do objeto;
o valor é comparado tanto em forma textual como canônica. Campo de consulta
desconhecido ou `limit` inválido levanta
`ValidationError` (`UNKNOWN_QUERY_FIELD`, `INVALID_QUERY_VALUE`). Sem resultados,
a nota `QUERY_NO_MATCH` é emitida; quando `limit` corta a lista,
`QUERY_TRUNCATED` registra o total.

O documento é um sidecar derivado: perdê-lo nunca perde a origem. A persistência
é explícita e opcional — `write_cti_index(index, path, directory)` e
`read_cti_index(path, directory)` exigem um diretório fornecido pelo analista,
recusam `..` que saia dele (`PATH_ESCAPE`), recusam links simbólicos e o próprio
diretório como arquivo (`INVALID_FILE_TYPE`) e usam escrita atômica. A gravação
canoniza o documento antes de serializar, para que conjuntos e outros valores
não-JSON não dependam de `PYTHONHASHSEED`. Reindexar um documento (ou um
relatório de inventário/classificação) produz o mesmo `digest`.

## Limites e segurança

Os limites vêm do contrato: `MAX_OBJECTS = 20000` (objetos + coleções),
`MAX_BYTES = 10485760` (documento de índice, fonte JSON e arquivo de índice) e
`MAX_NESTING = 32` (projeção e canonicalização). Limites adicionais são
aplicados à saída: no máximo 200 itens por lista de evidência, 64 rótulos de
proveniência e 64 valores indexados por campo (`FIELD_INDEX_TRUNCATED`), 512
caracteres por valor indexado.

Códigos de issue/nota emitidos por este módulo (todos declarados em
`REASON_CODES`): `INVALID_OBJECT`, `PERSON_OBJECT_SKIPPED`,
`DUPLICATE_OBJECT_ID`, `DUPLICATE_CONTENT`, `ID_CONFLICT`,
`CONTENT_DUPLICATE_IDS`, `EMPTY_SOURCE`, `NO_PEOPLE_FIELDS`,
`DEDUPLICATED_BY_ID`, `PROVENANCE_BY_FIELD`, `CLASSIFICATION_NOT_ATTRIBUTION`,
`FIELD_INDEX_TRUNCATED`, `QUERY_TRUNCATED`, `QUERY_NO_MATCH`,
`INDEX_SCHEMA_INVALID`, `INDEX_TOO_LARGE`, `UNKNOWN_QUERY_FIELD`,
`INVALID_QUERY_VALUE`, `INPUT_TRUNCATED`, `OBJECT_ID_COLLISION`, `PATH_ESCAPE`,
`INVALID_FILE_TYPE`, `UNREADABLE_FILE`, `INVALID_JSON`, `INVALID_SOURCE`,
`NOT_OBJECT` e `UNKNOWN_FIELD`. Issues de readers são preservadas com os códigos
próprios deles.

Este módulo não compara bundles, não verifica assinaturas, não atribui autoria,
 não afirma monitoramento em tempo real e não toca a API ou a UI — esses pacotes
são posteriores.
