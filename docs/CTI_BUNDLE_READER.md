# Leitores de bundles CTI — STIX, MISP e OpenCTI (ETAPA 004 / T002)

Módulo: `garbage_intel/cti_bundle_reader.py`. Transforma exportações **fornecidas
pelo operador** em bundles do modelo compartilhado
(`garbage_intel/cti_bundle_model.CtiBundle`), preservando **proveniência por
campo**: cada campo normalizado aponta para o local exato do documento de origem.

Somente biblioteca padrão: sem rede, sem PyMISP, sem subprocesso, sem SQL, sem
escrita em disco e sem execução de dados fornecidos pelo chamador. A cópia da
entrada usa apenas iteração de contêineres e construção de escalares — ganchos
`__deepcopy__` fornecidos pelo chamador nunca são executados. Um caminho de
arquivo é aberto apenas para leitura com `O_NOFOLLOW`, e o descritor é
reverificado (tipo regular e tamanho) para que uma troca por *symlink* entre a
validação e a abertura não leia fora da árvore. A entrada nunca é alterada.

Testes: `python3 -m unittest tests.test_cti_bundle_reader -v`.

## API

```python
from garbage_intel.cti_bundle_reader import (
    read_stix_bundle, read_misp_export, read_opencti_export,
    read_bundle, detect_format,
)

result = read_stix_bundle(bundle)        # dict, JSON, bytes ou caminho somente-leitura
result = read_misp_export(event)         # exportação JSON de evento MISP
result = read_opencti_export(export)     # GraphQL nativo ou bundle STIX do OpenCTI
result = read_bundle(source)             # detecta o formato automaticamente
```

`read_stix`, `read_misp` e `read_opencti` são apelidos dos três verbos
principais. `detect_format(source)` devolve `"stix"`, `"misp"` ou `"opencti"`
sem normalizar o documento.

O valor devolvido é um `BundleReadResult`, **subclasse de `CtiBundle`**: o
chamador pode usar `result.objects`, `result.collections` e
`result.declared_digests` diretamente, ou `result.bundle` para obter a mesma
visão embrulhada. Além dos quatro campos do modelo, o resultado expõe:

| Atributo | Conteúdo |
| --- | --- |
| `provenance` | `dict[caminho_do_registro, dict[campo_normalizado, caminho_JSON]]` |
| `issues` | mensagens `CODIGO: detalhe` de dados malformados |
| `notes` | mensagens `CODIGO: detalhe` que não invalidaram a leitura |
| `totals` | contagens, bytes, sinalizador `truncated`, formato e uso do contrato |
| `valid` | `False` quando existe ao menos uma issue |
| `format` | `stix`, `misp` ou `opencti` (determinado ou declarado) |
| `source_label` | rótulo curto da origem (nome de arquivo, `memory`, `json-text`, …) |
| `reason_codes` | códigos de issues e notas, ordenados |
| `as_dict()` | cópia JSON fresca, desanexada da entrada e determinística |

`result["issues"]`, `result.get("bundle")` e `key in result` também funcionam.

## Formatos de entrada aceitos

| Entrada | Interpretação |
| --- | --- |
| `CtiBundle` | seus quatro campos são recopiados |
| `Mapping` | documento já analisado; copiado em profundidade |
| `list` / `tuple` | tratado como `{"objects": [...]}` |
| `str` | JSON em texto **ou** caminho de arquivo existente |
| `bytes` / `bytearray` / `memoryview` | JSON em bytes |
| `os.PathLike` | arquivo JSON regular, lido com `open(..., "rb")` |

JSON inválido ou UTF-8 inválido não levanta exceção: gera a issue
`JSON_INVALID` e um bundle vazio, porque se trata de dado malformado, não de
argumento inválido. Tipos de argumento não suportados levantam `TypeError`;
caminhos inseguros levantam `ValidationError` do modelo compartilhado.

## Proveniência por campo

Os caminhos são semelhantes a JSONPath e usam apenas a estrutura **declarada**
pelo operador:

```
STIX    $.objects[2].pattern
MISP    $.Event.Attribute[0].value
OpenCTI $.data.entities.edges[0].node.standard_id
```

* O mapa é indexado pela posição do registro normalizado (`objects[0]`,
  `events[0].attributes[2]`, `entities[1]`, `collections.<nome>[0]`), não por
  `stable_id`, para que registros duplicados continuem distinguíveis.
* Campo sintético — por exemplo `type = "misp-attribute"` — aponta para o nó
  de origem do qual foi derivado; nunca aponta para um "valor" inventado.
* Referências herdadas do pai (`event_uuid`, `object_uuid`) apontam para o
  campo do pai de onde vieram (por exemplo `$.Event.uuid`).
* Digests declarados ficam em `provenance["declared_digests"][<nome>]`.
* Proveniência nunca é inferida a partir do conteúdo. Se nada foi declarado, o
  mapa fica vazio.

## Normalização

### STIX 2.1

* Espera `{"type": "bundle", "spec_version": "2.1", "objects": [...]}`;
  uma lista de objetos também é aceita. TAXII collection dumps com `objects`
  seguem o mesmo caminho.
* Cada objeto é projetado sobre uma allowlist (`type`, `id`, `spec_version`,
  `created`, `modified`, `created_by_ref`, `revoked`, `object_marking_refs`,
  `labels`, `confidence`, `pattern`, `pattern_type`, `indicator_types`,
  `source_ref`, `target_ref`, `relationship_type`, campos `x_*` declarados,
  etc.). Chaves fora da allowlist são ignoradas — nunca adivinhadas.
* Tipos STIX conhecidos passam sem nota; `x-*` gera `CUSTOM_STIX_TYPE` e tipos
  desconhecidos geram `UNKNOWN_STIX_TYPE`. Em ambos os casos o objeto é mantido.
* Relacionamentos têm `source_ref`/`target_ref` verificados:
  `RELATIONSHIP_REF_MISSING` para referência ausente,
  `RELATIONSHIP_TARGET_UNRESOLVED` para referência não declarada e
  `RELATIONSHIP_CYCLE_DETECTED` para ciclos. Nenhuma identidade é inventada
  para um alvo ausente.
* `collections` declaradas são normalizadas, agrupadas por nome e também
  incluídas em `objects` (cada objeto é contado uma única vez no limite).

### MISP

* Aceita `{"Event": {...}}`, `{"events": [{"Event": {...}}, ...]}` e listas de
  eventos. PyMISP não é necessário: os eventos são JSON com uma allowlist de
  campos.
* Emite registros `misp-event`, `misp-attribute`, `misp-object` e `misp-tag`.
  O tipo MISP declarado (`domain`, `ip-src`, `filename`, …) é preservado em
  `attribute_type` para não sobrescrever o tipo normalizado do registro.
* `event_uuid` e `object_uuid` ligam atributos ao pai **sem inferência**.
* Atributos ou tags malformados viram `ATTRIBUTE_INVALID`, `TAG_INVALID` ou
  `OBJECT_RECORD_INVALID`; o restante do evento continua disponível.

### OpenCTI

* Exportações nativas com `data.<nome>.edges[].node` (GraphQL),
  `data.<nome>.nodes[]`, listas de entidades ou uma entidade isolada são
  normalizadas para `entity_type` + `standard_id`/`x_opencti_id`/`id`.
* Entidades ficam agrupadas em `collections` pelo próprio `entity_type`, com
  proveniência apontando para o nó GraphQL de origem. Um contêiner que declara
  `entity_type` diretamente também é lido como entidade, mesmo quando outro
  contêiner do mesmo `data` já forneceu nós via `edges`/`nodes`.
* Um bundle STIX produzido pelo OpenCTI é lido pelo normalizador STIX e gera a
  nota `OPENCTI_STIX_BUNDLE` — nenhum campo é reescrito.

## Limites e falha fechada

| Constante | Valor | Comportamento |
| --- | --- | --- |
| `MAX_BYTES` | 10 485 760 | `CtiLimitError(kind="bytes")` antes de decodiar ou ler o arquivo |
| `MAX_OBJECTS` | 20 000 | `CtiLimitError(kind="objects")` |
| `MAX_NESTING` | 32 | `CtiLimitError(kind="nesting")` via percurso iterativo |
| `MAX_FIELD_TEXT` | 100 000 | texto longo é cortado com `FIELD_TEXT_CLIPPED` |
| `MAX_LIST_ITEMS` | 1 000 | listas longas são cortadas com a mesma nota |
| `MAX_MESSAGES` | 500 | issues/notas são limitadas com `REPORT_TRUNCATED` |
| `MAX_PATH_TEXT` | 512 | caminhos de proveniência são cortados ao fim |

`_depth` e `_estimated_bytes` também percorrem `set`/`frozenset`, para que um
valor aninhado nesses contêineres não escape dos limites de profundidade e
tamanho. Números não finitos (`NaN`, `inf`) em campos `number` ou `text` geram
`FIELD_TYPE_INVALID` em vez de serem convertidos em texto.

As três constantes compartilhadas são importadas de `cti_bundle_model` quando
ele está presente; antes da integração, os valores do contrato são usados como
fallback local. Erros de limite usam a assinatura do modelo
(`kind, value, limit, detail`) com um adaptador para a forma de mensagem única.

## Pessoas e contas

Nenhum campo de pessoa, usuário ou conta (`creator`, `author`, `username`,
`user_id`, `email`, `first_name`, `owner`, `password`, …) é lido ou copiado,
inclusive dentro de valores aninhados (por exemplo `extensions` e
`external_references`). Antes de comparar, a chave é normalizada: compactação
Unicode (NFKC), remoção de espaços, separadores e caracteres invisíveis
(zero-width), divisão de camelCase e minúsculas. Assim ` author `,
`auth\u200bor`, `firstName`, ` user name `, `owner` e `e-mail` são todos
reconhecidos como aliases de pessoa em qualquer profundidade. Referências de
objetos CTI (`created_by_ref`, `x_opencti_created_by_ref`) e observáveis
(`user-account`, `email-addr`, `email-message`) são mantidos: não nomeiam
pessoas. Quando campos de pessoa existem na entrada, o leitor registra
`PERSON_FIELD_DROPPED` com os nomes declarados, sem copiar os valores.
Identidades STIX com `identity_class = "individual"` têm o `name` suprimido.
Correlação usa somente referências entre objetos CTI declarados.

## Integração

O módulo depende apenas de `cti_bundle_model` e da biblioteca padrão. Outros
verbos CTI (inventário, comparação, integridade, relatórios e API) podem
receber o resultado diretamente, pois ele já é um `CtiBundle`; a proveniência
adicional continua disponível em `result.provenance` e no `as_dict()`.

Durante a integração em estágios, se `cti_bundle_model` ainda não estiver em
disco, as importações usam implementações locais equivalentes ao contrato
documentado, e a verificação com o modelo real fica pendente até que ele
exista. Com o modelo presente, `result.totals["contract_model"]` é `True`.
