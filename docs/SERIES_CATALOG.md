# Inventário e catálogo de séries temporais (ETAPA 003 / T002)

Módulo: `garbage_intel/series_catalog.py`. Fecha a capacidade *inventariar*
séries temporais sobre eventos já carregados em memória pelo analista. Somente
biblioteca padrão: sem rede, sem subprocesso, sem SQL, sem `db.py`, sem escrita
em disco e sem execução de bytes fornecidos. A entrada nunca é alterada.

Testes: `python3 -m unittest tests.test_series_catalog -v`.

## Escopo de leitura

O módulo lê **apenas** uma lista allowlist de campos não-pessoais:

| Uso | Campos lidos |
| --- | --- |
| hora | `timestamp`, `@timestamp`, `time`, `datetime`, `date`, `ts` (e variantes de caixa) |
| identificador nativo do evento | `event_id`, `native_id`, `record_id`, `id`, `guid`, `uuid` |
| proveniência declarada | `system`, `source`, `source_name`, `channel`, `provider`, `parser`, `origin`, `data_type`, `provenance` |
| assinatura do evento | `kind`, `type`, `category`, `event_type`, `data_type`, `source`, `channel`, `parser` |
| conteúdo bruto | `raw`, `raw_content`, `message`, `data`, `body`, `payload`, `content`, `text`, `value` |

Nenhum campo de pessoa, usuário, conta ou e-mail é lido, inferido ou copiado
para a saída. Quando `provenance` é um mapeamento aninhado, apenas as chaves da
mesma allowlist de proveniência são lidas; chaves arbitrárias dentro desse
mapeamento são ignoradas, não copiadas. Proveniência nunca é adivinhada a partir
do conteúdo: se nada foi declarado, o mapa de proveniência fica vazio e o
`provenance_id` é `unknown`.

## API

```python
from garbage_intel.series_catalog import inventory_series

report = inventory_series(events)          # events: lista, {"events": ...}, texto JSON ou bytes

report.valid                               # False quando há issues
report.totals["series"]                    # contagens determinísticas
report["series"]                           # entradas datadas (séries)
report["undated"]                          # entradas sem data, nunca fundidas
report["catalog"]                          # entradas datadas + não datadas, ordenadas
report["duplicates"]                       # por native id e por conteúdo bruto
report.as_dict()                           # cópia JSON determinística e desanexada
report.to_result()                         # converte para series_common.Result, se disponível
```

`inventory_series` devolve um `SeriesCatalog`: um `dict` serializável com
acesso por atributo e o mesmo vocabulário do `Result` compartilhado
(`valid`, `issues`, `notes`, `totals`, `as_dict()`). `catalog_series` é um
apelido para o mesmo verbo.

## Como a série é formada

1. **Coerção.** `series_common.coerce_events` (ou um equivalente local antes da
   integração) transforma a entrada em registros canônicos. Entradas
   malformadas são contadas em `totals.skipped`; tipos inválidos levantam
   `TypeError`/`ValidationError`.
2. **Projeção.** Cada evento vira uma projeção pequena e allowlist: hora
   normalizada para UTC, identificador nativo, assinatura, mapa de proveniência
   e SHA-256 do conteúdo bruto. Timestamps inválidos geram `TIMESTAMP_INVALID`
   e o evento é tratado como não datado.
3. **Agrupamento.** A chave do grupo é `(datado, provenance_id, signature)`.
   Isso mantém sistemas de proveniência em entradas separadas e impede que um
   evento sem data seja fundido com uma série datada.
4. **Deduplicação.** Primeiro por SHA-256 do conteúdo bruto, depois por
   identificador nativo. O representante de cada grupo é escolhido por uma
   chave determinística (`hora`, `id`, `hash do conteúdo`, `hash da projeção`),
   nunca pela posição na entrada. Nenhum evento é descartado: apenas a
   identidade da série usa representantes únicos.
5. **Identidade.** `series_id` é um SHA-256 sobre a projeção canônica ordenada
   dos representantes, incluindo proveniência, assinatura e os hashes de
   conteúdo. O campo `series_key` usa `series_common.series_key`/`series_id`
   quando o módulo compartilhado está disponível. Duas séries logicamente
   idênticas, em ordens de entrada diferentes, produzem o mesmo `series_id` e
   o mesmo JSON do catálogo (todas as listas emitidas são ordenadas e nenhum
   índice de origem é retido). Conjuntos em campos permitidos são ordenados
   pela forma canônica antes do hash, de modo que o `series_id` não depende do
   `PYTHONHASHSEED` do processo.

## Regras anti-fusão

* Eventos não datados aparecem somente em `undated`, com `series_id = None` e
  `dated = False`, e geram a nota `UNDATED_NOT_FUSED`. Eles nunca herdam hora
  de outro evento.
* Eventos de sistemas declarados diferentes permanecem em entradas distintas,
  com seus próprios mapas de proveniência, e geram `PROVENANCE_NOT_FUSED`.
* Duplicatas são **relatadas**, não resolvidas: `DUPLICATE_NATIVE_ID` e
  `DUPLICATE_RAW_CONTENT` viram issues; `NATIVE_ID_CONFLICT` sinaliza o mesmo
  id nativo com conteúdos diferentes. A seção `duplicates` traz os grupos com
  contagens, hashes, ids de entrada e ids de proveniência envolvidos.

## Estrutura de uma entrada

| Campo | Significado |
| --- | --- |
| `entry_id` | identificador estável da entrada (igual a `series_id` nas séries datadas) |
| `series_id` / `dated` / `kind` | identidade da série e distinção `series` vs `undated` |
| `provenance` / `provenance_id` | mapa declarado, ordenado, e seu hash estável |
| `signature` | tipo/categoria declarada, ou `unknown` |
| `event_count`, `native_ids`, `content_hashes`, `timestamps` | evidências da série (listas limitadas a 100 itens) |
| `first_timestamp`, `last_timestamp` | limites observados, ou `None` quando não datada |
| `series_key`, `identity`, `reason_codes` | chave do contrato, hash da entrada e códigos explicativos |

`totals` inclui `events`, `dated_events`, `undated_events`, `series`,
`undated_entries`, `catalog_entries`, `provenance_systems`,
`duplicate_native_id_groups`, `duplicate_raw_content_groups`,
`duplicate_events`, `skipped`, `issues`, `notes` e `truncated`.
`duplicate_events` conta eventos excedentes por agrupamento conexo de
duplicatas (mesmo id nativo **ou** mesmo conteúdo bruto): um trio idêntico
conta 2, não 4, mesmo aparecendo em dois grupos sobrepostos.

## Códigos, limites e segurança

Issues e notas são cadeias `CODIGO: detalhe`, no mesmo formato de
`series_common.issue()`; o código vem primeiro e pode ser lido com
`series_common.reason()`. Códigos estáveis: `TIMESTAMP_INVALID`, `DUPLICATE_NATIVE_ID`,
`NATIVE_ID_CONFLICT`, `DUPLICATE_RAW_CONTENT`, `UNDATED_NOT_FUSED`,
`PROVENANCE_NOT_FUSED`, `DEDUPLICATED_FOR_IDENTITY`, `NO_PEOPLE_FIELDS`,
`EVENTS_SKIPPED`, `INPUT_TRUNCATED`.

Limites compartilhados: `MAX_EVENTS = 20000`, `MAX_SERIES = 500`,
`MAX_TEXT = 100000`, `MAX_INDEX_BYTES = 10485760`. Entradas acima de
`MAX_EVENTS` são truncadas com `totals.truncated = True` — inclusive quando a
entrada é um envelope `{"events": ...}` contendo JSON Lines em texto, `bytes`
ou `memoryview`. Mais de `MAX_SERIES` entradas levantam `SeriesLimitError`.
Dados malformados viram issues; tipos de argumento inválidos levantam
`TypeError`. Este módulo não verifica integridade
nem assinaturas, não faz atribuição de autoria e não afirma monitoramento em
tempo real — apenas inventaria o que foi declarado pelo analista.

## Estado de integração

O módulo se liga ao contrato documentado quando `series_common.py` está em
disco e usa equivalentes locais mínimos enquanto o módulo compartilhado ainda
não chega, como em `docs/GIT_INTEGRITY.md`. A bateria de testes foi verificada
com o `series_common` real presente (`coerce_events`, `normalise_timestamp`,
`series_key`, `issue`, `Result`, `ValidationError` e `SeriesLimitError`) e
também é independente do caminho de fallback, não exigindo alterações quando um
dos dois está ativo. Quando este módulo foi escrito, `series_common.py` ainda
não estava em disco; a verificação com a implementação real foi concluída
assim que ela chegou. A ligação com API, UI e o fluxo ponta a ponta pertence a
pacotes posteriores e não é tocada aqui.
