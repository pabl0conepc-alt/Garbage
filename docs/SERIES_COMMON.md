# Primitivas compartilhadas de séries temporais (ETAPA 003/T001)

Módulo: `garbage_intel/series_common.py`. É a base importada por todos os
módulos `series_*`. Somente biblioteca padrão: sem rede, sem subprocesso, sem
banco de dados, sem escrita em disco e sem execução de dados fornecidos pelo
analista. As entradas são sempre cópias: o chamador nunca é alterado.

Os registros descrevem observações com sua proveniência declarada. O módulo não
lê, cria nem infere campos de pessoas (autor, usuário, *username*, e-mail) e não
faz atribuição de autoria ou intenção.

## Formas de entrada

`coerce_events(source)` aceita exatamente:

1. uma `list`/`tuple` de mapeamentos;
2. um mapeamento com a chave `events` (uma sequência, um único evento ou texto
   JSON, incluindo `bytes`/`bytearray`/`memoryview`); chaves adicionais do
   envelope são ignoradas;
3. texto JSON (`str`) ou bytes (`bytes`/`bytearray`/`memoryview`) contendo um
   array, um envelope `{"events": ...}` ou JSON Lines (uma linha por evento).

Qualquer outro tipo de argumento (`int`, `None`, `set`, ...) gera `TypeError`.
Um mapeamento sem `events`, um `events` com tipo inesperado ou uma raiz JSON
não compatível geram `ValidationError`. Bytes/texto são decodificados como
UTF-8 com substituição de caracteres inválidos; nada é avaliado ou executado.

O retorno é sempre uma `list[dict]` nova: cada registro é copiado com
`copy.deepcopy`, tem as chaves ordenadas recursivamente, os campos de tempo
reconhecidos normalizados para ISO-8601 UTC e textos acima de `MAX_TEXT`
cortados. Entradas estruturalmente inválidas são ignoradas e contadas; use
`validate_events()` para ver os motivos.

```python
from garbage_intel.series_common import coerce_events, series_key

events = [
    {"timestamp": "2024-01-02T03:04:05Z", "value": 1},
    {"timestamp": "2024-01-02T04:04:05Z", "value": 2},
]
records = coerce_events(events)
# idêntico para {"events": events}, json.dumps(events) e json.dumps(events).encode()
ident = series_key(events)  # sha256 hex de 64 caracteres
```

## Tempo

`normalise_timestamp(value)` devolve uma string ISO-8601 UTC com microssegundos
e sufixo `Z` (por exemplo `2024-01-02T01:04:05.000000Z`). Aceita `str`, bytes,
número de época (segundos), `datetime` e `None`:

- `Z`, deslocamentos numéricos (`+02:30`) e horários ingênuos são convertidos
  para UTC; um valor ingênuo é tratado como UTC apenas para ordenação;
- fracões com mais de seis dígitos são truncadas de forma determinística;
- `None`, texto vazio/ em branco devolvem `""` (não declarado);
- texto não vazio que não pode ser interpretado gera `ValidationError` com o
  código `TIMESTAMP_INVALID`; um deslocamento extremo que estoura o intervalo
  UTC também gera `ValidationError` (nunca `OverflowError` cru); tipo não
  suportado gera `TypeError`.

Dentro de um registro, um campo de tempo inválido **não** descarta o evento: ele
fica com o valor original e é relatado como `TIMESTAMP_INVALID` por
`validate_events()`. Assim, o módulo de validação pode inspecionar a falha.
Floats não finitos (`NaN`/`Inf`) são convertidos para texto estável
(`"nan"`, `"inf"`, `"-inf"`) durante a coerção e relatados com
`NON_FINITE_FLOAT`, para que o registro continue canônico e `series_key` não
falhe; `canonical()` direto continua rejeitando esses valores com `ValueError`.

Campos de tempo reconhecidos: `timestamp`, `@timestamp`, `time`, `datetime`,
`date`, `ts`, `Timestamp`, `DateTime`, `Time` e `realtime`.

## Canonicidade e identidade estável

- `canonical(value)` gera JSON determinístico (`sort_keys=True`, separadores
  `,`/`:`, `ensure_ascii=True`), com chaves ordenadas recursivamente, bytes
  hex-codificados sob `__series_common_bytes__`, conjuntos ordenados pela forma
  canônica e `datetime` normalizado para UTC. Chaves de mapeamento fornecidas
  que começam com `__series_common` recebem um `_` extra, para que um chamador
  não consiga forjar a marcação interna dos bytes e colidir digests.
- `canonical_record(event)` devolve uma cópia delimitada de um evento.
- `canonical_events(events)` serializa os registros canônicos e ordena as
  formas resultantes: a identidade independe da ordem dos registros e da ordem
  das chaves de cada dicionário.
- `series_key(events)` / `series_id(events)` (e o alias `stable_id`) devolvem
  `sha256(canonical_events(events))` em hexadecimal minúsculo.
- `event_digest(event)` devolve o SHA-256 de um único registro canônico, útil
  para cadeias de integridade.

Tipos não suportados geram `TypeError`; ciclos e floats não finitos geram
`ValueError`; profundidade, texto ou forma canônica acima dos limites geram
`SeriesLimitError`.

## Limites

| Constante | Valor | Aplicação |
| --- | --- | --- |
| `MAX_EVENTS` | 20000 | quantidade máxima de eventos processados |
| `MAX_SERIES` | 500 | quantidade máxima de séries |
| `MAX_TEXT` | 100000 | tamanho máximo de um campo de texto |
| `MAX_INDEX_BYTES` | 10485760 | tamanho máximo de um índice persistido |

`MAX_FIELD_TEXT=240`, `MAX_EXPORT_ITEMS=2000`, `MAX_HISTORY=50` e
`MAX_DIFF=500` são tetos compartilhados para resumos, exportação e estado de
monitoramento. `bounds_check(events, series, text_bytes, index_bytes)` (ou seu
alias `check_limits`) reaplica os limites e lança `SeriesLimitError` com os
atributos `kind`, `value` e `limit` quando um teto é excedido.

Entradas com mais de `MAX_EVENTS` eventos são **truncadas**, não rejeitadas:
`totals["truncated"]` é `True`, `totals["truncated_events"]` registra quantas
entradas foram ignoradas e uma nota `TRUNCATED` explica o corte.

## Resultado e códigos de razão

`ValidationError` é a própria classe de `garbage_intel.errors` (reexportada,
sem subclasses locais). `SeriesLimitError` deriva de `PayloadTooLargeError`,
portanto também é um `ValueError` compatível com a API.

`Result` tem exatamente os campos `valid`, `issues`, `notes` e `totals`;
`as_dict()` devolve uma cópia JSON-amigável e independente.

`validate_events(source)` usa o mesmo caminho de coerção e devolve um
`Result`. Problemas de tipos de argumento continuam gerando `TypeError`/
`ValidationError`; dados malformados viram `issues` com códigos estáveis:

| Código | Significado |
| --- | --- |
| `EVENT_NOT_MAPPING` / `EVENT_INVALID` | entrada não é um mapeamento ou não pôde ser copiada |
| `EVENT_KEY_INVALID` | nome de campo não é texto |
| `LINE_INVALID` / `JSON_INVALID` | linha JSON inválida / nenhum JSON válido |
| `WRAPPER_INVALID` / `JSON_ROOT_INVALID` | envelope ou raiz JSON incompatível |
| `TIMESTAMP_INVALID` | tempo declarado não interpretável |
| `NON_FINITE_FLOAT` | float não finito substituído por texto estável |
| `TEXT_TRUNCATED` | texto excedeu `MAX_TEXT` e foi cortado |
| `TRUNCATED` | nota: eventos além de `MAX_EVENTS` foram ignorados |

`totals` contém `input_entries`, `events`, `skipped`, `truncated`,
`truncated_events`, `text_truncated`, `timestamp_invalid` e `source_bytes`.
`event_totals(source)` devolve apenas esse dicionário, também destacado.
`issue(code, detail)` monta cadeias estáveis `CODIGO: detalhe` e `reason(text)`
extrai o código sem depender de mensagens traduzidas.

## Verificação

```bash
python3 -m unittest tests.test_series_common -v
```
