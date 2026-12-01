# Exportação de séries temporais (ETAPA 003 / T008)

Módulo: `garbage_intel/series_export.py` (somente biblioteca padrão).

| Capacidade | Função |
| --- | --- |
| Serializar uma série em JSON, CSV ou Markdown | `exportar(dados, format="json", ...)`, `export_series`, `serialize`, `export` |
| Atalhos por formato | `to_json`, `to_csv`, `to_markdown` (`to_md`) |
| Serializar com metadados de resultado | `exportar_result(...)`, `export_result` |
| Validar nome de formato | `validate_format(nome)` |
| Regras de escaping reutilizáveis | `csv_cell`, `escape_markdown`, `canonical_cell` |

O módulo fecha o verbo *exportar* da área de anomalias/séries. Ele **não** abre
arquivos, não faz requisições de rede, não usa banco de dados, subprocesso,
agendador nem relógio, e não executa dados do chamador. As funções de
serialização retornam apenas `str` (ou `bytes` com `as_bytes=True`) — nunca um
arquivo, stream ou handle. `exportar_result` é o único ponto de entrada que
devolve um objeto de resultado; mesmo assim `result.content` continua sendo
apenas texto/bytes.

## Contrato compartilhado

Quando `garbage_intel.series_common` está presente, o módulo reusa
`ValidationError`, `SeriesLimitError`, `Result`, `coerce_events`,
`validate_events`, `series_id` e `canonical`. Na integração em estágios,
equivalentes locais mínimos mantêm o módulo testável de forma isolada; o
comportamento documentado não muda quando o contrato compartilhado chega.
Os limites `MAX_EXPORT_ITEMS` (linhas), `MAX_FIELD_TEXT` (células) e
`MAX_TEXT` são lidos do contrato quando disponíveis.

`series_id` e `provenance` acompanham sempre a exportação. Se o chamador não
informa um `series_id`, ele é derivado dos registros canônicos com SHA-256
(`series_common.series_id`). A proveniência declarada é copiada como dado e
nunca é inferida a partir do conteúdo.

## Formatos

- `json` — objeto com `format`, `format_version`, `series_id`, `provenance`,
  `columns`, `records`, `totals` e `truncated`. Chaves ordenadas,
  `ensure_ascii=False`, indentação estável. Reexportar a própria saída gera
  bytes idênticos, preservando `series_id` e proveniência.
- `csv` — cabeçalho mais uma linha por registro. `csv.writer` cuida de aspas
  em vírgulas e quebras de linha; células que começam com `=`, `+`, `-`, `@`,
  TAB ou CR (mesmo após qualquer espaço Unicode, como NBSP) recebem um `'`
  para impedir fórmula em planilha. Colunas `series_id` e `provenance` são
  incluídas.
- `markdown` — tabela escapada. Texto de registro tem `\`, `|`, `` ` ``, `*`,
  `_`, `<`, `>`, `[` e `]` escapados; quebras de linha viram `<br>`. Nomes de
  coluna também são escapados (com a mesma regra, exceto `_`, preservado para
  que `series_id` continue legível). `md` é aceito como apelido de `markdown`.

Qualquer outro nome de formato levanta `ValidationError`.

## Limites e truncamento

| Parâmetro | Padrão | Efeito |
| --- | --- | --- |
| `max_records` | `MAX_EXPORT_ITEMS` (2000) | corta linhas além do limite |
| `max_columns` | 64 | limita colunas derivadas dos registros |
| `max_bytes` | 4 MiB | reduz linhas até a saída caber |
| `max_text` | `MAX_TEXT` (100000) | limita o texto de cada célula |

Ao atingir qualquer limite, a exportação marca `truncated=True`: no JSON isso
aparece no objeto (`truncated` e `totals.truncated`); em CSV/Markdown uma nota
`TRUNCATED` é acrescentada. O limite de texto também vale para JSON (o texto
da célula recebe a marca `… [truncated]`), e cortar colunas ou o número de
issues/notes também marca o resultado. `exportar_result` também expõe
`truncated`, `totals` e um `result` no formato `series_common.Result`. Com
`strict=True`, um limite de linhas ou bytes levanta `SeriesLimitError` em vez
de truncar. Parâmetros inválidos falham com
`TypeError`/`ValueError`/`ValidationError`.

## Entradas aceitas

O módulo aceita lista de eventos canônicos, wrapper `{"events": [...]}`,
texto/bytes JSON, um catálogo de `series_catalog.inventory_series` (as entradas
de `series`/`catalog` viram linhas), um mapeamento único com `series_id`,
`provenance` e `records`/`events`, ou um `Result` compartilhado com o payload
em `data`/`payload`/`result`/`content`. A entrada nunca é alterada. Campos que
identificam pessoas ou contas (`user`, `username`, `email`, `author`, …) não
são copiados para a saída; a comparação ignora separadores e caixa, então
`EmailAddress` é tratado como `email_address`. Conjuntos fornecidos pelo
chamador são ordenados por forma canônica, tornando a saída idêntica sob
qualquer `PYTHONHASHSEED`. Nenhuma afirmação de causalidade ou atribuição é
produzida.

```python
from garbage_intel.series_export import exportar, exportar_result

series = {
    "series_id": "serie-01",
    "provenance": [{"system": "EDR", "channel": "process"}],
    "events": [
        {"timestamp": "2026-01-01T00:00:00Z", "event_id": "e1",
         "message": "a,b\n=2+2", "user": "ignorado"},
    ],
}

json_text = exportar(series, "json")          # str
csv_text = exportar(series, format="csv")     # str, células à prova de fórmula
md_text = exportar(series, fmt="md")          # str, tabela escapada
result = exportar_result(series, "markdown", max_records=1)
assert result.truncated and isinstance(result.content, str)
```

## Verificação

```sh
python3 -m unittest tests.test_series_export -v
```

`AdversarialRegressionTests` cobre limites de texto/colunas/issues, ordem de
conjuntos sob `PYTHONHASHSEED`, escapes de cabeçalho Markdown, guardas de
fórmula com espaço Unicode, apelidos de formato desconhecidos e variações de
campos de pessoas.

