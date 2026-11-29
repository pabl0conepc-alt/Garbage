# Artefatos macOS (área 05 — G-0201, G-0202, G-0203)

Módulo: `garbage_intel/macos_artifacts.py`. Analisadores **offline** para
exportações do Unified Logging, metadados de `logarchive` e registros FSEvents.
Usa apenas a biblioteca padrão (`json`, `plistlib`, `re`, `datetime`, `pathlib`).
Não executa `log`, `logcollect`, `fs_usage` ou qualquer outra ferramenta do
sistema, não abre rede e não grava arquivos. Os dados analisados devem ter sido
exportados previamente pelo operador.

Campos ausentes nunca geram exceção: tornam-se `None`, `[]` ou o valor
sentinela documentado. Linhas inválidas são contadas em `skipped` e explicadas
em `warnings` (no máximo 20 avisos). Todos os limites e ordenações são
determinísticos.

## API

| Função | ID | Finalidade |
| --- | --- | --- |
| `parse_log_export(source, *, max_events=100000)` | G-0201 | Normaliza export JSON-lines, JSON array/objeto ou texto `log show --style syslog` |
| `group_by_subsystem(events)` | G-0201 | Agrupa eventos por subsistema (cópia dos eventos, chaves ordenadas) |
| `summarize_subsystems(events)` | G-0201 | Contagem de eventos por subsistema |
| `parse_logarchive_plist(data)` | G-0202 | Lê um plist XML/binário em memória |
| `read_logarchive_metadata(path)` | G-0202 | Lê os plists de um diretório `.logarchive` ou de um arquivo |
| `decode_flags(flags, *, file_events=False)` | G-0203 | Converte bits/nomes de flags FSEvents em nomes canônicos |
| `parse_fsevents(source, *, file_events=False, max_events=100000)` | G-0203 | Normaliza dumps JSON ou textuais de FSEvents |
| `directory_changes(events)` | G-0203 | Filtra e ordena apenas mudanças confirmadas em diretórios |

`source` aceita `str` ou `bytes` (decodificação UTF-8 com substituição
controlada).

## G-0201 — Unified Logging exportado

O formato é detectado **por registro**: uma linha que começa com `{` é tentada
como JSON; as demais são interpretadas como syslog. Um arquivo misto recebe
`"format": "mixed"`. Um JSON array completo (inclusive formatado com quebras de
linha) também é aceito. O resultado contém:

```python
{
  "format": "json" | "syslog" | "mixed" | "empty",
  "events": [ ... ],       # registros normalizados
  "lines": 3,              # linhas não vazias
  "parsed": 2, "skipped": 1, "fallback": 0,
  "truncated": False, "warnings": [ ... ],
}
```

Cada evento usa sempre as mesmas chaves (`None` quando o campo não existe):

`timestamp`, `message`, `subsystem`, `category`, `level`, `event_type`,
`process`, `pid`, `thread_id`, `event_id`, `activity_id`, `library`, `source`
(`"json"` ou `"syslog"`) e `raw` (objeto JSON original ou linha syslog original,
para rastreabilidade). Nenhum timestamp é reinterpretado ou convertido: a
string de origem é preservada.

Aliases aceitos no JSON incluem `eventMessage`/`composedMessage` para mensagem,
`subSystem` para subsistema, `processID` para PID, `threadID` para thread e
`activityID` para atividade. No texto syslog, o analisador reconhece o padrão
`data hora host processo[pid]: (biblioteca) [subsistema:categoria] mensagem`;
linhas que não casam com ele são mantidas como `message` e contadas em
`fallback`, nunca descartadas silenciosamente.

```python
from garbage_intel.macos_artifacts import parse_log_export, group_by_subsystem

export = parse_log_export(texto)
por_subsistema = group_by_subsystem(export["events"])
erros = por_subsistema.get("com.apple.kernel", [])
```

`group_by_subsystem()` devolve `{subsistema: [eventos]}`. Eventos sem
subsistema (ausente ou vazio) entram na chave `UNKNOWN_SUBSYSTEM`
(`"(unknown)"`). As chaves são ordenadas sem diferenciar maiúsculas; os eventos
são copiados, não modificados. Itens que não são mapeamentos são ignorados.

## G-0202 — Metadados de logarchive

`parse_logarchive_plist()` detecta automaticamente plist XML ou binário
(`bplist00`). `read_logarchive_metadata()` aceita um arquivo único ou um
diretório: neste caso tenta, nesta ordem, `Info.plist`, `Metadata.plist`,
`manifest.plist` e `Manifest.plist`; se nenhum existir, usa até 20 `*.plist`
ordenados por nome. O primeiro valor encontrado para uma propriedade prevalece.

```python
{
  "source": "/caminho/caso.logarchive",
  "source_plist": "Info.plist", "sources": ["Info.plist", "Metadata.plist"],
  "plist_format": "xml",
  "properties": { ... },                # valores normalizados
  "timestamps": {"start": ..., "end": ..., "created": ..., "modified": ..., "timezone": ...},
  "timestamp_keys": {"start": "StartDate", ...},
  "raw_timestamp_values": {"CreationDate": "2025-02-03T10:11:12Z", ...},
  "warnings": [ ... ],
}
```

Preservação de timestamps:

- strings são devolvidas **exatamente** como vieram (por exemplo,
  `"2025-02-03T10:11:12.123456+0000"` não é arredondada nem convertida);
- datas do plist são ISO 8601 com `Z` para UTC, sem conversão para o fuso
  local. Plists binários e XML definem datas como UTC, então um `datetime`
  ingênuo recebe `Z` em vez de ser tratado como hora local;
- `raw_timestamp_values`, disponível para plists XML, guarda o texto original
  da tag `<date>` associada a cada `<key>` — útil porque `plistlib` descarta
  frações de segundo ao serializar datas;
- `timestamps` só inclui papéis encontrados e `timestamp_keys` identifica a
  chave de origem de cada um.

Um plist corrompido em um diretório é ignorado com aviso. Um arquivo inválido
passado diretamente, um caminho inexistente ou um plist cuja raiz não é um
dicionário geram, respectivamente, `ValueError`, `FileNotFoundError` e
`ValueError`. Dados `bytes` dentro do plist são representados como
`{"__data_hex__": ...}`.

## G-0203 — FSEvents

`parse_fsevents()` aceita:

1. objetos JSON em JSON-lines ou um JSON array/objeto completo;
2. linhas textuais `event_id | timestamp | flags | path`;
3. linhas textuais `timestamp | flags | path`.

O separador textual exige espaços ao redor do `|`, para que uma lista de flags
como `ItemRemoved|ItemIsDir` permaneça em um único campo. `flags` pode ser
número hexadecimal/decimal, nome único, lista separada por `|`, `+`, `,` ou
espaço, ou uma lista JSON de números/nomes. O resultado segue o mesmo formato
de `parse_log_export()`, com `format` igual a `"json"`, `"text"`, `"mixed"` ou
`"empty"`. Cada evento normalizado contém `event_id`, `timestamp`, `path`,
`flags`, `flag_names`, `is_dir`, `inode`, `destination` e `raw`.

`decode_flags()` usa as constantes públicas `STREAM_FLAGS`, `ITEM_FLAGS` e
`FSEVENT_FLAGS`, com os valores de bits da Apple (`FSEvents.h`): flags de stream
ocupam o byte baixo e flags de item começam no bit 8. Um valor numérico é
decodificado como **item** quando `file_events=True`, quando algum bit de tipo
de item (`ItemIsFile`, `ItemIsDir`, `ItemIsSymlink`, hardlinks) está presente ou
quando um nome de flag de item é fornecido explicitamente; caso contrário é
decodificado como flags de stream. Nomes retornados são canônicos e ordenados.

`directory_changes()` aceita o resultado de `parse_fsevents()` ou uma lista de
eventos. Inclui somente eventos com `is_dir` explícito ou `ItemIsDir`, e com
caminho conhecido. Cada mudança traz `action`, `actions`, `path`, `parent`
(caminho POSIX do diretório pai), `timestamp`, `event_id`, `flags`,
`flag_names`, `inode`, `destination` e `raw`. Quando várias ações coexistem, a
primária segue a prioridade:

`created > removed > renamed > rescan > root_changed > mount > unmount >
modified > metadata > cloned > own_event > observed`

A ordem final é `(timestamp, event_id, path)`; eventos sem timestamp vêm por
último. A ordenação do timestamp é lexical, adequada a ISO 8601, e não envolve
conversão de fuso.

```python
from garbage_intel.macos_artifacts import parse_fsevents, directory_changes

dumps = parse_fsevents(texto)
for change in directory_changes(dumps):
    print(change["timestamp"], change["action"], change["path"])
```

## Limitações

- O módulo não lê o banco binário bruto do FSEvents (`/.fseventsd`); apenas
  dumps já documentados/sintéticos. Não reconstrói renomes a partir de pares de
  eventos: apenas reporta `destination` quando o export a fornece.
- Não assina, não verifica hash e não estabelece cadeia de custódia; isso
  permanece com os módulos de evidência/preservação existentes.
- Agrupamento por subsistema não mescla aliases de nomes de subsistema: cada
  string distinta é uma chave distinta.
- O limite padrão de 100 000 eventos por importação pode ser ajustado com
  `max_events`; quando atingido, `truncated` é `True`.

## Testes

```bash
python3 -m unittest discover -s tests -p 'test_macos_artifacts.py' -v
```

Os testes usam apenas dados sintéticos gerados em memória ou em diretórios
temporários; nenhum artefato real de macOS é necessário.
