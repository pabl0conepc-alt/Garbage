# Artefatos Linux offline: journal, wtmp, btmp e lastlog

Este documento cobre o módulo `garbage_intel/linux_artifacts.py`, que
implementa os itens **G-0151** (exportação do journal offline), **G-0152**
(agrupamento por boot ID) e **G-0153** (reconstrução de boots com
wtmp/btmp/lastlog) da área 04 do catálogo.

## Limites

O módulo usa apenas a biblioteca padrão e trabalha **somente com dados já
carregados em memória** pelo chamador. Ele não executa comandos, não abre
arquivos, dispositivos ou sockets e não acessa a rede. Cabe ao chamador
coletar os bytes (por exemplo, a partir de uma cópia de evidência) e
decidir como obtê-los. Passar um `pathlib.Path` ou um arquivo aberto como
entrada gera `TypeError` — os testes cobrem essa garantia.

Registros malformados ou truncados são ignorados com uma nota em `notes`, em
vez de abortar a leitura. Isso é importante quando a fonte é uma cópia
interrompida ou um bloco recuperado de um disco.

## Layouts binários

Os layouts seguem o glibc em x86-64 (little-endian), confirmados contra os
cabeçalhos do sistema:

| Estrutura | Tamanho | Campos usados |
| --- | --- | --- |
| `struct utmp` (wtmp/btmp/utmp) | 384 bytes | `ut_type`, `ut_pid`, `ut_line[32]`, `ut_id[4]`, `ut_user[32]`, `ut_host[256]`, `ut_exit`, `ut_session`, `ut_tv{_sec,usec}`, `ut_addr_v6[4]` |
| `struct lastlog` | 292 bytes | `ll_time` (int32), `ll_line[32]`, `ll_host[256]` |

`struct.Struct` com padding explícito (`<h2xi32s4s32s256s2hiii16s20s` e
`<i32s256s`) mantém o layout independente do compilador da máquina que roda
o Python. Para um ABI diferente, `read_utmp_records(..., record_size=...)` aceita
outro tamanho (os campos só são decodificados para o layout glibc x86-64).

Tipos utmp são mapeados em `UTMP_TYPES` (`EMPTY`, `RUN_LVL`, `BOOT_TIME`,
`NEW_TIME`, `OLD_TIME`, `INIT_PROCESS`, `LOGIN_PROCESS`, `USER_PROCESS`,
`DEAD_PROCESS`, `ACCOUNTING`); valores desconhecidos viram `TYPE_<n>`.
Timestamps são microssegundos desde a época Unix, também expostos como
texto ISO-8601 UTC terminado em `Z`.

## API

### `parse_journal_export(data, *, encoding="utf-8", max_entries=100000)`

Lê o formato `journalctl -o export` (entradas separadas por linha em branco).
Aceita `str` ou `bytes`. Retorna `JournalParseResult` com `entries` e `notes`.

Cada entrada é um dicionário com `boot_id` (minúsculas, `None` se ausente),
`realtime_us`, `monotonic_us`, `timestamp`, `message`, `priority`, `unit`,
`hostname`, `comm`, `pid`, `uid`, `fields` (todos os campos crus) e `notes`.
Campos repetidos — comuns em `MESSAGE` multilinha — são unidos com `\n`.
Escapes no estilo C (`\n`, `\t`, `\xNN`, octal etc.) são decodificados.
`_SOURCE_REALTIME_TIMESTAMP` serve como fallback quando
`__REALTIME_TIMESTAMP` não existe. Linhas sem `=` e números inválidos viram
notas, não erros.

### `group_by_boot(entries, *, include_unassigned=True)`

Agrupa entradas pelo `_BOOT_ID` (comparação case-insensitive), preservando a
ordem de entrada dentro de cada grupo e a ordem de primeira aparição dos
grupos. Entradas sem boot ID vão para a chave `UNASSIGNED_BOOT` (`"unassigned"`),
que pode ser suprimida com `include_unassigned=False`.
`summarize_boot(entries)` devolve contagem, intervalo, unidades e amostras de
mensagens de um grupo.

### Leitores binários

- `parse_wtmp(data)` / `parse_btmp(data)` → `UtmpResult` (`records`, `kind`,
  `record_size`, `total_bytes`, `notes`). `read_utmp_records(data, *, kind="wtmp",
  record_size=None, max_records=100000)` é a função base.
- Cada registro traz `type`, `type_name`, `pid`, `line`, `id`, `user`, `host`,
  `exit_status`, `session`, `epoch_us`, `epoch_seconds`, `timestamp`, `address`
  (IPv6 comprimido, ou IPv4 mapeado quando aplicável) e `offset`.
- `parse_lastlog(data, *, first_uid=0, uid=None, include_never=False,
  max_records=100000)` → `LastlogResult`. Sem `uid`, os registros são lidos
  consecutivamente a partir de `first_uid`; com `uid`, `data` é um registro
  único daquele UID. `ll_time == 0` ("nunca logou") é ignorado por padrão para
  não materializar imagens esparsas gigantes; `include_never=True` mantém
  esses registros. Os registros trazem `uid`, `tty`, `host`, `epoch_us`,
  `timestamp` e `offset` (`user` fica `None`, preenchível via `uid_map` na
  reconstrução).

### `reconstruct_boots(...)`

Assinatura:

```python
reconstruct_boots(
    journal_entries=None,
    wtmp_records=None,
    btmp_records=None,
    lastlog_records=None,
    *,
    match_window_us=300_000_000,
    tail_grace_us=86_400_000_000,
    uid_map=None,
    max_samples=5,
) -> list[dict]
```

Cada argumento aceita dados brutos em memória (bytes, ou texto para o
journal), o resultado correspondente dos parsers, uma lista de registros ou
`None`. A reconstrução:

1. cria âncoras de boot a partir dos boot IDs do journal e dos registros
   `BOOT_TIME` do wtmp, fundindo âncoras a até `match_window_us` (5 min por
   padrão) e preservando o boot ID do journal quando disponível;
2. define a janela de cada boot até o início do próximo, com uma tolerância
   de `tail_grace_us` (1 dia) para sessões que terminam após o último evento
   do journal;
3. associa sessões (`USER_PROCESS`/`LOGIN_PROCESS`), fechando-as com
   `DEAD_PROCESS` pelo mesmo terminal, e registra mudanças de runlevel e de
   relógio (`RUN_LVL`, `NEW_TIME`, `OLD_TIME`);
4. associa tentativas falhas do btmp e últimos logins do lastlog, enriquecendo
   o UID com `uid_map` (ou com o usuário visto no mesmo terminal no wtmp);
5. devolve os boots ordenados no tempo, com `boot_id`, `source`
   (`"journal"`, `"wtmp"` ou `"unmatched"`), `start`/`end`, resumo do journal,
   `sessions`, `failed_logins`, `last_logins`, `runlevel_changes`,
   `clock_changes` e `notes`.

Registros que não caem em nenhuma janela aparecem em um último elemento com
`source="unmatched"`, em vez de serem descartados silenciosamente.

## Exemplo

```python
from garbage_intel.linux_artifacts import parse_journal_export, parse_wtmp, reconstruct_boots

journal = parse_journal_export(journal_export_bytes)
wtmp = parse_wtmp(wtmp_bytes)
for boot in reconstruct_boots(journal, wtmp):
    print(boot["boot_id"], boot["start"], len(boot["sessions"]))
```

## Testes

`tests/test_linux_artifacts.py` contém 9 testes sintéticos (`unittest`) que
constroem os registros com `struct.pack` independentemente da implementação.
Cobrem escapes e campos repetidos do journal, linhas ruidosas e números
inválidos, agrupamento por boot ID, decodificação do utmp, truncamento de
wtmp/btmp e lastlog, indexação por UID de imagens esparsas, reconstrução
combinada das quatro fontes e a recusa de caminhos de arquivo.

Execução:

```
python3 -m unittest tests.test_linux_artifacts -v
```
