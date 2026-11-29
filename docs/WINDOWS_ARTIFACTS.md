# Artefatos do Windows: EVTX e correlação de inicialização

Módulo: `garbage_intel/windows_artifacts.py` (somente biblioteca padrão, leitura
isolada, sem rede e sem gravação em disco).

## O que é lido

O parser cobre apenas estruturas fixas e verificáveis do formato EVTX:

| Estrutura | Tamanho | Validação | Campos extraídos |
| --- | --- | --- | --- |
| Cabeçalho do arquivo | 4096 bytes | assinatura `ElfFile\0` | versão, tamanhos, número do próximo registro, contagem declarada de chunks |
| Cabeçalho de chunk | 512 bytes | assinatura `ElfChnk\0` | primeiro/último `EventRecordID` do chunk, deslocamento do último registro |
| Cabeçalho de registro | 24 bytes | assinatura `0x00002A2A` e tamanho dentro do chunk | `EventRecordID` (64 bits), `FILETIME`, tamanho, índice/deslocamento |

Todo deslocamento e tamanho é conferido antes de ser usado. Assinatura inválida,
registro menor que 24 bytes ou tamanho além do chunk encerram a leitura e geram
uma nota em `notes`; nenhum campo é preenchido com palpite.

### Limite deliberado (G-0101)

O payload BinXML **não é expandido**. Isso exigiria um interpretador de
templates (dependência de terceiros ou um parser bem maior). Em consequência,
um registro bruto retornado por `extract_event_records()`/`analyse_evtx()`
contém somente os campos da tabela acima — nunca `event_id`, `provider`,
`channel`, usuário ou mensagem. O `EventRecordID` original é preservado
exatamente como inteiro de 64 bits (não é convertido em índice da lista nem
recontado), inclusive quando maior que 32 bits. Para correlacionar eventos, use
registros com `event_id` obtido de um parser completo confiável ou de entrada
sintética/rótulo conhecido.

## API

| Função | Retorno | Finalidade |
| --- | --- | --- |
| `parse_evtx_header(data)` | `dict` | valida e decodifica o cabeçalho do arquivo |
| `extract_event_records(data)` | `dict` | percorre os chunks e lê os cabeçalhos de registro |
| `channel_from_filename(name)` | `dict` | infere canal a partir do nome do arquivo `.evtx` |
| `analyse_evtx(data, name=None)` | `dict` | cabeçalho + canal + registros + notas |
| `correlate_boot_events(records)` | `dict` | agrupa por IDs de evento conhecidos e infere reinícios |
| `iter_boot_events(records)` | iterador | só os eventos reconhecidos pela correlação |

`EvtxFormatError` é levantada para cabeçalho ausente/truncado ou assinatura de
arquivo incorreta. Problemas dentro de chunks/registros viram notas em vez de
exceção, seguindo o padrão dos outros parsers do projeto.

## Canais clássicos e operacionais (G-0102)

`channel_from_filename()` reconhece:

- **clássicos**: `Application`, `Security`, `System`, `Setup`,
  `ForwardedEvents`;
- **operacionais**: nomes exportados como
  `Microsoft-Windows-Kernel-Boot%4Operational.evtx`, em que `%4` é decodificado
  como `/`, resultando em `Microsoft-Windows-Kernel-Boot/Operational`;
- **desconhecidos**: qualquer outro nome é devolvido com `channel_type:
  "unknown"` e uma nota, nunca com um rótulo inventado.

A inferência vem **somente do nome do arquivo**. A presença de um `.evtx` não
prova que o canal estava habilitado na coleta: pode ser cópia, exportação ou um
canal desabilitado depois. Por isso `analyse_evtx()` devolve
`enablement_inferred: False` e uma nota explícita. O módulo não verifica estado
de canal, lista de assinaturas ou configuração do sistema.

## Correlação de boot, shutdown e restart (G-0103)

`correlate_boot_events(records)` aceita iteráveis de dicionários. Cada item
precisa de `event_id` (`EventID` também é aceito); `event_record_id`
(`EventRecordID`, `record_id`), `timestamp`, `channel` e `provider` são
copiados quando existem, sem fabricação de campos. IDs desconhecidos são
contados em `ignored_count` e ignorados.

IDs reconhecidos (a origem é apenas uma dica, não uma exigência de canal):

| Fase | IDs | Rótulo |
| --- | --- | --- |
| `boot` | 12, 27, 6005, 6009 | `os_started`, `boot_completed`, `eventlog_started`, `system_started` |
| `shutdown` | 13, 14, 109, 6006, 1074 | `os_shutdown`, `os_shutting_down`, `kernel_shutdown`, `eventlog_stopped`, `initiated_shutdown_or_restart` |
| `unclean_shutdown` | 41, 6008 | `unclean_reboot`, `unexpected_shutdown` |

O retorno traz `events` (reconhecidos, ordenados por `EventRecordID`, depois
por timestamp), `by_event_id`, `by_phase`, `restarts`, contagens e notas. Um
reinício é **inferido** quando um evento de boot vem depois de um evento de
desligamento na ordem dos `EventRecordID`; cada item de `restarts` traz
`inferred: True` e os IDs dos dois eventos usados. O evento 1074 é ambíguo por
natureza (desligamento *ou* reinício iniciado por processo), por isso fica em
`shutdown` com rótulo explícito; a decisão de reinício depende do boot seguinte.

Exemplo:

```python
from garbage_intel.windows_artifacts import analyse_evtx, correlate_boot_events

log = analyse_evtx(bytes_do_evtx, "System.evtx")
sinais = correlate_boot_events(
    [{"event_id": 6005, "event_record_id": 42},
     {"event_id": 1074, "event_record_id": 43}]
)
# sinais["by_phase"]["boot"] -> evento 6005 com event_record_id 42
```

## Testes

`tests/test_windows_artifacts.py` constrói EVTX sintético em memória e cobre
cabeçalho, assinaturas, limites de tamanho, IDs de 64 bits, canais e a
correlação. Execução isolada:

```bash
python3 -m unittest tests.test_windows_artifacts -v
```
