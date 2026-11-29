# Debug — forensics A (aquisição, tabelas de partição, EVTX, Linux, macOS)

Varredura somente leitura dos módulos `garbage_intel/acquisition.py`,
`partition_tables.py`, `windows_artifacts.py`, `linux_artifacts.py`,
`macos_artifacts.py`, de seus testes e da documentação correspondente. Nenhuma
amostra real foi executada: todas as reproduções usam bytes sintéticos em
memória. Foram encontrados **6 bugs reais**.

| # | Bug | Severidade | Repro (mínimo) | Causa | Correção | Teste de regressão | Arquivos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | GPT com cabeçalho maior que 92 bytes é rejeitado e o CRC é calculado sobre o slice errado | Média | Gerar GPT sintético com `header_size=96` e CRC válido sobre 96 bytes; `parse_partition_table()` lançava `ValidationError("GPT header size is out of range")` | `header_size` era validado contra `min(4096, len(header))`, e `header` era sempre um slice de 92 bytes; qualquer valor > 92 falhava | O tamanho declarado é lido de `raw` e validado contra os bytes fornecidos; o CRC zeroa o campo de 4 bytes e cobre todo o trecho declarado | `test_g0005_gpt_header_size_beyond_the_92_byte_core` (aceita 96 com CRC válido; rejeita cabeçalho que excede os bytes) | `garbage_intel/acquisition.py`, `tests/test_acquisition.py` |
| 2 | MBR protetor padrão (entrada `0xEE` começando no LBA 1) marcado como inválido | Média | Em GPT sintético válido, trocar o LBA inicial da entrada `0xEE` de 0 para 1 mantendo a cobertura até o fim: `covers_image=False` e `valid=False` | `_protective_mbr()` exigia `start_lba == 0`, mas o layout real reserva o LBA 0 para o próprio MBR; a entrada protetora normalmente começa no LBA 1 | Aceitar `start_lba <= 1`, mantendo a exigência de que `exclusive_end_lba` cubra a imagem | `test_protective_mbr_entry_may_start_at_lba_one` (LBA 1 coberto; LBA 2 com cobertura curta não) | `garbage_intel/partition_tables.py`, `tests/test_partition_tables.py` |
| 3 | Cabeçalho de chunk EVTX lido nos offsets errados: `EventRecordID` vinha dos números de registro e o limite vinha do *free-space offset* | Média | Chunk com números de registro 1/1 em `0x08/0x10` e IDs 100/100 em `0x18/0x20`: registro 100 gerava nota falsa `record id 100 outside the chunk range` | Código lia `first_id`/`last_id` em 8/16 (campo de número) e `last_record_offset` em 48 (`0x30`, free space) em vez de 24/32 e `0x2C` | Leitura dos IDs em 0x18/0x20 e do deslocamento do último registro em 0x2C; `make_chunk()` dos testes agora escreve ambos os pares e o offset 0x2C | `test_record_numbers_are_not_mistaken_for_event_record_ids` e `test_last_record_offset_is_read_from_0x2c_not_free_space_offset` | `garbage_intel/windows_artifacts.py`, `tests/test_windows_artifacts.py` (a doc já descrevia os campos corretamente) |
| 4 | `read_utmp_records(record_size=...)` com tamanho menor que 384 estourava `struct.error` | Alta | `read_utmp_records(b"\0"*384, record_size=16)` → `error: unpack_from requires a buffer of at least 400 bytes...` | O stride usado para percorrer os registros era `record_size`, mas `_UTMP_STRUCT` (384 bytes) sempre era desempacotado a partir de cada stride, lendo fora do registro e do buffer | Para ABI não glibc, o stride é contabilizado (notas de truncamento/limite) mas nenhum campo é decodificado — evita campos inventados e leitura fora dos limites | `test_non_glibc_record_size_never_decodes_across_record_boundaries` (16 e 400 bytes) | `garbage_intel/linux_artifacts.py`, `tests/test_linux_artifacts.py` |
| 5 | Boots sem timestamp capturavam todos os registros com timestamp | Alta | Journal com dois `_BOOT_ID` sem `__REALTIME_TIMESTAMP` + um `USER_PROCESS` em T0: a sessão era atribuída ao primeiro boot | `_in_window()` com `start=None` e `end=None` retornava `True` para qualquer valor; janelas de âncoras não datadas aceitavam toda a linha do tempo | `_in_window()` exige `start` conhecido; registros sem janela datada vão para `source="unmatched"` em vez de serem atribuídos a um boot inventado | `test_untimed_boot_ids_do_not_capture_timed_records` | `garbage_intel/linux_artifacts.py`, `tests/test_linux_artifacts.py` |
| 6 | Constantes de flags de item FSEvents deslocadas em 4 bits | Alta | `ITEM_FLAGS["ItemCreated"] == 0x10` e `decode_flags(0x10301, file_events=True)` decodificava `ItemModified` (0x1000) em vez de `ItemCreated`/`ItemRemoved`/`ItemIsFile` | Os valores não seguiam `FSEvents.h`: flags de item começam em 0x100 (`ItemIsDir=0x20000`, hardlinks em 0x100000), não em 0x10; `_ITEM_MARKER_MASK` estava alinhado ao erro | Todos os valores de `ITEM_FLAGS` corrigidos para o cabeçalho da Apple; `_ITEM_MARKER_MASK` atualizado para `0x00070000 \| 0x00180000`; comentários e doc alinhados | `test_flag_values_follow_fsevents_header` + valores numéricos atualizados nos testes existentes de flags/texto/JSON | `garbage_intel/macos_artifacts.py`, `tests/test_macos_artifacts.py`, `docs/MACOS_ARTIFACTS.md` |

## Verificação

Comandos executados apenas para os módulos sob depuração:

```
python3 -m unittest -q tests.test_acquisition tests.test_partition_tables \
  tests.test_windows_artifacts tests.test_linux_artifacts tests.test_macos_artifacts
# Ran 81 tests — OK
```

Não foram tocados `api.py`, `web/`, nem os documentos proibidos. Nenhuma dependência,
rede, comando externo ou execução de amostra foi introduzida.
