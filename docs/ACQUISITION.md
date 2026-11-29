# Metadados de aquisição (área 01 do catálogo)

Módulo: `garbage_intel/acquisition.py`. Testes: `tests/test_acquisition.py`.

## Escopo

| ID | Registro | Tipos / funções |
| --- | --- | --- |
| G-0003 | Modelo, fabricante, número de série e capacidade declarada do dispositivo de origem | `AcquisitionSource` |
| G-0004 | Geometria lógica: tamanho de setor lógico e físico | `AcquisitionSource.logical_sector_bytes`, `physical_sector_bytes` |
| G-0005 | Tabela de partições original antes de interpretar o filesystem | `PartitionEntry`, `PartitionTable`, `parse_partition_table()` |
| G-0027 | Relógio, fuso horário e desvio temporal do equipamento de aquisição | `ClockInfo` |

`AcquisitionMetadata` reúne os quatro registros em um único objeto serializável.

## Princípios

- **Local-first:** validação e análise ocorrem em memória, sobre valores e bytes
  fornecidos pelo chamador. Nenhum dispositivo ou caminho de evidência é
  aberto; nenhum comando externo é executado; nenhuma rede é contactada.
- **Somente leitura da evidência:** o módulo nunca grava no caminho original
  (G-0043). O digest `raw_table_sha256` identifica os bytes lidos; a evidência
  permanece intocada.
- **Sem interpretação de filesystem:** `partition_type` guarda o tipo bruto da
  entrada MBR ou o GUID do tipo GPT. Nomes de volume, formatos e conteúdos não
  são inferidos.
- **Desvio é dado, não erro:** `ClockInfo.device_time` conserva o horário
  informado pelo equipamento mesmo quando ele está incorreto; o desvio é
  registrado, nunca corrigido.
- **Sem perfis de pessoas:** não há campos de operador, usuário, identidade ou
  geolocalização de pessoas. A autoria de procedimento (G-0011) fica fora
  deste escopo.

## Modelo de dados

### `AcquisitionSource` (G-0003, G-0004)

| Campo | Tipo | Regra |
| --- | --- | --- |
| `manufacturer`, `model`, `serial_number` | `str` | obrigatórios, sem caracteres de controle |
| `declared_capacity_bytes` | `int` | `1 … 2^63-1` |
| `logical_sector_bytes` | `int` | `512 … 65536` |
| `physical_sector_bytes` | `int` | `logical … 65536` e múltiplo do setor lógico |
| `interface`, `notes` | `str` | opcionais |

### `PartitionEntry` e `PartitionTable` (G-0005)

`PartitionEntry` contém `number` (1…65535, único na tabela), `start_sector`,
`sector_count`, `partition_type` (bruto), `name`, `attributes`, `unique_id` e
`bootable`. `PartitionTable` contém `scheme` (`mbr`, `gpt` ou `other`),
`sector_bytes`, `entries`, `captured_before_filesystem`, `raw_table_sha256` e
`notes`.

`parse_partition_table(bytes, sector_bytes=512)`:

1. lê a assinatura `55 AA` no fim do primeiro setor e as quatro entradas MBR;
2. se houver entrada protetora `0xEE` e cabeçalho `EFI PART` no LBA 1, lê o
   cabeçalho GPT e o array de entradas;
3. calcula CRC32 do cabeçalho e do array GPT. Divergências viram `notes` — a
   tabela é preservada como encontrada;
4. anexa o SHA-256 dos bytes exatos fornecidos e marca
   `captured_before_filesystem=True`.

Limites: 8 MiB de bytes de entrada, no máximo 2048 entradas GPT, tamanho de
entrada entre 128 e 4096 bytes. Não há leitura do cabeçalho GPT de backup nem
recuperação de partições ausentes.

### `ClockInfo` (G-0027)

| Campo | Tipo | Regra |
| --- | --- | --- |
| `device_time` | `str` | ISO 8601 **com offset**, conservado como informado |
| `timezone` | `str` | nome IANA (ex.: `America/Sao_Paulo`), `UTC` ou offset numérico |
| `observed_at` | `str` | opcional; normalizado para UTC `…Z` |
| `host_time` | `str` | opcional; relógio do host no mesmo instante |
| `drift_seconds` | `int \| None` | `device_time - host_time`; positivo = equipamento à frente |
| `notes` | `str` | opcional |

Quando `host_time` existe, o desvio é calculado e um valor informado é
conferido (tolerância de 1 segundo). Sem `host_time`, o desvio pode ser
informado manualmente ou ficar `None` (desconhecido). O fuso descreve a
configuração declarada do equipamento; não é usado para "corrigir" o horário,
justamente porque o desvio pode ser a evidência.

## Uso

```python
from garbage_intel.acquisition import (
    AcquisitionMetadata,
    AcquisitionSource,
    ClockInfo,
    from_json,
    parse_partition_table,
    to_json,
)

source = AcquisitionSource(
    manufacturer="Example Storage",
    model="SSD-1000",
    serial_number="SN-0001",
    declared_capacity_bytes=1_000_204_038_144,
    logical_sector_bytes=512,
    physical_sector_bytes=4096,
)
table = parse_partition_table(raw_prefix)  # bytes já em memória
clock = ClockInfo(
    device_time="2026-11-29T10:00:05-03:00",
    timezone="America/Sao_Paulo",
    observed_at="2026-11-29T13:00:10Z",
    host_time="2026-11-29T13:00:00Z",
)  # drift_seconds == 5
bundle = AcquisitionMetadata(source=source, partition_table=table, clock=clock)
payload = to_json(bundle)
restored = from_json(payload)
```

A ponte com a análise de arquivos é aditiva, em
`garbage_intel/modules/file_intel.py`:

```python
from garbage_intel.modules.file_intel import analyse_partition_table

table = analyse_partition_table(raw_prefix)  # devolve PartitionTable
```

Nenhuma função pública existente em `file_intel.py` foi alterada.

## Validação

Todos os construtores e `from_dict()` validam na criação e lançam
`garbage_intel.errors.ValidationError` para campos inválidos ou desconhecidos.
`from_json()` valida o objeto inteiro; `to_json()` produz JSON determinístico
(chaves ordenadas, UTF-8 sem escapes desnecessários). `schema_version` é `1`;
outra versão é recusada em vez de ser interpretada silenciosamente.

## Limitações

- Apenas MBR e GPT primário; tabelas BSD ou proprietárias podem ser
  registradas como `scheme="other"` com entradas manuais.
- CRC é conferido, mas divergência não invalida o registro: ela é anunciada em
  `notes`.
- Setores ilegíveis, imagens E01/AFF4, segmentos divididos e manifestos de
  aquisição (G-0006 a G-0025) não são tratados aqui.
- A leitura de bytes "como encontrados" não estabelece integridade, origem ou
  autoria; hashes identificam apenas os bytes fornecidos.

## Testes

```
python3 -m unittest tests.test_acquisition
```
