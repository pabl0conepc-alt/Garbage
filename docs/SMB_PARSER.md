# Parser SMB2/SMB3 de capturas

Leitura **somente** do cabeçalho SMB2 em capturas fornecidas pelo operador.
Cobre os itens G-0551 (reconhecer SMB2/3 com metadados suficientes),
G-0552 (agrupar sessões por SessionId/TreeId) e G-0553 (listar operações por
comando e status) do catálogo, área 12.

## O que faz e o que não faz

- Lê os 64 bytes fixos do cabeçalho definido em `[MS-SMB2]` 2.2.1: magic,
  tamanho da estrutura, créditos, status, comando, flags, `NextCommand`,
  `MessageId`, `ProcessId`/`AsyncId`, `TreeId`, `SessionId` e assinatura.
- Aceita mensagens recentemente extraídas de uma captura: `bytes`,
  `bytearray`, `memoryview`, um dicionário que guarda os bytes em
  `payload`, `data`, `raw`, `bytes`, `packet` ou `frame`, ou uma mensagem
  já parseada.
- Mensagens inválidas, SMB1, curtas e cabeçalhos de transformação
  (`0xFD` criptografado / `0xFC` comprimido) são ignorados (`None` ou
  ausência do agregado). Não há exceção por pacote ruim.
- **Não** abre rede, não descriptografa, não descomprime, não remonta fluxos
  TCP, não remove prefixo NetBIOS e **não lê nem interpreta o corpo** da
  mensagem. O conteúdo de arquivos transferidos nunca é inspecionado:
  `body_size` informa apenas quantos bytes vêm depois do cabeçalho.
- Não identifica pessoas, hosts remotos nem autoria: `SessionId`, `TreeId`
  e `MessageId` são identificadores opacos do protocolo, válidos apenas
  dentro da captura analisada.

## Cabeçalho lido (little-endian, 64 bytes)

| Offset | Tamanho | Campo no resultado |
| --- | --- | --- |
| 0 | 4 | `magic` (`fe534d42`), `protocol` (`SMB2`) |
| 4 | 2 | `structure_size` (64) |
| 6 | 2 | `credit_charge` |
| 8 | 4 | `status_code` / `status`, `status_class`, `success` |
| 12 | 2 | `command_code` / `command` |
| 14 | 2 | `credit_response` |
| 16 | 4 | `flags` |
| 20 | 4 | `next_command` (mensagens compostas não são percorridas) |
| 24 | 8 | `message_id` |
| 32 | 4 | `process_id` (metade baixa de `AsyncId` em mensagens assíncronas) |
| 36 | 4 | `tree_id` |
| 40 | 8 | `session_id` |
| 48 | 16 | `signature_present` (houve assinatura não nula) |

Além desses campos, o resultado traz `header_size` (64) e `body_size`.
Por conveniência, `command_id` e `status_id` são aliases de
`command_code` e `status_code`. O magic ASCII literal `SMB2` também é
aceito para mensagens sintéticas geradas por ferramentas; o magic de
transformação não é confundido com cabeçalho SMB2.

Rótulos desconhecidos são determinísticos: comando `UNKNOWN_0x1234`,
status `STATUS_0xC000DEAD`. A classe do status vem dos dois bits de
severidade do NTSTATUS (`success`, `informational`, `warning`, `error`).
Passar um cabeçalho já parseado de volta a `parse_smb2` preserva tanto os
rótulos quanto os códigos numéricos, inclusive nesses casos desconhecidos.

## API

Tudo em `garbage_intel/smb_parser.py`, apenas `struct` e `typing` da
biblioteca padrão.

### `parse_smb2(payload) -> dict | None`

Parse de uma mensagem. Retorna o resumo do cabeçalho ou `None` quando o
payload não é um cabeçalho SMB2. Também aceita um dicionário já parseado
para normalizar rótulos e códigos.

```python
from garbage_intel.smb_parser import parse_smb2

header = parse_smb2(bytes_from_capture)
if header:
    print(header["command"], header["status"], header["session_id"])
```

### `group_sessions(messages) -> list[dict]`

Agrupa as mensagens compatíveis por `(session_id, tree_id)`. Grupos vêm
ordenados por esses IDs; dentro de cada grupo a ordem de entrada é
preservada. Cada grupo contém `session_id`, `tree_id`, `message_count` e
`messages` (os resumos de cabeçalho). Mensagens descartadas não aparecem.
Entrada vazia ou `None` resulta em lista vazia.

```python
for group in group_sessions(capture_messages):
    print(group["session_id"], group["tree_id"], group["message_count"])
```

### `operation_counts(messages) -> dict[str, dict[str, int]]`

Conta operações como `{comando: {status: quantidade}}`, com chaves
simbólicas ordenadas. Aceita mensagens cruas, embrulhadas ou já parseadas
no mesmo iterável; mensagens incompatíveis são ignoradas.

```python
{
    "CREATE": {"STATUS_SUCCESS": 2, "STATUS_ACCESS_DENIED": 1},
    "READ": {"STATUS_SUCCESS": 3},
}
```

## Escopo de integração

O módulo é isolado: não altera `api.py`, a interface web, o banco de
dados nem o registro de ferramentas. Quem integrar uma tela ou relatório
deve chamar as três funções acima sobre as mensagens já extraídas pelo
operador; nenhuma coleta é disparada por este módulo.

## Testes

Os testes usam apenas mensagens SMB2 sintéticas montadas com `struct` em
`tests/test_smb_parser.py` — nenhuma captura real é necessária.

```bash
python3 -m unittest tests.test_smb_parser -v
```

Os testes cobrem leitura de todos os campos do cabeçalho, status de sucesso,
rejeição de SMB1/transformados/curtos, magic literal e códigos
desconhecidos, entradas embrulhadas/já parseadas (incluindo a preservação de
rótulos desconhecidos), agrupamento por sessão e árvore, contagem por
comando/status, corpos diferentes com o mesmo cabeçalho e a ausência de rede.
