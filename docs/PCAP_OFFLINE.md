# Análise offline de capturas (PCAP/PCAPNG)

Módulo: `garbage_intel/pcap_offline.py`. Itens do catálogo: **G-0501**
(validificação de PCAP/PCAPNG, blocos e interfaces), **G-0502** (resumo de
fluxos TCP) e **G-0503** (sessões UDP por tupla e janela temporal).

Tudo acontece em memória sobre bytes fornecidos pelo analista. O módulo
**não abre socket, não captura tráfego, não transmite pacotes e não resolve
nomes**: não há dependência de `socket`, `scapy`, `tcpdump` ou qualquer
ferramenta externa — apenas biblioteca padrão (`struct`, `ipaddress`,
`math`, `collections`).

## API

```python
from garbage_intel.pcap_offline import (
    iter_packets, tcp_flow_summary, udp_sessions, validate_pcap,
)

report = validate_pcap(capture_bytes)
packets = list(iter_packets(capture_bytes))   # (timestamp_s, linktype, ip_packet)
flows = tcp_flow_summary(packets)
sessions = udp_sessions(packets, window_seconds=60)
```

### `validate_pcap(data) -> dict`

Detecta o formato pelo magic e devolve um relatório com `format`
(`"pcap"` ou `"pcapng"`), `endianness`, `version`, `sections`, `interfaces`,
`linktypes`, `packets` e `bytes`. Levanta `ValidationError` em vez de
devolver um relatório parcial.

| Formato | Verificações |
| --- | --- |
| PCAP clássico | magic little/big-endian (micro e nanossegundo), versão 2.4, `snaplen` (1–262144), LinkType suportado, cabeçalho e registros completos, `captured <= original`, `captured <= snaplen`, fração de timestamp válida, sem bytes residuais |
| PCAPNG | primeiro bloco SHB, BOM de ordem de bytes, versão SHB 1.0, tamanho de seção, blocos SHB/IDB/EPB com tamanho declarado múltiplo de 4 e trailer igual ao tamanho, LinkType e `snaplen` do IDB, `if_tsresol`, `interface_id` do EPB existente, `captured <= original`, tamanho do EPB igual a `32 + capturado_alinhado_4` |

Blocos PCAPNG desconhecidos com tamanho válido são ignorados; apenas EPBs
geram pacotes. Várias seções e várias interfaces por seção são aceitas, e a
tabela de interfaces é reiniciada em cada SHB. Cada SHB traz seu próprio BOM:
uma seção posterior pode mudar a ordem de bytes, e os blocos seguintes são
lidos com a ordem declarada por ela.

### `iter_packets(data) -> Iterator[(float, int, bytes)]`

Valida a captura inteira antes de produzir o primeiro pacote e devolve
`(timestamp_em_segundos, linktype, pacote_ip)`. O terceiro elemento começa no
cabeçalho IPv4/IPv6; o cabeçalho de enlace e o preenchimento Ethernet são
removidos. Timestamps vêm do cabeçalho do registro (PCAP) ou de
`ts_high/ts_low` dividido pela resolução da interface (PCAPNG, padrão 10⁻⁶ s;
`if_tsresol` é respeitado).

LinkTypes suportados: `0` NULL, `1` Ethernet (com VLANs), `101` RAW, `108`
LOOP, `113` LINUX_SLL e `276` LINUX_SLL2. Quadros que não são IP e fragmentos
IP não iniciais são descartados — não há réplica de fragmentos. O triage de
captura pede-os com `iter_packets(..., include_fragments=True)` para os contar
em `fragments` (`first`/`later`): só o primeiro fragmento tem cabeçalho de
transporte, por isso os restantes não geram nomes nem conversas.

`iter_frames(data)` devolve `(timestamp_em_segundos, linktype, quadro)` para
**todo** quadro capturado, IP ou não, e `ip_packet(quadro, linktype)` extrai o
datagrama IP de um quadro com as mesmas regras de `iter_packets`. A triagem de
arquivos usa os dois para que o primeiro e o último timestamp cubram também
quadros ARP e outros não-IP.

### `tcp_flow_summary(packets) -> dict`

Agrupa pacotes TCP pela tupla bidirecional canônica (`endereço:porta <->
endereço:porta`, extremos ordenados), de modo que os dois sentidos caiam na
mesma entrada. Cada fluxo traz `packets`, `bytes` (payload TCP, sem
cabeçalhos), `total_bytes` (pacotes IP inteiros), `syn`, `fin`, `rst`
(contagem de flags; SYN-ACK conta como SYN), `first_seen`, `last_seen`,
`endpoint_a` e `endpoint_b`. Resultado ordenado pela chave.

### `udp_sessions(packets, window_seconds) -> list[dict]`

Agrupa datagramas UDP pela mesma tupla canônica e separa sessões quando o
intervalo entre pacotes consecutivos ultrapassa `window_seconds` (intervalo
igual à janela mantém a sessão aberta). Cada sessão traz `flow`, extremos,
`start`, `end`, `duration`, `packets`, `bytes` (payload UDP, sem os 8 bytes do
cabeçalho), `total_bytes`. A janela deve ser finita, maior que zero e no
máximo 86400 s; pacotes fora de ordem são ordenados antes do cálculo.
Resultado ordenado por início e chave.

As duas funções aceitam qualquer iterável de tuplas `(timestamp, linktype,
ip_packet)`, normalmente a saída de `iter_packets`. Entrada estruturalmente
inválida levanta `ValidationError`; pacotes de transporte malformados são
ignorados.

## Limites

| Constante | Valor |
| --- | --- |
| `MAX_CAPTURE_BYTES` | 256 MiB por captura |
| `MAX_PACKETS` | 1.000.000 de pacotes |
| `MAX_PACKET_BYTES` | 1 MiB por pacote capturado |
| `MAX_SNAPLEN` | 262144 bytes |
| `MAX_WINDOW_SECONDS` | 86400 s |

Esses limites impedem loops e alocações sem cota superior. O módulo não
persiste nada, não registra horário local e não faz inferência sobre
identidades: apenas contagens derivadas dos bytes fornecidos.

## File Intelligence

O envio de um `.pcap`, `.pcapng` ou `.cap` em File Intelligence valida a
captura com `validate_pcap` e acrescenta `structure.capture`: formato,
LinkType, contagem de pacotes, IPv4/IPv6, TCP/UDP/ICMP, primeiro/último
timestamp e até 192 nomes de perguntas DNS, TLS SNI e HTTP Host. O parser C
opcional (`native/c/pcap.c`) devolve a mesma forma; sem ele, o caminho Python
usa `iter_packets`. Nenhum pacote é reproduzido ou transmitido.

### Conversas (`flows`)

`structure.capture.flows` traz até 256 conversas **direcionais**, na ordem da
mais pesada para a mais leve: `source`, `destination`, `source_port`,
`destination_port`, `protocol` (`tcp`, `udp`, `icmp`, `icmpv6` ou `ip-<n>`),
`packets` e `bytes` (soma do tamanho dos datagramas IP, sem cabeçalho de
enlace). A primeira aparição define a ordem de coleta e o limite: quando uma
nova conversa não cabe, `flows_truncated` fica verdadeiro em vez de expulsar
uma entrada já contabilizada, de modo que C e Python descrevem o mesmo
conjunto. `flows_engine` indica qual caminho respondeu (`c-native` ou
`python-fallback`).

O agregador nativo é `gi_pcap_conversations` em `native/c/pcap.c`; ele reusa o
mesmo leitor bounded de PCAP/PCAPNG e não abre sockets. A referência Python
está em `garbage_intel/modules/pcap_triage.py` (`_Flows`), e ambos partem da
mesma entrada: C quando a biblioteca está construída, Python caso contrário.

Os dois motores seguem as mesmas regras, e `tests/test_pcap_parity.py` compara
o relatório inteiro de ambos:

- enquadramento igual ao de `iter_packets`: fragmentos não iniciais e
  datagramas cortados pelo `snaplen` são ignorados, e o tamanho de um
  datagrama é o declarado no cabeçalho IP (sem preenchimento Ethernet);
- `link_type` é o da primeira interface da captura; o primeiro e o último
  timestamp consideram todos os quadros;
- `names` (DNS, TLS SNI, HTTP Host): um nome de 192 bytes ou mais é descartado,
  o texto para no primeiro byte fora do ASCII imprimível e vira minúsculo, e a
  lista sai ordenada por `kind`, `value` e `qtype`.

## Explicação de capturas

`explain_capture(data, *, max_flows=10, udp_window=60.0) -> dict` descreve uma
captura já validada, sem abrir socket nem executar payload:

```python
{
  "summary": str,
  "lines": [str, ...],
  "facts": {"format", "bytes", "sections", "interfaces", "linktypes",
            "frames", "ip_packets", "non_ip_frames",
            "first_timestamp", "last_timestamp", "duration_seconds",
            "ip_versions": {"4": n, "6": n},
            "transport": {"tcp": n, "udp": n, "other": n},
            "tcp_flows", "udp_sessions"},
  "top_tcp_flows": [{"flow", "packets", "bytes", "total_bytes"}, ...],
  "top_udp_sessions": [{"flow", "endpoint_a", "endpoint_b", "start", "end",
                        "duration", "packets", "bytes", "total_bytes"}, ...],
  "reason_codes": [str, ...],
}
```

`top_tcp_flows` ordena por pacotes, depois bytes totais, depois fluxo;
`top_udp_sessions` ordena por bytes, fluxo e início. `max_flows` limita as duas
listas e `udp_window` é a janela de inatividade de `udp_sessions`. Códigos:
`empty_capture`, `no_ip_packets`, `ipv4_present`, `ipv6_present`,
`tcp_present`, `udp_present`, `other_transport_present`, `multiple_linktypes`.
A captura é lida em várias passagens de streaming, sem bufferizar todos os
pacotes; memória e tempo continuam limitados pelos `MAX_*` do módulo.

## Testes

`tests/test_pcap_offline.py` usa apenas capturas sintéticas montadas com
`struct` (PCAP little/big-endian e nanossegundo; PCAPNG SHB/IDB/EPB, várias
interfaces e seções, `if_tsresol`). Cobre sucesso, truncation, tamanhos
inconsistentes, magic/versão/LinkType inválidos, agrupamento TCP e UDP,
janelas, limites e uma verificação com `socket.socket` substituído para
garantir que nenhuma rede é tocada.

Execução isolada:

```sh
python -m unittest tests.test_pcap_offline -v
```
