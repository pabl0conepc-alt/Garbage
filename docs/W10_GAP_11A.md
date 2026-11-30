# W10_GAP_11A — fechamento de lacunas de G-0501..G-0517

Verificação por ID de **implementação, documentação, teste, offline e
não-objetivos** no bloco G-0501..G-0517 de `orchestration/wave-3`, usando
`orchestration/w3-11a` (`git show orchestration/w3-11a:...`) como referência.
Nenhum módulo foi duplicado: as correções foram feitas em
`garbage_intel/network_packets.py`. A API pública existente não foi alterada e
nenhum documento protegido foi editado.

## Verificação por ID

| ID | Situação | Verificação |
| --- | --- | --- |
| G-0501 | OK | `pcap_offline.validate_pcap` / `iter_packets` documentados em `docs/PCAP_OFFLINE.md` e testados em `tests/test_pcap_offline.py`; não duplicados. |
| G-0502 | OK | `tcp_flow_summary` presente, documentado e testado. |
| G-0503 | OK | `udp_sessions` presente, documentado e testado; janela validada. |
| G-0504 | OK | Cobertura de sequência por direção, retransmissões e sobreposições parciais; existe teste de regressão e limites. |
| G-0505 | **corrigido** | SYN-ACK era aceito sem confirmar o SEQ do SYN (ACK arbitrário), produzindo `complete` para segmentos não relacionados. Agora exige `ack == seq_syn + 1 + payload_syn`; o ACK final também passou a considerar payload do SYN-ACK. |
| G-0506 | OK | FIN/RST contados por fluxo, `reset_observed` e `close_type` distintos; teste cobre RST vs. FIN. |
| G-0507 | OK | Opções lidas dentro do `data offset`, valores desconhecidos preservados por número; teste cobre MSS/WS/SACK/timestamps. |
| G-0508 | **corrigido** | `overlaps` era sempre vazio: as faixas eram fundidas antes da comparação. Agora sobreposições são calculadas sobre as faixas brutas e ordenadas; lacunas e `missing_bytes` continham corretos. |
| G-0509 | OK | Só reconstrói com primeiro/último fragmento, cobertura contígua e bytes sobrepostos idênticos; testes cobrem sucesso, lacuna e conflito. |
| G-0510 | **corrigido** | `dns_messages` percorria a entrada duas vezes (UDP e TCP); com iterador de uso único — inclusive `iter_packets()` — as mensagens TCP eram perdidas. A entrada validada é materializada uma vez e reutilizada nas duas passagens. |
| G-0511 | **corrigido** | Consequência de G-0510: fallback TCP após resposta `TC=1` nunca era detectado com gerador. Agora `tcp_attempts`/`tcp_fallback` são corretos. |
| G-0512 | **corrigido** | Consequência de G-0510: respostas DNS sobre TCP não entravam na comparação de TTLs. |
| G-0513 | **corrigido** | Consequência de G-0510: consultas TCP sem resposta não eram listadas. |
| G-0514 | OK | Handshakes reconstruídos de registros TLS sobre fluxos TCP, sem preencher buracos com bytes fictícios; limites `MAX_HANDSHAKE_BYTES`/`MAX_TLS_STREAM_BYTES` mantidos. |
| G-0515 | OK | Versões (incluindo `supported_versions`), suítes oferecidas/selecionadas e compressão por fluxo; teste cobre negociação completa. |
| G-0516 | OK | Extensões de cliente/servidor com tipo, nome, comprimento e valores selecionados; SNI é campo observado, sem inferência de identidade. |
| G-0517 | OK | Parser DER com comprimentos definitivos, campos obrigatórios, consistência dos algoritmos e janela de validade; somente hashes de issuer/subject, nomes não decodificados. |

## Lacunas corrigidas (regressão)

- **G-0505** — SYN-ACK com ACK incorreto era pareado ao SYN. Regressão:
  `test_g0505_synack_must_acknowledge_syn` (ACK errado → `no_synack`; SYN com
  payload exige ACK além do payload).
- **G-0508** — `overlaps` sempre `[]` após a fusão das faixas. Regressão:
  `test_g0508_overlaps_are_reported_from_raw_ranges` (faixas sobrepostas e
  faixas com lacunas).
- **G-0510..G-0513** — entrada de uso único (gerador / saída de
  `iter_packets`) era consumida na passagem UDP e esvaziada antes da passagem
  TCP. Regressões: `test_g0510_tcp_dns_survives_single_pass_capture_iterator`
  (captura PCAP sintética), `test_g0511_tcp_fallback_is_seen_from_generator`,
  `test_g0512_tcp_dns_ttls_from_generator` e
  `test_g0513_unanswered_tcp_query_from_generator`.

## Offline e não-objetivos

- `garbage_intel/network_packets.py` continua importando apenas biblioteca
  padrão (`struct`, `ipaddress`, `hashlib`, `math`, `collections`, `datetime`)
  e os módulos locais `pcap_offline`/`errors`: sem `socket`, `urllib`,
  `requests`, `subprocess`, `scapy` ou escrita de arquivos.
- Nenhuma função captura, transmite ou resolve nomes; o teste
  `test_offline_and_non_objectives_guarantees_are_kept` inspeciona o código e
  confirma que certificados expõem apenas hashes, sem decodificar sujeito ou
  emissor, e que G-0501..G-0503 não foram reimplementados.
- Limites e cotas (`MAX_REASSEMBLED_BYTES`, `MAX_FRAGMENTS_PER_GROUP`,
  `MAX_TLS_STREAM_BYTES`, `MAX_HANDSHAKE_BYTES`, `MAX_DNS_RECORDS`,
  `MAX_CERTIFICATE_BYTES`) permanecem inalterados.

## Testes

Somente os módulos afetados foram executados:

```bash
python3 -m unittest -v tests.test_w3_11a tests.test_pcap_offline tests.test_w10_gap_11a
```

53 testes OK (46 existentes + 7 de regressão), todos com bytes sintéticos em
memória.
