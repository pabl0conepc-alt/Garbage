# W10_GAP_11C — fechamento de lacunas de G-0535..G-0550

Verificação por ID de **implementação, documentação, teste, offline e
não-objetivos** no bloco G-0535..G-0550 de `orchestration/wave-3`, usando
`orchestration/w3-11c` como referência (`git show orchestration/w3-11c:...`).
Nenhum módulo foi duplicado: as correções foram feitas no próprio
`garbage_intel/capture_review.py`. A API pública existente não foi alterada e
nenhum documento protegido foi editado.

## Verificação por ID

| ID | Situação | Verificação |
| --- | --- | --- |
| G-0535 | OK | `icmp_summary` documentado, testado e sem payload; direções semânticas e limites de endpoints presentes. |
| G-0536 | **corrigido** | Documentado/testado, mas relatórios IGMPv3 (tipo 0x22) liam o grupo em `body[4:8]` (record_type/reservado/contagem) em vez dos registros de grupo. Agora cada registro é lido em `+4`, com fontes ignoradas e aviso de registro truncado. |
| G-0537 | OK | Varredura de registros TLS em claro por fluxo, indicadores e limitações (TLS 1.3, ECH, sem reassemblagem/chaves) documentados e testados. |
| G-0538 | **corrigido** | Normalização TSV e detecção por `#fields` presentes; `truncated` era `True` mesmo quando a entrada tinha exatamente `max_records`. Agora só sinaliza corte quando existe outro registro. |
| G-0539 | **corrigido** | Agrupamento por `signature_id` presente; `first_seen`/`last_seen` podiam ficar invertidos com eventos fora de ordem e `truncated` era falso positivo no limite exato. Corrigidos mínimo/máximo dos timestamps e sinalização de corte. |
| G-0540 | **corrigido** | Correlação preserva eventos individuais e `unassociated`; não havia limite de registros no iterável. Agora respeita `MAX_RECORDS` (100.000), como o restante do bloco. |
| G-0541 | OK | Índice bidirecional TCP/UDP com `only_a`/`only_b`/`common` e contagens; testado. |
| G-0542 | OK | Agrupamento por interface (ID PCAPNG com fallback de linktype) e lacunas ordenadas; testado. |
| G-0543 | OK | Contagem de fora de ordem, saltos, intervalo plausível (2000–2100) e relógios divergentes; testada. |
| G-0544 | **corrigido** | Filtros nomeados validados antes da leitura e aplicados em uma passada; a entrada de pacotes não respeitava os limites de 64 MiB/100.000 registros. Agora ambos são impostos antes da consulta. |
| G-0545 | **corrigido** | Campos tipados e `truncated` corretos; herda o mesmo limite de entrada de G-0544 e mantém a rejeição de tipos inválidos. |
| G-0546 | **corrigido** | CSV, JSON e Parquet mínimo presentes; chaves de fluxo longas escapavam do limite de 4096 caracteres no JSON (e qualquer valor textual arbitrário podia escapar). Todos os valores de texto agora são limitados antes da exportação. |
| G-0547 | **corrigido** | SHA-256/SHA-512 e tamanhos presentes; um caminho local de arquivo maior que 64 MiB era tratado como texto e o caminho era hashed no lugar do arquivo. Agora o tamanho é verificado e a leitura falha com `ValidationError`. |
| G-0548 | OK | Cobertura reconhecida/não reconhecida por versão IP, com taxa e limitações; testada. |
| G-0549 | OK | Pseudônimos determinísticos e estáveis por `mapping`/`seed`; blocos públicos/documentação intactos; testado. |
| G-0550 | OK | Quatro amostras PCAP determinísticas com endereços RFC 5737/3849, validadas e sem download; testadas. |

## Lacunas corrigidas (regressão)

- **G-0536** — `_igmp_groups` interpretava relatórios de associação v3 como
  v1/v2; cada `Group Record` (tipo, reservado, contagem de fontes, grupo) é
  agora percorrido, com múltiplos grupos contados e fontes puladas.
- **G-0538 / G-0539** — `truncated` passou a refletir a existência real de
  registros além de `max_records`, não apenas o número igual ao limite.
- **G-0539** — `first_seen` era o primeiro timestamp visto e não o mais antigo;
  agora `first_seen`/`last_seen` são `min`/`max` de todos os eventos do grupo.
- **G-0540 / G-0544 / G-0545** — limites globais do bloco aplicados também a
  iteráveis de tuplas e a `correlate_eve`, além do limite de tamanho da captura
  em bytes.
- **G-0546** — `_normalize_flows` limita todos os valores textuais a
  `MAX_FIELD_CHARS`, cobrindo JSON e Parquet além do CSV.
- **G-0547** — paths locais existentes são sempre lidos como arquivo; acima de
  `MAX_INPUT_BYTES` a operação é rejeitada em vez de hashar o texto do path.
  Erros de leitura também viram `ValidationError`.

## Offline e não-objetivos

- O módulo continua usando apenas biblioteca padrão e o leitor existente
  `pcap_offline.py`; não há socket, subprocess, download, DNS, scapy ou
  execução de ferramentas externas.
- Nenhuma função devolve payload ou captura tráfego; `build_sanitized_capture`
  gera bytes em memória e `export_flow_metadata` só escreve em caminho local
  explicitamente fornecido. Nenhuma amostra de PCAP é reescrita.
- Sem reconstrução de streams, descriptografia, correlação de identidades ou
  ação sobre redes de terceiros. Limites de 64 MiB, 100.000 registros, 10.000
  resultados, 64 filtros e 4096 caracteres permanecem explícitos.

## Testes

Somente os módulos afetados foram executados:

```bash
python3 -m unittest -v tests.test_w3_11c tests.test_w10_gap_11c
```

47 testes OK (37 existentes + 10 de regressão), todos offline. Os novos testes
usam bytes sintéticos, timestamps fixos e arquivos temporários esparsos.

## Commit

`HASH_PLACEHOLDER`
