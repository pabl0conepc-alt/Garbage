# W10 GAP 12A — fechamento de lacunas G-0551..G-0575 (wave-3)

Branch `orchestration/w10-w3-12a`, base `orchestration/wave-3` @ `9105383`.
Referência lida com `git show orchestration/w3-12a:...`: os arquivos do bloco
(`garbage_intel/corporate_protocols.py`, `garbage_intel/industrial_protocols.py`,
`garbage_intel/smb_parser.py`, `tests/test_w3_12a.py`, `docs/W3_12A.md`) eram
byte-idênticos aos do merge. As lacunas abaixo eram defeitos da entrega
original, não perda durante os merges.

Nenhum módulo foi duplicado: G-0551..G-0553 continuam apenas em `smb_parser.py`,
G-0554..G-0565 em `corporate_protocols.py` e G-0566..G-0575 em
`industrial_protocols.py`. `industrial_net.py` pertence ao bloco
G-0576..G-0600 e não foi tocado. Nenhum `api.py`, `web/`, `db.py`, documento
proibido ou merge.

## Verificação por ID

Legenda: **I** implementação · **D** documento/docstring com o ID · **T** teste
nominal · **O/N** offline e não-objetivos (somente stdlib, sem rede, processo,
escrita em PLC, coleta ativa, descriptografia ou geração de comandos).

| ID | Função | I | D | T | O/N | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0551 | `smb_parser.parse_smb2` | ok | **faltava o ID** | ok (`test_smb_parser`) | ok — cabeçalho fixo, corpo nunca lido | docstring + teste de metadados |
| G-0552 | `smb_parser.group_sessions` | ok | **faltava o ID** | ok | ok — IDs opacos | docstring + teste de metadados |
| G-0553 | `smb_parser.operation_counts` | ok | **faltava o ID** | ok | ok — contagem determinística | docstring + teste de metadados |
| G-0554 | `parse_nfs3` | **corrigido** | ID + rótulos | reforçado | ok — nenhum corpo de arquivo lido | verifier longo em RPC reply |
| G-0555 | `parse_nfs4` | **corrigido** | ID + rótulos | reforçado | ok — `operations_source` explícito | mesmo auxiliar RPC |
| G-0556 | `parse_kerberos` | ok | **faltava o ID** | ok | ok — parte cifrada não decodificada | docstring com o ID |
| G-0557 | `group_ldap_transactions`, `parse_ldap` | ok | **faltava o ID** | reforçado | ok — DNs/valores nunca copiados | docstring + teste direto de BER |
| G-0558 | `classify_ldap_operations` | ok | **faltava o ID** | reforçado | ok — só tipo de filtro | docstring + teste direto |
| G-0559 | `parse_rdp_negotiation` | **corrigido** | ID | reforçado | ok — `decrypted=False`, cookie não retido | RDP4 (bitmask zero) nomeado |
| G-0560 | `parse_ssh_banner`, `parse_ssh_algorithms` | ok | **faltava o ID** | ok | ok — cleartext, nenhum KEX executado | docstrings com o ID |
| G-0561 | `inventory_ftp` | ok | **faltava o ID** | ok | ok — `arguments_recorded=False` | docstring com o ID |
| G-0562 | `detect_ftps` | ok | **faltava o ID** | ok | ok — `decrypted=False` | docstring com o ID |
| G-0563 | `parse_smtp_ehlo` | ok | **faltava o ID** | ok | ok — capacidades anunciadas apenas | docstring com o ID |
| G-0564 | `parse_starttls` | ok | **faltava o ID** | ok | ok — nenhum TLS iniciado | docstring com o ID |
| G-0565 | `detect_legacy_plaintext` | **corrigido** | ID | reforçado | ok — assinaturas passivas | linha de status HTTP/1.0 |
| G-0566 | `parse_modbus_tcp` | ok | **faltava o ID** | ok | ok — `values_recorded=False` | docstring com o ID |
| G-0567 | `catalog_modbus_functions` | ok | **faltava o ID** | ok | ok — `generates_commands=False` | docstring com o ID |
| G-0568 | `summarize_modbus_units` | ok | **faltava o ID** | ok | ok — só intervalos observados | docstring com o ID |
| G-0569 | `parse_dnp3` | ok | **faltava o ID** | ok | ok — CRC não recalculado (documentado) | docstring com o ID |
| G-0570 | `find_dnp3_gaps` | ok | **faltava o ID** | ok | ok — limites validados | docstring com o ID |
| G-0571 | `parse_opcua`, `group_opcua_sessions` | **corrigido** | ID | reforçado | ok — negociação cifrada não aberta | SequenceHeader no fim do OPN |
| G-0572 | `describe_opcua_security` | ok | **faltava o ID** | ok | ok — `decrypted=False` | docstring com o ID |
| G-0573 | `parse_bacnet` | ok | **faltava o ID** | reforçado | ok — nada é anunciado | docstring + teste de SNET |
| G-0574 | `list_bacnet_services` | ok | **faltava o ID** | reforçado | ok — `active_discovery=False` | docstring + teste de contagem |
| G-0575 | `parse_s7comm` | ok | **faltava o ID** | reforçado | ok — sem ordens de leitura/escrita | docstring + teste ACK_DATA cru |

## Lacunas corrigidas

1. **G-0554 / G-0555 — verifier RPC longo descartado.** Em `_rpc_message()`
   (reply), o tamanho do verifier era conferido *depois* de avançar o ponteiro,
   com o teste `length > len(message) - offset`. Um verifier ocupando mais da
   metade do restante do quadro fazia o reply inteiro ser devolvido como
   `None`, mesmo com todos os bytes presentes. Agora o limite é verificado
   contra os bytes restantes antes do avanço, espelhando o ramo de CALL.
2. **G-0559 — RDP4 nunca era nomeado.** A tabela `_RDP_PROTOCOLS` inclui
   `0x00000000: "RDP4"`, mas o filtro `value & bit` nunca seleciona o bit zero;
   um pedido RDP4 virava `"0x00000000"`. O caso zero passa a emitir `RDP4`.
   RDP5 e as demais combinações permanecem iguais.
3. **G-0565 — linha de status HTTP/1.0 invisível.** A assinatura exigia um
   espaço antes de `HTTP/1.0`, combinando só com linhas de pedido
   (`GET / HTTP/1.0`); `HTTP/1.0 200 OK` não era detectado. Passou a ser uma
   regex de linha que cobre pedido e resposta, com um único resultado por linha.
4. **G-0571 — sequence/request de OPN lidos no deslocamento errado.** O
   `SequenceNumber`/`RequestId` era lido em `offset + 4`, logo após o
   `SenderCertificate`, ignorando o `ReceiverCertificateThumbprint` e o
   próprio certificado. Com certificado presente, o resultado eram bytes do
   certificado. Como o SequenceHeader é os últimos 8 bytes da mensagem OPN,
   passa a ser lido dali; `certificate_present` continua vindo do comprimento
   do `SenderCertificate`. Sem certificado os valores também são corretos.
5. **(D) rastreabilidade por ID e rótulos determinísticos.** As 27 funções
   públicas dos três módulos agora citam seu ID na docstring (G-0556 e
   G-0558 também em `parse_ldap`). `docs/W3_12A.md` passou a descrever os
   formatos reais dos rótulos: decimal para NFS/Modbus e `0xNN` para
   DNP3/OPC UA/BACnet/S7comm.

## Testes de regressão

`tests/test_w10_gap_12a.py` — 19 testes:

- 2 de metadados (ID em todas as docstrings e cobertura dos 25 IDs);
- 8 de comportamento (G-0554, G-0555, G-0559 ×2, G-0565 ×2, G-0571 ×2);
- 7 nominais antes indiretos (G-0557, G-0558, G-0571 agrupamento, G-0573
  SNET, G-0574 contagem, G-0575 ACK_DATA cru e rótulos desconhecidos);
- 2 de fronteira (AST sem imports/chamadas de rede ou processo; funções do
  bloco não duplicadas nos três módulos).

Com os módulos originais de `orchestration/w3-12a`, 8 desses testes falham;
com as correções, todos passam.

Executados somente os testes afetados:

```
python3 -m unittest tests.test_w3_12a tests.test_smb_parser tests.test_w10_gap_12a
# Ran 56 tests — OK (26 + 11 + 19)
```

Nenhuma suíte completa foi executada.

## Hashes SHA-256

```
f2c36d10ce22da6a98912be9f857527ac82fa1c26ef0a175120ef95bf0fd7923  garbage_intel/corporate_protocols.py
c141897c185350737dc54fae1edb0f0c03da36cc854bb828ccfbbfac51c3f608  garbage_intel/industrial_protocols.py
ed6c0c10f9bed033d3f5772810e57266337b382be28017acdfeefa31d69c7daa  garbage_intel/smb_parser.py
7700286beeef168267b740e44dff541b4660d18fefabff15c768cdffaf4d7882  tests/test_w10_gap_12a.py
82ce2a2d0b3daee468e69dc475000cadc01e1c2c5f6166112d1775166ffb5390  docs/W3_12A.md
```
