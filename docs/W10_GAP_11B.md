# Lacunas W10 — bloco G-0518..G-0534 (`orchestration/wave-3`)

Base verificada: `orchestration/wave-3` em `9105383` (idêntico a
`orchestration/w3-11b` para módulo, teste e documento: SHA-256 do módulo
`f59880565498bbc8adf3178d3e1d1119ceff5f3cc236f44bba152593583242a1`).
Método: leitura de `git show orchestration/w3-11b:...`, auditoria por ID e
reproduções locais com capturas sintéticas; nenhuma suíte completa foi rodada.
Não foi criado módulo novo — as correções ficam em
`garbage_intel/net_protocol_forensics.py`, o único módulo deste bloco.

## Verificação por ID

Legenda: **OK** = implementação, documento `W3_11B.md`, teste em
`test_w3_11b.py` e invariantes offline/não-objetivos conferidos; **LACUNA** =
achado reproduzido e corrigido neste branch.

| ID | Verificação | Resultado |
| --- | --- | --- |
| G-0518 | `tls_certificate_inventory`/`expired_certificates` usam `parse_certificate(der, now=...)`; certificado ainda não válido não conta como expirado; DER quebrado vira `parse_error`. | OK |
| G-0519 | ClientHello claro expõe SNI; ausência não é inventada. | OK |
| G-0520 | ECH detectado pela extensão `0xFE0D`; só o nome *outer* é reportado, carga não decifrada. | OK |
| G-0521 | Cabeçalhos HTTP/1.1 limitados por bytes/campos; corpos contados e descartados; credenciais redacionadas. | OK |
| G-0522 | Frames HPACK/HTTP/2: índice dinâmico fora da tabela levantava `IndexError`; valor sensível inserido na tabela dinâmica vazava na referência indexada. | **LACUNA** (2 achados) |
| G-0523 | QUIC long/short header, `decrypted=False`, sem chaves; heurística de porta 443 com `confidence="medium"`. | OK |
| G-0524 | Tamanhos de payload sem retenção de corpo; `body_bytes_observed`/`chunked` documentados e testados. | OK |
| G-0525 | `content_length_mismatches` com `delta`, `observed` e `body_complete`. | OK |
| G-0526 | Assinaturas com precedência e grupos `protocolo/confiança`; portas como fallback `medium`. | OK |
| G-0527 | `endpoint_pivot` com buckets validados e cells `packets`/`bytes`. | OK |
| G-0528 | `conversation_matrix` mantém direções separadas com `duration`. | OK |
| G-0529 | Sankey em texto/SVG na memória, nomes escapados; zonas declaradas pelo analista. | OK |
| G-0530 | Persistência HTTP + ACKs TCP sem payload com sequence repetido. | OK |
| G-0531 | Agrupamento BOOTP/DHCP por `xid`+MAC: o limite era aplicado *depois* de criar o grupo, deixando um 10001º grupo vazio. | **LACUNA** |
| G-0532 | Leases derivados de OFFER/ACK, renovações por ACKs repetidos; herda a correção do limite de G-0531. | OK (correção compartilhada) |
| G-0533 | ARP Ethernet/VLAN e NULL: quadros NULL com família em little-endian (pcap usual) eram descartados; cobertura de teste para VLAN/NULL ausente. | **LACUNA** |
| G-0534 | `gratuitous` usava `tpa == 0.0.0.0` (invertido em relação ao probe) e `conflicts` só aceitava replies, ignorando anúncios gratuitos em request. | **LACUNA** (2 achados) |

## Lacunas corrigidas

1. **G-0522 — HPACK malformado (W4-05-05).** `_hpack_decode()` indexava a
   tabela dinâmica sem verificar o tamanho: `b"\xff\x00"` (índice 127, tabela
   vazia) levantava `IndexError` e abortava `http2_metadata()`. Agora
   `_hpack_entry()` valida o índice e `_hpack_decode_ex()` devolve
   `undecodable_blocks`; índices inválidos em header indexado e no nome de
   literais são contados, não propagados.
2. **G-0522 — vazamento de credencial na tabela dinâmica.** O literal
   `authorization: Bearer ...` com incremental indexing era redacionado na saída,
   mas o valor bruto ficava na tabela dinâmica e reaparecia quando um bloco
   posterior referenciava o índice (`indexed=True`). A tabela agora guarda o
   valor já redacionado e a leitura indexada também aplica `_redact()`.
3. **G-0531 — limite DHCP com off-by-one (W4-05-11).** O teste
   `len(groups) > MAX_DHCP_TRANSACTIONS` ficava após `setdefault()`, criando um
   grupo vazio. O limite passa a ser verificado antes da criação: 10001
   mensagens produzem exatamente 10000 transações, todas com mensagens.
   (O subachado ARP de `MAX_ARP_RECORDS` já estava correto e permanece refutado.)
4. **G-0533 — DLT_NULL.** A família era lida só com `>I`; pcap little-endian
   (`06 00 00 00`) era ignorado. Passam a ser aceitas as duas ordens de bytes.
   VLAN (0x8100/0x88a8/0x9100) já funcionava; ganhou teste de regressão.
5. **G-0534 — gratuitous/probe.** Pelo RFC 5227 o probe tem `spa = 0.0.0.0` e
   `tpa` igual ao IP sondado; a condição antiga examinava `tpa`. Corrigido, e
   anúncios gratuitos em *request* (`spa == tpa`) agora alimentam `conflicts`
   (antes somente replies). Probes não geram conflito.

## Testes

Novo arquivo: `tests/test_w10_gap_11b.py` (8 testes de regressão, um por achado
mais cobertura de VLAN/NULL). Suítes afetadas executadas neste branch:

```
python3 -m unittest tests.test_w3_11b tests.test_w10_gap_11b
Ran 53 tests in 2.623s
OK
```

Verificação anti-tautologia: os 8 testes, executados contra os arquivos não
corrigidos de `HEAD`, produzem 5 falhas e 2 erros (7 achados detectados; o
teste de VLAN documenta cobertura antes ausente e passa na base).

## Invariantes

- **Offline**: continua somente `struct`, `ipaddress`, `math`, `re`, `html`,
  `collections`, `datetime`, `errors`, `modules.x509` e `pcap_offline`; nenhum
  socket, resolução de nomes, subprocesso, captura ao vivo ou serviço externo.
- **Não-objetivos**: nada é decifrado, nenhum nome é atribuído a pessoa, corpos
  HTTP não são guardados e cabeçalhos sensíveis (`authorization`, `cookie`,
  `set-cookie`, `proxy-authorization`, `x-api-key`) permanecem `<redacted>` em
  todos os caminhos (literal e indexado do HPACK). APIs públicas existentes
  não mudaram.
- Nenhum documento protegido foi editado (README, TESTING, ARCHITECTURE,
  API_REFERENCE, ROADMAP, DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT*,
  DEVELOPMENT_STATUS); nenhum merge foi feito.

## Hashes (SHA-256, conteúdo final)

| Artefato | Hash |
| --- | --- |
| `garbage_intel/net_protocol_forensics.py` | `ab08ecae8cfd8bad45bd9a6eda12ee0b67183925f94d21479cf37feafccde270` |
| `tests/test_w10_gap_11b.py` | `74b05dd60724369a534fb0114b7c422877e8b2bca2ac454b15566d2a9aa78d22` |

Hash deste commit: `git rev-parse HEAD` em `orchestration/w10-w3-11b`
(comunicado ao orquestrador na resposta final; auto-referência evitada).

## Não duplicação

Nenhum módulo foi criado. `grep` em `garbage_intel/` confirma que as APIs deste
bloco existem apenas em `net_protocol_forensics.py`; G-0501..G-0517 continuam
em `pcap_offline.py`/`modules/x509.py` e G-0535..G-0550 em `capture_review.py`.
