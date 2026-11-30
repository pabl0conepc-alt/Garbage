# W10 GAP 01A — lacunas do bloco G-0001..G-0017

Branch `orchestration/w10-w3-01a`, base `orchestration/wave-3` (idêntica a
`orchestration/w3-01a` para os arquivos deste bloco). Para cada ID foram
conferidos: **(a)** implementação, **(b)** docstring da API pública citando o
ID, **(c)** cenário nominal, **(d)** módulo offline/stdlib e não-objetivos.
Nenhum módulo foi duplicado: `forensic_acquisition.py` continua sendo o único
lar de G-0001/G-0002/G-0006..G-0017 e `acquisition.py` permanece com
G-0003/G-0004/G-0005.

## Auditoria

| ID | (a) Implementação | (b) Docstring | (c) Nominal | (d) Offline / não-objetivos | Ajuste |
| --- | --- | --- | --- | --- | --- |
| G-0001 | `acquire_bitwise()`, `AcquisitionTool` | OK | OK | OK — stream do chamador, ferramenta explícita, sem subprocess | Nenhum; limite de não executar binário preservado |
| G-0002 | `SourceSnapshot`, `preflight_source()` | **faltava o ID** | OK | OK — apenas declaração do operador, nenhum dispositivo aberto | Docstring + teste nominal |
| G-0003 | `AcquisitionSource` (`acquisition.py`) | OK | OK | OK | IDs em `AcquisitionMetadata`/serializadores + teste nominal |
| G-0004 | `AcquisitionSource` (geometria) | OK | OK | OK | Teste nominal e de geometria inválida |
| G-0005 | `parse_partition_table()`, `PartitionTable` | **faltava o ID em `parse_partition_table()`** | OK | OK — bytes em memória, sem filesystem | Docstring + teste nominal MBR |
| G-0006 | `inspect_e01()`, `E01Metadata`, `E01SegmentInfo` | **faltava o ID nas classes** | OK | OK — metadados apenas; examinador descartado | Docstrings + teste nominal |
| G-0007 | `inspect_aff4()` | OK | OK | OK — ZIP em memória, chunks não descomprimidos | Teste nominal |
| G-0008 | `describe_segment()`, `inspect_raw_segments()`, `ImageSegment` | **faltava o ID em `describe_segment()`/classe** | OK | OK — bytes em memória | Docstrings + teste nominal |
| G-0009 | `rebuild_from_manifest()` | OK | OK | OK — peça ausente nunca inventada | Teste nominal |
| G-0010 | `to_json()`, `from_json()`, `AcquisitionManifest` | **faltava o ID nos três** | OK | OK — JSON determinístico, sem rede | Docstrings + teste nominal |
| G-0011 | `AcquisitionManifest.operator_id` | **faltava o ID na classe** | Só negativo | OK — token opaco, sem e-mail/CPF/perfis | Docstring + teste nominal |
| G-0012 | `Authorization` | OK | Só indireto | OK — identificador e escopo declarados | Teste nominal direto |
| G-0013 | `KINDS`, `AcquisitionManifest.kind` | **faltava o ID na classe** | Só indireto | OK — tipos validados | Docstring + teste nominal para os 3 tipos |
| G-0014 | `validate_image_size()` | OK (doc ampliada) | OK | OK | **Bug corrigido** + 2 testes de regressão |
| G-0015 | `acquire_bitwise()`, `verify_block_hashes()`, `BlockDigest`, `BlockHashes` | **faltava o ID nas classes** | OK | OK — duas leituras, sem tocar a origem | Docstrings + teste nominal |
| G-0016 | `hash_segments()`, `hash_stream()`, `digest_set_from_segments()`, `DigestSet`, `SegmentDigest` | **faltava o ID em 4 símbolos** | OK | OK — SHA-256 e SHA-512, sem arquivos | Docstrings + teste nominal |
| G-0017 | `build_unreadable_report()`, `SectorRange`, `UnreadableSectors` | **faltava o ID nas classes** | OK | OK — limites pela geometria, sem diagnóstico de dispositivo | Docstrings + teste nominal |

## Correções aplicadas

1. **Doc defasado (b):** todos os 29 símbolos públicos de
   `garbage_intel/forensic_acquisition.py` agora citam o ID correspondente,
   incluindo as classes de dados que só eram citadas no cabeçalho do módulo.
   Em `garbage_intel/acquisition.py`, `parse_partition_table()` cita G-0005 e
   `AcquisitionMetadata`/`to_json()`/`from_json()` citam G-0003..G-0005.
   Um teste de metadados falha se alguma dessas tags for removida.
2. **Bug óbvio em G-0014:** `difference_bytes` era `None` quando a diferença
   vinha da geometria (sem capacidade declarada), embora a razão citasse o
   valor; e uma cópia lógica maior que a origem era descrita como
   "smaller". Agora a diferença é calculada contra a referência que gerou o
   status (capacidade declarada primeiro, depois geometria) e a nota usa
   "smaller"/"larger" conforme o sinal. Dois testes de regressão cobrem os
   dois casos.
3. **Testes nominais ausentes (c):** `tests/test_w10_gap_01a.py` contém um
   cenário de sucesso por ID (17 testes), incluindo G-0011/G-0012/G-0013,
   que antes tinham apenas casos negativos ou indiretos.
4. **(d) verificado automaticamente:** AST do módulo não contém imports de
   `subprocess`, `socket`, `http`, `os`, `pathlib`, `shutil`, `requests` ou
   `urllib.request`, nem chamadas a `open`/`exec`/`eval`. Nenhuma API pública
   existente mudou assinatura ou comportamento, exceto o bug de G-0014.

As partes documentadas em `docs/W3_01A.md` como parciais permanecem intencionais e dentro
dos não-objetivos: G-0001 não executa ferramentas externas, G-0006/G-0007 não
descomprimem chunks de imagem.

## Verificação

Comandos executados (somente testes afetados):

```
python3 -m unittest tests.test_acquisition tests.test_w3_01a tests.test_w10_gap_01a
# Ran 95 tests — OK (19 + 54 + 22)
```

Hashes SHA-256 dos arquivos alterados:

```
573a9d0247cb35e490aae809da4bbfc9aa19080ab93a6ed39404a8e2fd631baf  garbage_intel/forensic_acquisition.py
f5190f2ced4b2b1e5953b500de8bf47169d685626af611bab4876bcfc823424c  garbage_intel/acquisition.py
c2b51f0c49f5ccdf2f6afa47a63deb9c2db4efb0f85e94d15bd5c247db07b0da  tests/test_w10_gap_01a.py
```

Documentos protegidos (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
`ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`,
`DEVELOPMENT_STATUS`) não foram editados. Nenhuma api/web/db foi tocada.
