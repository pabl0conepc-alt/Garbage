# Depuração dos módulos offline de rede/nuvem

Escopo desta wave: `garbage_intel/pcap_offline.py`, `garbage_intel/smb_parser.py`,
`garbage_intel/cloud_audit.py`, `garbage_intel/oci_inventory.py` e seus testes/docs.
Nenhuma dependência foi adicionada e nenhuma chamada de rede existe nos módulos
ou nos testes (verificação com `socket.socket` substituído por `AssertionError`).

## Resumo

| # | Bug | Severidade | Reprodução mínima | Causa | Correção | Teste de regressão | Arquivos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | PCAPNG com segunda seção em outra ordem de bytes é recusado | Média | `shb("<")+idb("<")+epb("<")+shb(">")+idb(">")+epb(">")` → `ValidationError: invalid pcapng block length 469762048 at 28` | `_scan_pcapng` liu `block_type`/`declared` de **todos** os blocos com o endian da primeira seção e exigiu que todo SHB repetisse esse BOM | O BOM é relido em cada SHB (magic é independente de ordem) e o `endian` local é atualizado antes de ler o tamanho do bloco | `test_pcapng_sections_may_change_byte_order` | `pcap_offline.py`, `test_pcap_offline.py`, `PCAP_OFFLINE.md` |
| 2 | Gzip corrompido com bloco deflate inválido vaza `zlib.error` | Média | Arquivo com cabeçalho gzip válido e 30 bytes `0xff`: `load_cloudtrail(path)` → `zlib.error: Error -3 ...`, não `ValidationError` | `_read_bounded_json` capturava `OSError`/`EOFError`/`BadGzipFile`, mas não `zlib.error` | `zlib.error` incluído no tuple de exceções e convertido em `ValidationError` com o caminho | `test_corrupt_deflate_stream_raises_validation_error` | `cloud_audit.py`, `test_cloud_audit.py`, `CLOUD_AUDIT.md` |
| 3 | `NotAction`/`NotResource` com padrões que não casam são descartados em silêncio | Média | `expand_iam_policy({"Statement":[{"NotAction":"foo:Bar*"}]}, known_actions=["iam:GetUser","iam:DeleteUser"])` devolvia a lista inteira e `unresolved.actions == []` | O ramo de negação fazia `excluded.update(matches)` sem registrar `matches == vazio` | Padrões sem casa passam para `unresolved` e geram aviso específico; a política continua devolvendo o complemento, mas sinaliza que ele é incompleto | `test_unmatched_negation_patterns_are_not_silently_dropped` | `cloud_audit.py`, `test_cloud_audit.py`, `CLOUD_AUDIT.md` |
| 4 | ISIZE de blob gzip truncado/multi-membro era lido como lixo | Média | `gzip.compress(b"abc")[:-2]` chaveado pelo próprio digest: `layer_report(...)["layers"][1]["size_uncompressed"] == 210212` (devia ser `None`) | `_gzip_size` só conferia os 2 bytes de magic e lia os últimos 4 bytes, que num blob truncado são dados comprimidos | O membro gzip é validado com `zlib.decompressobj` (buffer de saída limitado a 64 KiB); só se houver `eof` e nenhum dado residual é que ISIZE é usado | `test_truncated_gzip_blob_does_not_report_a_bogus_isize`, `test_multimember_gzip_blob_does_not_report_last_member_isize` | `oci_inventory.py`, `test_oci_inventory.py`, `OCI_INVENTORY.md` |
| 5 | Annotation de tamanho não comprimido negativo era aceita | Baixa | `{"org.opencontainers.image.uncompressed-size": -7}` → `size_uncompressed == -7`, `total_size_uncompressed == -7` | O teste aceitava qualquer `int`, inclusive negativo, embora a mensagem dissesse "non-negative integer" | Validação explícita: `bool` e `int < 0` levantam `ValidationError` | extensão de `test_rejects_bad_uncompressed_annotation` | `oci_inventory.py`, `test_oci_inventory.py`, `OCI_INVENTORY.md` |
| 6 | Aviso de catálogo embutido (subconjunto da AWS) faltava quando a política não produzia ações | Baixa | `expand_iam_policy({"Statement":[{"NotResource":"x"}]})` → nenhum aviso sobre o catálogo curado | O aviso era condicionado a `any(item["actions"] for item in expanded)` | Aviso emitido sempre que `known_actions` não é fornecido, conforme a documentação | extensão de `test_negation_without_inventory_stays_unresolved` | `cloud_audit.py`, `test_cloud_audit.py`, `CLOUD_AUDIT.md` |
| 7 | Re-parsear cabeçalho SMB2 já normalizado trocava códigos desconhecidos por 0 | Baixa | `parse_smb2(parse_smb2(raw_com_commando_0x1234))` → `command_code == 0`, `status_code == 0` | O ramo de mapeamento usava `_COMMAND_CODES.get(label, 0)` / `_STATUS_CODES.get(label, 0)`, sem entender os rótulos determinísticos `UNKNOWN_0x...`/`STATUS_0x...` | Novo `_code_from_label` recupera o hexadecimal desses rótulos, preservando o round-trip | `test_parsed_unknown_labels_round_trip_without_losing_codes` | `smb_parser.py`, `test_smb_parser.py`, `SMB_PARSER.md` |

## Detalhes de reprodução

Os números abaixo correspondem às linhas da tabela; todos os repros usam apenas
bytes/objetos sintéticos em memória (ou arquivos temporários locais), sem rede.

1. Captura PCAPNG com duas seções: primeira little-endian, segunda big-endian.
   Antes: falha no bloco da segunda seção; depois: `sections == 2`, `packets == 2`.
2. `b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\xff" * 30` escrito em
   `TemporaryDirectory`; antes: exceção bruta; depois: `ValidationError`.
3. `NotAction: ["iam:Get*", "foo:Bar*"]` com `known_actions` próprio: o padrão
   desconhecido agora aparece em `unresolved.actions` com aviso. O mesmo vale
   para `NotResource` fora do inventário.
4. `LAYER_GZIP[:-2]` e `gzip.compress(b"first") + gzip.compress(b"second")`;
   ambos agora resultam em `size_uncompressed is None`.
5. Annotation `-7` agora levanta `ValidationError` com "non-negative integer".
6. Política sem `Action` agora inclui o aviso "curated built-in catalogue".
7. `operation_counts([first, again])` conta duas vezes `UNKNOWN_0x1234` com
   `STATUS_0xC000DEAD`, em vez de misturar com `NEGOTIATE`/`STATUS_SUCCESS`.

## Verificação

```sh
python -m unittest tests.test_pcap_offline tests.test_smb_parser \
    tests.test_cloud_audit tests.test_oci_inventory -v
```

77 testes passam (era 69; 8 novos testes, sendo 2 de verificação de ausência
de rede). Fuzz adicional com
truncamento em todos os offsets e 20.000 mutações de bytes em capturas PCAP/PCAPNG
não produziu exceção diferente de `ValidationError`.

## Categorias verificadas sem bug

- **Resolução de timestamp**: magic micro/nano do PCAP, `if_tsresol` base 10 e
  base 2, e limites de expoente estão corretos; nenhuma divergência encontrada.
- **Agrupamento de sessões TCP/UDP e de sessões SMB**: chaves bidirecionais,
  janela de inatividade e ordenação prévia conferem com a documentação.
- **Paths remotos**: `://` e UNC (`\\...`) continuam recusados; nenhum módulo
  abre socket, lê credenciais ou chama API de nuvem/registry.
- **Endianness SMB2**: cabeçalho little-endian conforme `[MS-SMB2]`; offsets e
  `struct` conferem com a tabela da documentação.
- **Divergências adicionais doc↔código**: a documentação foi ajustada onde a
  correção mudou o comportamento observável; não foram encontradas outras.

## Não-objetivos respeitados

`api.py`, `web/`, `TESTING.md`, `ARCHITECTURE.md`, `API_REFERENCE.md`,
`ROADMAP.md`, `DATABASE_SCHEMA.md`, `INSTALLATION.md` e `PLANO_OSINT.md` não
foram alterados. Nenhum merge foi realizado.
