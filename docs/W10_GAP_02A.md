# W10 — fechamento de lacunas do bloco G-0051..G-0075 (área 02)

Branch: `orchestration/w10-w3-02a`. Base: `orchestration/w3-02a`
(`8c7ce27`), comparada por `git show` — nenhum merge foi realizado.

## Método

1. Inventário por ID com `git show orchestration/w3-02a:...` (módulos, documentos
   e testes) e verificação de que o worktree contém o mesmo conteúdo.
2. Para cada ID: implementação, documento, teste, respeito ao modo offline e
   não-objetivos explícitos. A guarda automatizada
   `tests/test_w10_gap_02a.py::OfflineAndCoverageTests` reproduz essa matriz.
3. Correção das lacunas encontradas **nos módulos existentes** —
   `garbage_intel/partition_tables.py` e `garbage_intel/filesystem_layout.py`.
   Nenhum módulo novo, nenhuma duplicação, nenhuma API removida.
4. Somente os testes afetados foram executados.

Nenhum documento protegido foi alterado (README, TESTING, ARCHITECTURE,
API_REFERENCE, ROADMAP, DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT_CSINT,
DEVELOPMENT_STATUS).

## Matriz por ID

`PT` = `docs/PARTITION_TABLES.md` / `tests/test_partition_tables.py`;
`FL` = `docs/W3_02A.md` / `tests/test_w3_02a.py`; `GAP` =
`tests/test_w10_gap_02a.py`.

| ID | Implementação | Doc | Teste | Offline e não-objetivos | Estado |
| --- | --- | --- | --- | --- | --- |
| G-0051 | `partition_tables.parse_mbr` | PT | PT + GAP | MBR primário apenas; EBR fora de escopo; boot code never executed | OK |
| G-0052 | `partition_tables.parse_gpt` | PT | PT + GAP | CRC de cabeçalho/array; nenhum sistema de arquivos é interpretado | OK |
| G-0053 | `partition_tables.parse_gpt` / `partition_report` | PT | PT + GAP | `image_size` é autoritativo; buffers curtos não inferem tamanho | OK |
| G-0054 | `filesystem_layout.classify_regions` | FL | FL + GAP | Só bytes fornecidos; nada é montado; nenhuma leitura implícita | OK |
| G-0055 | `identify_efi_content`, `sniff_filesystem` | FL | FL + GAP | PE por magic bytes; conteúdo nunca executado; nomes validados | corrigido |
| G-0056 | `parse_lvm2`, `parse_lvm_text` | FL | FL + GAP | Sem ativação de VG/LV; texto `contents` analisado como dados | corrigido |
| G-0057 | `parse_md_superblock` | FL | FL + GAP | Somente metadados; nenhum array é montado ou reconstruído | corrigido |
| G-0058 | `parse_ext` (superbloco/grupos) | FL | FL + GAP | Somente leitura; nenhuma gravação em imagem | OK |
| G-0059 | `parse_ext` (inodes) | FL | FL + GAP | Timestamps/`i_size_high` descriptivos; sem interpretação de conteúdo | corrigido |
| G-0060 | `parse_ext_journal` | FL | FL + GAP | **Sem replay**; transações apenas resumidas | OK |
| G-0061 | `parse_extent_tree`, `parse_ext` | FL | FL + GAP | Árvore limitada por `max_nodes`; extents não inicializados marcados | corrigido (teste) |
| G-0062 | `parse_ext` (`deleted`) | FL | FL + GAP | Metadados sobreviventes; nenhuma recuperação de arquivo | OK |
| G-0063 | `parse_ntfs` (MFT) | FL | FL + GAP | Fixups aplicados em memória; nenhuma reparação da imagem | OK |
| G-0064 | `parse_ntfs` (atributos) | FL | FL + GAP | Runlist relativa; corridas esparsas distinguidas | corrigido (teste) |
| G-0065 | `parse_ntfs` (`alternate_data_streams`) | FL | FL + GAP | Nomes e tamanhos apenas; dados dos streams não são lidos | OK |
| G-0066 | `parse_usn_journal` | FL | FL + GAP | V2/V3/V4 com layouts próprios; nenhum journal é modificado | corrigido |
| G-0067 | `parse_ntfs_logfile` | FL | FL + GAP | `partial=True`; sem reconstrução de tabelas ou replay | corrigido |
| G-0068 | `parse_ntfs` (`hard_links`) | FL | FL + GAP | Agrupamento por registro; nenhuma fusão de registros | OK |
| G-0069 | `parse_ntfs` (`reparse_points`) | FL | FL + GAP | Destinos UTF-16 textuais; sem resolução de links | OK |
| G-0070 | `parse_refs` | FL | FL + GAP | `partial=True`; sem B+trees, objetos ou recuperação | OK |
| G-0071 | `parse_fat` | FL | FL + GAP | Cadeias validadas; `fat_area` agora documentado no relatório | corrigido |
| G-0072 | `parse_fat` (VFAT) | FL | FL + GAP | Nomes longos associados por checksum/ordem; sem carve | OK |
| G-0073 | `parse_fat` (`orphan_chains`) | FL | FL + GAP | Cadeias órfãs apenas descritas | OK |
| G-0074 | `parse_exfat` | FL | FL + GAP | Bitmap expandido; sem aplicação de tabela upcase | OK |
| G-0075 | `find_sparse_and_unallocated` | FL | FL + GAP | Só descrições já decodificadas; nenhum dado é lido ou carveado | OK |

## Lacunas corrigidas

| IDs | Lacuna constatada | Correção | Teste de regressão |
| --- | --- | --- | --- |
| G-0054/G-0055 | `efi_names` inválido só levantava `TypeError` se houvesse partição EFI com bytes; a validação dependia do conteúdo da imagem | `_validate_names()` valida listas de `str` na entrada de `identify_efi_content` e `classify_regions` | `test_g0055_efi_names_validated_without_efi_partition` |
| G-0056 | `parse_lvm_text` é público e documentado, mas não tinha chamada nominal em nenhum teste | sem alteração de API; cobertura direta de blocos aninhados, listas, escapes e tipo inválido | `test_g0056_parse_lvm_text_is_public_and_nested` |
| G-0057 | `docs/W3_02A.md` cita `dev_roles`; o relatório só trazia `role_slots` | `member["dev_roles"]` como alias de `role_slots` (sem remover a chave antiga) | `test_g0057_dev_roles_matches_role_slots` |
| G-0059 | `i_size_high` documentado mas não preservado no inode | campo `i_size_high` com o valor bruto; `size` continua incluindo os bits altos | `test_g0059_i_size_high_and_extra_epoch_bits` |
| G-0061 | Extents não inicializados nunca eram afirmados em teste | sem mudança de comportamento; fixture com bit `0x8000` | `test_g0061_uninitialized_extent_is_flagged_not_allocated` |
| G-0064/G-0075 | A fixture antiga terminava a runlist no primeiro `0x00`; a distinção de corrida esparsa pelo `parse_ntfs` não era exercitada | nova imagem NTFS mínima com `alocado / esparso / alocado`; Integração com `find_sparse_and_unallocated` | `test_g0064_sparse_run_survives_the_mft_parser` |
| G-0066 | Registros V3 eram descartados (offsets de nome 56/58) e V4 era lido com campos de nome inexistentes; doc promete V2/V3/V4 | layouts por versão (refs 64/128 bits), V4 com `remaining_extents`/`number_of_extents`/`extent_size`/`extents`, `partial=True`, sem fabricar nome/timestamp | `test_g0066_usn_v3_is_decoded_with_128_bit_layout`, `test_g0066_usn_v4_extents_are_not_mistaken_for_a_name` |
| G-0067 | `record_header_length` era lido e descartado (`max(data_offset, 0)` era no-op) | campos `record_header_length`/`page_data_offset` no relatório e aviso para valores implausíveis | `test_g0067_logfile_restart_area_fields_are_validated` |
| G-0071 | `docs/W3_02A.md` descreve `fat_area`, ausente no relatório | resumo limitado (`offset`, `sectors`, `length_bytes`, `sha256`) em `parse_fat` | `test_g0071_fat_area_summary` |
| Todos | Nenhuma guarda automática ligava ID → implementação → documento → teste → offline | guardas AST + presença de IDs nos documentos/testes | `test_every_id_has_implementation_doc_and_test`, `test_modules_do_not_perform_io_or_spawn_processes` |

Observações:

- G-0051..G-0053 permanecem integralmente em `partition_tables.py`; nenhuma
  função foi duplicada em `filesystem_layout.py`.
- As mudanças são acrescentativas: nenhuma chave pública existente foi
  removida e nenhuma assinatura mudou.
- `parse_usn_journal` mantém o comportamento V2 anterior (mesmos offsets e
  tipos de `file_reference`/`parent_reference`); V3/V4 passam a expor também
  `file_reference_hex`/`parent_reference_hex` para os IDs de 128 bits.

## Testes executados

```sh
python3 -m unittest -q tests.test_w10_gap_02a tests.test_w3_02a tests.test_partition_tables
# Ran 59 tests ... OK
```

Somente esses três módulos de teste foram executados, conforme a missão.

## Hashes SHA-256 (arquivos alterados)

```
89da12a7679ac79f8dc6d73e169920524ab490b1ed8ad48d61a688d5fe75f383  garbage_intel/filesystem_layout.py
5e937b1ca5f60e5ce1b5fdcdce8b5155219075ca4c16a4e12c9816c57bed2b9b  tests/test_w10_gap_02a.py
```
