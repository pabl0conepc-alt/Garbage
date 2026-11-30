# W10_GAP_02B — fechamento de lacunas de G-0076..G-0100

Verificação por ID de **implementação, documentação, teste, offline e
não-objetivos** no bloco G-0076..G-0100 de `orchestration/wave-3`, usando
`orchestration/w3-02b` como referência. Nenhum módulo foi duplicado: as
correções foram feitas em `garbage_intel/fs_structures.py`, no mesmo módulo.
A API pública existente não foi alterada; nenhum documento protegido foi
editado.

## Verificação por ID

| ID | Situação | Verificação |
| --- | --- | --- |
| G-0076 | **corrigido** | FAT/exFAT e `render_cluster_map` presentes; documentado e testado. Corrigidos o falso loop de cadeia exFAT ao fim de cadeia (EOC) e clusters além do bitmap marcados como `free`. |
| G-0077 | **corrigido** | Catálogo HFS+ e caminhos via thread records presentes; thread record sobrescrevia tamanho/permissões/cnid do registro de arquivo. |
| G-0078 | OK | `NXSB`/`APSB` decodificados; assinatura e geometria validadas; checksums Fletcher explicitamente não verificados, conforme `docs/W3_02B.md`. |
| G-0079 | **corrigido** | Leitor e fixture usavam deslocamentos divergentes de `j_snap_metadata_val_t`; padronizados para `flags` +40, `name_len` +44 e nome UTF-8 +48. |
| G-0080 | OK | Comparação de snapshots e arquivos por caminho, com deltas determinísticos. |
| G-0081 | OK | Evidências APFS + partições correlacionadas; nenhum contêiner é reconstruído. |
| G-0082 | **corrigido** | Magics UFS1/UFS2 nos quatro deslocamentos e nos dois *endiannesses*; campos agora lidos relativamente ao magic encontrado. |
| G-0083 | **corrigido** | Importação segura de metadados ZFS; nomes com caracteres de controle/NUL agora rejeitados além de paths absolutos e `..`. |
| G-0084 | OK | Superbloco e subvolumes/snapshots por metadados ou varredura limitada de `ROOT_ITEM`. |
| G-0085 | OK | Deltas de raízes, geração, flags e UUIDs. |
| G-0086 | OK | PVD/SVD, Joliet e registros de diretório com caminhos normalizados. |
| G-0087 | OK | Boot record, validation entry e entries lidos como metadados; imagem de boot nunca carregada. |
| G-0088 | OK | AVDP, descritores de partição, volume lógico e file-set. |
| G-0089 | OK | Partições de cartão com assinaturas, lacunas e regiões não classificadas. |
| G-0090 | OK | Tabela pública de GUIDs Android-IA mapeada para funções informativas. |
| G-0091 | OK | Função provável de recuperação por GUID/nome com evidências e confiança. |
| G-0092 | OK | Espaço alocado/livre/não interpretado, lacunas e totais. |
| G-0093 | OK | Mapa por arquivo com *runs*, buracos e arquivo mais fragmentado. |
| G-0094 | OK | Agrupamento por basename preserva registros e caminhos distintos. |
| G-0095 | OK | Adicionados/removidos/comuns/alterados e aviso de origem divergente. |
| G-0096 | OK | Deltas de permissões, flags, uid/gid e mtime. |
| G-0097 | OK | Regras FS001–FS013 com severidade e assunto. |
| G-0098 | OK | JSON Lines determinístico com `record_type` por linha. |
| G-0099 | **corrigido** | O catálogo omitia leitores públicos; passou a listar também viewer de clusters, diffs APFS/Btrfs, subvolumes e detecção de assinaturas. |
| G-0100 | OK | Onze fixtures sintéticas determinísticas; `write_fixtures()` é a única função que toca o sistema de arquivos e respeita o diretório do chamador. |

## Lacunas corrigidas (regressão)

- **G-0076** — `parse_exfat`: cadeia com mais de um cluster terminada em EOC
  era reportada como loop; clusters sem cobertura no bitmap eram reportados
  como `free`. Agora EOC encerra a cadeia sem issue e clusters não cobertos
  são `unreadable`, com issue sobre bitmap curto. Acrescentado teste direto
  da variante FAT16, listada no catálogo mas sem cobertura anterior.
- **G-0077** — `parse_hfs_catalog`: o thread record substituía o dicionário do
  CNID e perdia `size`, `permissions`, `flags` e datas. Agora o thread record
  mescla apenas parent/nome/cnid/tipo.
- **G-0079** — `list_apfs_snapshots` lia `flags` em +44 e o nome em +50, e a
  fixture escrevia `name_len` em +48; leitor e fixture agora seguem o layout
  canônico (`flags` +40, `name_len` +44, nome +48).
- **G-0082** — `parse_ufs_superblock` lia os campos a partir do início da
  região de 0/8/64/256 KiB em vez do deslocamento onde o magic foi encontrado;
  agora todos os campos são relativos ao magic.
- **G-0083** — `import_zfs_metadata` aceitava NUL e caracteres de controle em
  nomes de datasets; agora são rejeitados com reason explícito.
- **G-0099** — `parser_catalog` não listava `render_cluster_map`,
  `compare_apfs_snapshots`, `list_btrfs_subvolumes`, `compare_btrfs_trees` e
  `detect_filesystem`; entradas adicionadas com capacidades e limitações.

## Offline e não-objetivos

- O módulo importa apenas biblioteca padrão e `partition_tables`; não há
  `subprocess`, socket, `urllib`, `open()`, `mount()` ou execução de boot code.
- Nenhum parser abre, monta, grava ou executa a imagem analisada. Apenas
  `write_fixtures()` escreve, e somente no diretório escolhido pelo chamador.
- Limites (`MAX_CLUSTERS`, `MAX_NODES`, `MAX_FILES`, `MAX_DEPTH`, `MAX_SCAN`,
  `MAX_PARTITIONS`) e os avisos de leitura parcial foram mantidos.

## Testes

Somente os módulos afetados foram executados:

```bash
python3 -m unittest -v tests.test_w3_02b tests.test_w10_gap_02b
```

50 testes OK (40 existentes + 10 de regressão). Os novos testes usam apenas
bytes sintéticos construídos em memória e as fixtures do próprio módulo.
