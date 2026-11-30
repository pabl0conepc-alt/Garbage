# W10 — fechamento de lacunas do bloco G-0326..G-0350 (W3-07B)

Auditoria feita sobre `orchestration/wave-3`. A árvore deste bloco estava
**idêntica** a `orchestration/w3-07b` nos três arquivos canônicos
(`garbage_intel/mobile_backup.py`, `tests/test_w3_07b.py`, `docs/W3_07B.md`),
conferido por `git show orchestration/w3-07b:...` + `sha256sum` antes de qualquer
alteração. Nenhum módulo foi duplicado: G-0301..G-0303 permanecem em
`garbage_intel/mobile_artifacts.py`, G-0304..G-0325 em
`garbage_intel/mobile_diagnostics.py` e G-0326..G-0350 em
`garbage_intel/mobile_backup.py`.

Legenda: **OK** = verificado; **corrigido** = lacuna encontrada e fechada neste
commit. "Offline" significa somente biblioteca padrão, dados já em memória ou
diretório de backup fornecido pelo operador (leitura), sem rede, subprocesso,
execução de amostra ou gravação em disco/dispositivo.

## Matriz por ID

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0326 | `parse_backup_info`, `mask_identifier` | `W3_07B.md` | `test_w3_07b.py` + gaps | OK | `masked_identifiers`, `identifier_fields_ignored`, `read_only` | OK |
| G-0327 | `index_backup_files`, `compare_backups` | idem | `test_w3_07b.py` + gaps | OK | índice comparado sem ler conteúdo | **corrigido**: `compare_backups` não declarava `content_read`/`read_only` |
| G-0328 | `inspect_sqlite_bundle` | idem | idem | OK | `sql_executed=False`, apenas assinatura de 16 bytes | OK |
| G-0329 | `parse_connectivity_report` | idem | idem | OK | `addresses_returned=False` | OK |
| G-0330 | `parse_mdm_log` | idem | idem | OK | valores sensíveis viram `[redacted]`; linhas não são ecoadas | OK |
| G-0331 | `parse_app_inventory` | idem | `test_w3_07b.py` + gaps | OK | `personal_content_returned=False` | **corrigido**: falta de declaração de não-objetivo na saída |
| G-0332 | `compare_mdm_policies` | idem | `test_w3_07b.py` + gaps | OK | `policies_applied=False`, diff só de valores declarados | **corrigido**: saída não dizia que nada é aplicado |
| G-0333 | `validate_mobileconfig` | idem | idem | OK | `applied=False`, `signature_verified=False` | **corrigido**: `signed` indicava presença do blob, sem declarar que não há verificação |
| G-0334 | `inventory_system_extensions`, `inventory_vpn_profiles` | idem | idem | OK | `applied=False`, `server_hostnames_returned=False` | OK |
| G-0335 | `inventory_certificates` | idem | idem | OK | `key_material_returned=False`, nomes de sujeito/emitente ausentes | OK |
| G-0336 | `parse_installation_records` | idem | idem | OK | `read_only=True`, apenas metadados de pacote | OK |
| G-0337 | `catalog_notifications` | idem | idem | OK | exige `authorized=True`; `content_returned=False` | OK |
| G-0338 | `analyze_locale_timezone` | idem | idem | OK | `geographic_inference=False`; tzdata ausente ⇒ `unresolved` | OK |
| G-0339 | `summarize_location_metadata` | idem | idem | OK | `coordinates_returned=False`, `individual_tracking=False` | OK |
| G-0340 | `coverage_report` | idem | idem | OK | `read_only=True`, cobertura não prova conteúdo | OK |
| G-0341 | `classify_access` | idem | idem | OK | `decryption_attempted=False`, keychain fora de escopo | OK |
| G-0342 | `import_backup_readonly` | idem | idem | OK | `device_write_operations=0`, `network_operations=0` | OK |
| G-0343 | `prepare_parser_context` | idem | idem | OK | `device_writes=0`, parsers ordenados antes de executar | OK |
| G-0344 | `supported_formats`, `FORMAT_CATALOG` | idem | idem | OK | `network_access=False`, limitações documentadas por formato | OK |
| G-0345 | `parse_network_config` | idem | idem | OK | `credentials_returned=False`, `network_operations=0` | OK |
| G-0346 | `parse_sim_report` | idem | idem | OK | `ocr_performed=False`, identificadores mascarados | OK |
| G-0347 | `parse_device_identity` | idem | idem | OK | `unnecessary_identifiers_collected=False`, allowlist de campos | OK |
| G-0348 | `tests/test_w3_07b.py` | idem | fuzz determinístico (26 testes) | OK | entradas sintéticas; nenhuma amostra real | OK |
| G-0349 | `mask_report` | idem | `test_w3_07b.py` + gaps | OK | entrada não modificada; sem tabela reversa; verificações estruturais | OK |
| G-0350 | `export_mobile_results` | idem | idem | OK | `read_only=True`, `device_writes=0`, retorna string e não grava arquivo | OK |

## Lacunas encontradas e correções

1. **G-0327 (contrato de leitura)** — `compare_backups()` comparava apenas o
   índice, mas não declarava esse limite. Agora devolve `content_read=False` e
   `read_only=True`, com o limite registrado na docstring.
2. **G-0331 (não-objetivo de conteúdo pessoal)** — `parse_app_inventory()`
   devolve apenas identificadores/versões de pacote, mas não o declarava. Agora
   inclui `personal_content_returned=False` e `read_only=True`.
3. **G-0332 (políticas declaradas ≠ aplicadas)** — `compare_mdm_policies()`
   agora devolve `policies_applied=False` e `read_only=True`, alinhado à
   descrição "diff de políticas declaradas".
4. **G-0333 (assinatura ≠ verificação)** — a saída trazia `signed=True` quando
   havia um blob `Signature`, sem campo que indicasse que nenhuma verificação
   criptográfica foi feita (a doc exclui material de confiança externo). Agora
   devolve `signature_verified=False`; o valor da assinatura continua ausente
   da saída.
5. **Dimensões da auditoria** — o suíte original cobria os parsers, mas não
   garantia cobertura documental por ID, fronteira offline (AST), ausência de
   duplicação nos módulos móveis vizinhos e um não-objetivo explícito por ID.
   `tests/test_w3_07b_gaps.py` cobre essas quatro dimensões como regressão.
6. **Nenhuma lacuna de implementação ou offline** — não faltavam funções, não
   havia imports de terceiros, chamadas de rede/subprocesso, escrita em disco
   nem módulos duplicados.

## Testes de regressão

`tests/test_w3_07b_gaps.py` (15 testes) verifica:

- presença dos 25 IDs em `docs/W3_07B.md` e neste documento, com G-0348
  marcado como suíte de teste e G-0349 verificado estruturalmente;
- as 27 funções públicas existem apenas em `mobile_backup`, sem duplicar
  `mobile_artifacts` (G-0301..G-0303) ou `mobile_diagnostics` (G-0304..G-0325);
- AST do módulo: apenas imports da biblioteca padrão; nenhuma chamada de rede,
  subprocesso, `eval`/`exec`, método de escrita ou `open` com modo de escrita;
- sentinela de não-objetivo por ID implementado (24 IDs), incluindo os quatro
  casos corrigidos, e estabilidade/irreversibilidade de `mask_report` (G-0349).

Comando executado (somente suítes afetadas):

```bash
python3 -m unittest tests.test_w3_07b tests.test_w3_07b_gaps -v
```

Resultado: **41 testes, OK** (26 originais + 15 de regressão), sem rede, sem
dispositivo real e sem gravação de artefatos fora do diretório temporário da
suíte.

O hash do commit desta correção é informado no relatório final da subtarefa.
