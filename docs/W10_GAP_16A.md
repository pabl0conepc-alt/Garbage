# W10 — fechamento de lacunas: bloco G-0751..G-0767 (wave-3)

Branch: `orchestration/w10-w3-16a`. Base: `9105383db004739b5937dcc0fcab69a887e0d873`
(`orchestration/wave-3`). Referências lidas via `git show`:
`orchestration/w3-16a:garbage_intel/reverse_static.py`,
`orchestration/w3-16a:tests/test_w3_16a.py`,
`orchestration/w3-16a:docs/W3_16A.md` e
`orchestration/w7-restore-lost:garbage_intel/reverse_static.py`.
Nenhum merge; nenhum documento protegido alterado; nenhum módulo duplicado.

Antes das edições, os cinco arquivos do bloco (`reverse_export.py`,
`reverse_static.py`, `test_reverse_export.py`, `test_w3_16a.py`, `W3_16A.md`)
eram byte-idênticos à referência `w3-16a` (por exemplo `reverse_static.py`
`4996037e42e7325fbefd162280fce7ddf236fae4b4627f9433442876e34cd79a`).

## Método

Para cada ID foram verificados: **(a)** implementação, **(b)** docstring da API
pública citando o ID, **(c)** cenário nominal, **(d)** módulo offline/somente
stdlib e aderência aos não-objetivos (nada é executado, descomprimido, enviado à
rede, nenhuma identidade é registrada e nenhuma assinatura é validada
criptograficamente).

## Auditoria por ID

| ID | (a) Implementação | (b) Docstring ID | (c) Nominal | (d) Offline / não-objetivos | Ajuste |
| --- | --- | --- | --- | --- | --- |
| G-0751 | `reverse_export.export_for_ghidra` | **faltava** | OK (`test_exports_hashes_format_architecture_and_sections`) | OK — metadados já coletados; nada é revertido, executado ou enviado | Docstring + teste nominal |
| G-0752 | `import_ghidra_json`, `import_ghidra_csv` | **faltava nos dois** | OK (19 testes em `test_reverse_export`) | OK — só JSON/CSV trazidos pelo analista | Docstrings + teste nominal |
| G-0753 | `map_functions_to_offsets` | **faltava** | OK (`test_maps_addresses_to_file_offsets`) | OK — usa apenas a tabela de seções fornecida; nada é estimado | Docstring + teste nominal |
| G-0754 | `import_xrefs`, `xrefs_for_function` | faltava em `xrefs_for_function` | OK (`test_xrefs_from_json_and_function_records`) | OK — relatório externo; nenhum disassembler é executado | Docstring + teste nominal |
| G-0755 | `import_annotations` | OK | OK | OK — copia texto/endereço/escopo; campos de autoria ignorados | Nenhum |
| G-0756 | `compare_function_maps` | OK (`G-0756/G-0757`) | OK | OK — pareamento só por nome/offset declarados | Nenhum |
| G-0757 | `function_layout_changes` | OK | OK | OK — deltas apenas do que foi pareado | Nenhum |
| G-0758 | `import_binary_diff`, `summarize_binary_diff` | faltava em `summarize_binary_diff` | OK (`test_binary_diff_regions_and_summary`) | OK — regiões do diff externo, sem executar nada | Docstring + teste nominal |
| G-0759 | `index_symbols` | OK | OK | OK — lê bytes ou relatório; `MAX_SYMBOLS` aplicado também no corte final | Nenhum |
| G-0760 | `compare_import_tables` | OK | OK | OK — compara tabelas declaradas; não inventa símbolos | Nenhum |
| G-0761 | `elf_relocations` | OK | OK | OK — bytes em memória, nomes resolvidos só quando há tabela de símbolos | Nenhum |
| G-0762 | `elf_security_sections` | OK | OK | **Lacuna de implementação**: DT_FLAGS declarado bastava para afirmar `binding_now_requested` | **Corrigida** + teste de regressão |
| G-0763 | `elf_dynamic` | OK | OK | OK — nomes não resolvidos viram `notes`, nunca inferidos | Nenhum |
| G-0764 | `elf_segment_anomalies` | OK | OK | OK — só descreve sobreposições/alinhamentos declarados | Nenhum |
| G-0765 | `elf_notes` | OK | OK | OK — build ID é reportado, nunca validado | Nenhum |
| G-0766 | `pe_data_directories` | OK | OK | OK — `MAX_DIRECTORIES` e nota quando há mais entradas | Nenhum |
| G-0767 | `pe_authenticode` | OK | OK | OK — catálogo externo nunca fundido; OIDs DER sem `verified` | Nenhum |

## Lacunas corrigidas

1. **Doc defasada (b):** seis símbolos públicos não citavam seu ID —
   `export_for_ghidra` (G-0751), `import_ghidra_json`/`import_ghidra_csv`
   (G-0752), `map_functions_to_offsets` (G-0753), `xrefs_for_function`
   (G-0754) e `summarize_binary_diff` (G-0758). Todos passaram a abrir a
   docstring com `G-xxxx —`. `tests/test_w10_gap_16a.py` falha se alguma tag
   for removida.
2. **G-0762 — `DT_FLAGS` sem `DF_BIND_NOW`:** `elf_security_sections` usava
   `item["tag"] in (24, 30)`, de modo que a simples presença de `DT_FLAGS`
   (tag 30) marcava `relro.binding_now_requested=True`, mesmo com valor
   `DF_ORIGIN` (`0x1`) e nenhum `DF_BIND_NOW` (`0x8`). O módulo já tinha a
   regra correta em `elf_dynamic()['bind_now']`; os dois resultados agora
   concordam (tag 24 = DT_BIND_NOW; tag 30 = bit 8; tag `0x6FFFFFFB` = bit 1).
   Regressão: `test_g0762_dt_flags_without_bind_now_is_not_claimed` — falha no
   código original (`True is not false`) e passa após a correção.
3. **Testes nominais (c):** `tests/test_w10_gap_16a.py` contém um cenário de
   sucesso por ID (17 testes), além do teste de docstrings, do teste AST de
   offline e da regressão acima (20 no total).
4. **(d) verificado automaticamente:** AST dos dois módulos não contém imports
   de `subprocess`, `socket`, `http`, `os`, `pathlib`, `shutil`, `requests` ou
   `urllib`, nem chamadas a `open`/`exec`/`eval`. Nenhuma assinatura pública
   mudou; G-0751..G-0753 continuam em `reverse_export.py` e são reutilizados
   por `reverse_static.py`, sem duplicação de módulo.

A versão unificada de `orchestration/w7-restore-lost` foi usada apenas como
referência: as três funções alteradas em `reverse_static.py` têm corpo idêntico
nas duas versões, e nenhum símbolo `__w3_16b`/`__w3_16c` foi tocado (os 212
renomes da versão unificada permanecem intactos).

## Verificação

Comandos executados (somente testes afetados pelo bloco):

```
python3 -m unittest tests.test_reverse_export tests.test_w3_16a tests.test_w10_gap_16a
# Ran 56 tests — OK (19 + 17 + 20)
```

Hashes SHA-256 dos arquivos alterados:

```
2b21ee42ad19a240644d506adbd9587b563b4c13415952297d6158bcf82ec896  garbage_intel/reverse_export.py
6d63c1909b9e9737b2a48236683dc7805587d0552920a1cd0590fb6447576747  garbage_intel/reverse_static.py
b75a17d9a7a24698a08b0f0db7e9ae8850beaa463df49aff5137e80a8af3ffbe  tests/test_w10_gap_16a.py
```

Documentos protegidos (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
`ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`,
`DEVELOPMENT_STATUS`) não foram editados. Nenhuma api/web/db foi tocada.
