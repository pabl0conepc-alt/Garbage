# W10-GAP-16B — fechamento de lacunas G-0768..G-0784 (wave-3)

Branch `orchestration/w10-w3-16b`, base `orchestration/wave-3` @ `9105383`.
Escopo: bloco 16B (análise estática profunda de binários) do catálogo. Para
cada ID foram conferidos **(a)** implementação, **(b)** documento/docstring,
**(c)** cenário nominal em teste, **(d)** módulo offline/somente leitura e
**(e)** não-objetivos (sem execução, verificação criptográfica, resolução de
caminho ou rede).

## Diagnóstico

Os merges `60d177c` (w3-16b) e `fdc3388` (w3-16c) em `wave-3` foram feitos com
`-s ours`: nada do bloco 16B chegou ao tronco. O conteúdo canônico foi
recuperado de `git show orchestration/w3-16b:...` e, para o módulo unificado,
de `git show orchestration/w7-restore-lost:...` (conforme
`docs/W7_RESTORE_LOST.md`). Nenhum arquivo foi reescrito do zero e nenhum
módulo foi duplicado.

**Lacunas encontradas (todas por perda no merge, não por defeito de código):**

1. `garbage_intel/reverse_static.py` em `wave-3` continha apenas a versão
   `w3-16a` (G-0754..G-0767); faltavam as 18 funções públicas de 16B.
2. `docs/W3_16B.md` ausente.
3. `tests/test_w3_16b.py` ausente (26 testes).

Correção: restauração dos três arquivos, adotando o `reverse_static.py`
**unificado** de `w7-restore-lost` (hash idêntico ao registrado em
`docs/W7_RESTORE_LOST.md`) para preservar os renomes de colisão
`__w3_16b`/`__w3_16c`. As APIs públicas de 16A não foram alteradas.

## Auditoria por ID

`I` = implementação, `D` = doc/docstring, `T` = teste nominal, `O` = offline,
`N` = não-objetivos. `rest.` = restaurado neste commit.

| ID | Função pública | I | D | T | O | N |
| --- | --- | --- | --- | --- | --- | --- |
| G-0768 | `analyze_authenticode` | rest. | rest. | rest. | ok | ok |
| G-0769 | `compare_pe_imports` (+ `pe_imports`) | rest. | rest. | rest. | ok | ok |
| G-0770 | `pe_delay_imports` | rest. | rest. | rest. | ok | ok |
| G-0771 | `pe_relocations` | rest. | rest. | rest. | ok | ok |
| G-0772 | `pe_resources` | rest. | rest. | rest. | ok | ok |
| G-0773 | `pe_manifests` | rest. | rest. | rest. | ok | ok |
| G-0774 | `pe_subsystem_consistency` | rest. | rest. | rest. | ok | ok |
| G-0775 | `macho_segments` | rest. | rest. | rest. | ok | ok |
| G-0776 | `macho_fat_compare` | rest. | rest. | rest. | ok | ok |
| G-0777 | `macho_entitlements` | rest. | rest. | rest. | ok | ok |
| G-0778 | `macho_code_signature` | rest. | rest. | rest. | ok | ok |
| G-0779 | `macho_libraries` | rest. | rest. | rest. | ok | ok |
| G-0780 | `macho_rpaths` | rest. | rest. | rest. | ok | ok |
| G-0781 | `compare_debug_uuid` | rest. | rest. | rest. | ok | ok |
| G-0782 | `import_dwarf_symbols` | rest. | rest. | rest. | ok | ok |
| G-0783 | `index_strings` | rest. | rest. | rest. | ok | ok |
| G-0784 | `entropy_windows` | rest. | rest. | rest. | ok | ok |

Evidência comum de `O`/`N` (AST de `reverse_static.py`): imports apenas
`csv`, `hashlib`, `io`, `json`, `math`, `platform`, `zipfile`, `re`, `struct`,
`collections`, `typing`, `plistlib` (local), `xml.etree.ElementTree` (local) e
`.reverse_export`; nenhum de `http`/`os`/`pathlib`/`requests`/`shutil`/
`socket`/`subprocess`/`urllib.request`, nenhuma chamada a `open`/`exec`/
`eval`/`system`/`popen`/`urlopen`. Todos os relatórios são mapas limitados e
serializáveis; certificados são lidos como estrutura DER (`verified` nunca é
afirmado), paths de dylib/rpath são apenas classificados, nunca resolvidos, e
DWARF é lido de bytes fornecidos.

## Renomes preservados (unificação w7)

- 16A mantém `SCHEMA`, `_cstring` e `_pe_layout` com os nomes originais.
- 16B mantém `SCHEMA__w3_16b`, `_cstring__w3_16b`, `_pe_layout__w3_16b`.
- 16C mantém `SCHEMA__w3_16c`, `MAX_SECTIONS__w3_16c`, `_Truncated__w3_16c`
  e os demais auxiliares sufixados `__w3_16c`.
- Nenhuma função pública existente foi removida ou teve assinatura alterada.

## Teste de regressão

`tests/test_w10_gap_16b.py` (6 testes) guarda: presença e docstring com o ID
para os 17 IDs; cenário nominal serializável por função (schema
`garbage-reverse-static/1`); preservação dos renames; varredura AST de imports
e chamadas proibidas; presença dos 17 IDs em `docs/W3_16B.md` e dos 26 testes
em `tests/test_w3_16b.py`; e ausência de veredito de confiança em
`analyze_authenticode` (somente estrutura).

## Execução (somente testes afetados)

```
python3 -m unittest tests.test_w3_16a tests.test_w3_16b tests.test_w10_gap_16b
# Ran 49 tests — OK (17 + 26 + 6)
```

Hashes SHA-256 dos arquivos alterados:

```
b2d86f84836373818d7b43b999e094f35f4e7610aeff789984af8ff6a313908b  garbage_intel/reverse_static.py
5c143e7b3a665556031d44eb5419c1b6fde0c445eb859a957ad41038706cef6d  docs/W3_16B.md
a3246cec3f40bcfe4ad0ef16cbacba75bf51499b5cd7d418b1f5909c51958d7e  tests/test_w3_16b.py
acd0ea839fc85dffe713f5497d3a8ebc845ca8d159513d2a27ad75b005fcae24  tests/test_w10_gap_16b.py
```

Documentos protegidos (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
`ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT_CSINT`,
`DEVELOPMENT_STATUS`) não foram editados. `api.py`, `web/`, `db.py` e demais
módulos/testes não foram tocados. Commit sem merge.
