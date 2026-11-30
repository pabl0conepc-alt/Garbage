# W7-RESTORE-LOST — Restauração do conteúdo perdido dos merges `-s ours`

Branch: `orchestration/w7-restore-lost` (base `orchestration/wave-3` @ `9105383`).
Referência: `docs/W7_SCAN_02.md` (`orchestration/w7-scan-02`).

## Diagnóstico

Os merges `60d177c` (w3-16b), `fdc3388` (w3-16c), `26f879d` (w3-22a) e `9105383`
(w3-22b) foram feitos com `-s ours`: o diff contra o primeiro pai é vazio e
`w3-fix-conflicts` não reinseriu o conteúdo. O varredor apontou 11 arquivos
faltando, 229 definições de módulo sem contrapartida e 80 IDs `G-xxxx` sem
ocorrência em `wave-3`.

## Origem dos dados

Todo o conteúdo foi recuperado dos commits próprios das branches no repositório
`Garbage`, via `git show orchestration/<branch>:<path>`. Nenhum arquivo foi
reescrito do zero e nenhuma fonte externa foi consultada.

## Método de unificação (`reverse_static.py`)

`reverse_static.py` já continha a versão `w3-16a`. A versão `w3-16b` era uma
segunda versão do mesmo módulo e a `w3-16c` (origem `deep_static.py`) também
foi incorporada ao unificado, seguindo o critério de `docs/W3_CONFLICT_RESOLUTION.md`:

- módulo único com imports consolidados, docstrings e IDs preservados;
- colisões de nome com semântica diferente renomeadas com sufixo:
  - `w3-16b`: `SCHEMA` → `SCHEMA__w3_16b`, `_cstring` → `_cstring__w3_16b`,
    `_pe_layout` → `_pe_layout__w3_16b`;
  - `w3-16c`: `SCHEMA` → `SCHEMA__w3_16c`, `MAX_SECTIONS` →
    `MAX_SECTIONS__w3_16c`, `_Truncated`, `_first`, `_int`, `_size`, `_text`,
    `_u16`, `_u32`, `_u64`, `_u8`, `_uleb` → sufixo `__w3_16c`;
- todas as referências internas foram atualizadas; nenhuma API pública prévia
  foi removida;
- `deep_static.py` foi restaurado como módulo autônomo (inalterado), exigido
  por `tests/test_w3_16c.py`.

## Arquivos restaurados

| Arquivo | Branch de origem | Funções restauradas | IDs `G-xxxx` restaurados | Observações |
|---|---|---:|---:|---|
| `garbage_intel/reverse_static.py` | `w3-16a` + `w3-16b` + `w3-16c` | 60 (`18` públicas em 16b) + 60 (16c) = 120 | 17 (`G-0768`–`G-0784`) + 16 (`G-0785`–`G-0800`) = 33 | Unificado com 16a; 12 colisões renomeadas (`__w3_16b`/`__w3_16c`) |
| `garbage_intel/deep_static.py` | `w3-16c` | 60 (16 públicas) | 16 (`G-0785`–`G-0800`) | Módulo novo, conteúdo integral |
| `garbage_intel/ingest_pipeline.py` | `w3-22a` | 48 (24 públicas) | 22 (`G-1054`–`G-1075`) | Módulo novo, conteúdo integral |
| `garbage_intel/data_workbench.py` | `w3-22b` | 63 (35 públicas) | 25 (`G-1076`–`G-1100`) | Módulo novo, conteúdo integral |
| `docs/W3_16B.md` | `w3-16b` | — | `G-0768`–`G-0784` | Restaurado |
| `docs/W3_16C.md` | `w3-16c` | — | `G-0785`–`G-0800` | Restaurado |
| `docs/W3_22A.md` | `w3-22a` | — | `G-1054`–`G-1075` | Restaurado |
| `docs/W3_22B.md` | `w3-22b` | — | `G-1076`–`G-1100` | Restaurado |
| `tests/test_w3_16b.py` | `w3-16b` | — | — | 26 testes |
| `tests/test_w3_16c.py` | `w3-16c` | — | — | 43 testes |
| `tests/test_w3_22a.py` | `w3-22a` | — | — | 26 testes |
| `tests/test_w3_22b.py` | `w3-22b` | — | — | 28 testes |

**Totais recuperados:** 11 arquivos; 231 definições de módulo nas fontes
(229 ausentes antes da restauração — 2 auxiliares privadas de 16b já existiam no
unificado); 80 IDs `G-xxxx`; 93 funções públicas.

## Verificação

- `python3 -m unittest tests.test_w3_16a tests.test_w3_16b tests.test_w3_16c
  tests.test_w3_22a tests.test_w3_22b` → **140 testes, OK**
  (16a: 17, 16b: 26, 16c: 43, 22a: 26, 22b: 28).
- Cobertura AST: todas as funções das 4 fontes presentes nos módulos de
  destino (nome original ou sufixado); todos os 80 IDs presentes.
- Suíte completa: `python3 -m unittest discover -s tests` → **3316 testes, OK
  (34 skipped)**.
- stdlib-only, offline, sem non-goals: nenhum arquivo executado, nenhuma rede,
  nenhuma alteração em README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/
  DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS.

## Hashes SHA-256 dos módulos restaurados

```
b2d86f84836373818d7b43b999e094f35f4e7610aeff789984af8ff6a313908b  garbage_intel/reverse_static.py
632758006592e28b1071ca672595dc068d27251b6305fb75cb04b80d926fff50  garbage_intel/deep_static.py
1495b182247a098628245854bf1f269bc20920b9d9ea9afc6024f37338646e52  garbage_intel/ingest_pipeline.py
83826739273c37e5e1206afdd56a7f2f30af966a0ce6a77eb7084d1ea1c1d4a4  garbage_intel/data_workbench.py
```
