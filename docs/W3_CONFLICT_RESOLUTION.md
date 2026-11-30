# Resolução de conflitos Wave 3 — módulos duplicados

Branch: `orchestration/w3-fix-conflicts`. Base:arquivos publicados em `orchestration/wave-3` e nas branches de trabalho `w3-XXa/b/c`.

## Critérios aplicados

- Arquivo único por módulo, com imports consolidados (sem duplicatas), todas as constantes e **todas** as funções públicas e privadas das versões de origem.
- Docstrings, comentários com IDs `G-xxxx` e corpos das funções preservados textualmente; quando um identificador colidia com semântica diferente, a versão posterior foi renomeada com sufixo `__w3_XXy` e todas as referências internas foram atualizadas.
- Nenhuma API pública existente foi removida. Funções idênticas em duas versões foram mantidas uma única vez.
- stdlib-only, offline, sem leitura de rede, credenciais ou arquivos fora do conjunto fornecido pelo operador.
- Documentos `docs/W3_*.md` e testes `tests/test_w3_*.py` de versões distintas foram **todos** mantidos, cada um com seu nome original.

## Quadro-resumo

| Módulo unificado | Versões de origem | Funções preservadas | IDs `G-xxxx` | Renomes | Testes | Resultado |
|---|---|---:|---:|---:|---|---|
| `garbage_intel/cloud_posture.py` | `w3-09a`, `w3-09b`, `w3-09c` | 144 | 49 (G-0401..G-0450) | 9 | `test_w3_09a/09b/09c` (99) | OK |
| `garbage_intel/vuln_lifecycle.py` | `w3-13b`, `w3-13c` | 89 | 33 (G-0618..G-0650) | 1 | `test_w3_13b/13c` (63) | OK |
| `garbage_intel/supply_chain.py` | `w3-14a`, `w3-14b` | 136 | 49 (G-0651..G-0700) | 3 | `test_w3_14a/14b` (58) | OK |
| `garbage_intel/detection_lifecycle.py` | `w3-18a`, `w3-18b` | 115 (114 das versões + 1 dispatcher) | 49 (G-0851..G-0900) | 4 + 1 dispatcher | `test_w3_18a/18b` (64) | OK |
| `garbage_intel/data_governance.py` | `w3-21a`, `w3-21b` | 59 | 36 (G-1001..G-1037) | 2 | `test_w3_21a/21b` (83) | OK |
| `garbage_intel/static_triage.py` | `w3-17a` (`malware_triage.py`), `w3-17b`, `w3-17c` | 110 | 49 (G-0801..G-0850) | 7 | `test_w3_17a/17b/17c` (79) | OK |
| `garbage_intel/operator_workbench.py` | `w3-23a`, `w3-23b` (`workbench.py`), `w3-23c` | 115 | 47 (G-1101..G-1150) | 7 | `test_w3_23a/23b/23c` (87) | OK |
| **Total** | 17 versões em 7 módulos | **768** | 312 IDs distintos | 33 | **533 testes** | **OK** |

O módulo `malware_triage.py` (origem de `w3-17a`) e o módulo `workbench.py` (origem de `w3-23b`) permanecem no repositório, inalterados, para não quebrar importações existentes; suas funções também foram incorporadas aos arquivos unificados.

## Renomes documentados

Renome = colisão de nome com semântica diferente. Constantes idênticas foram fundidas sem sufixo.

### `cloud_posture.py`
- `w3-09b`: `_MAX_ITEMS`, `_MAX_NEST`, `_CONTAINER_KEYS`, `_SENSITIVE_PORTS`, `_text` → sufixo `__w3_09b`.
- `w3-09c`: `_MAX_ITEMS`, `_first`, `_text_list`, `_parse_time` → sufixo `__w3_09c`.

### `vuln_lifecycle.py`
- `w3-13c`: `_text` → `_text__w3_13c`.

### `supply_chain.py`
- `w3-14b`: `_text` → `_text__w3_14b`, `_Record` → `_Record__w3_14b`, `ComponentChange` → `ComponentChange__w3_14b`.

### `detection_lifecycle.py`
- `w3-18b`: `MAX_TEXT` → `MAX_TEXT__w3_18b`, `_text` → `_text__w3_18b`, `_digest` → `_digest__w3_18b`.
- `export_package`: as duas implementações foram preservadas como `export_package__w3_18a` (G-0868) e `export_package__w3_18b` (G-0900). O nome público `export_package` passou a ser um dispatcher que reconhece a chamada com `registry=` / lista de regras (18a) e a chamada com `package, tests=, output_dir=` (18b).
- `DetectionLifecycleError` é uma única classe compartilhada (`ValueError`): as duas versões tinham apenas docstrings diferentes, sem divergência de comportamento.

### `data_governance.py`
- `w3-21b`: `_text` → `_text__w3_21b`, `_canonical` → `_canonical__w3_21b`.

### `static_triage.py`
- `w3-17b`: `MAX_SECTIONS`, `MAX_RESOURCE_ENTRIES`, `_bytes` → sufixo `__w3_17b`.
- `w3-17c`: `MAX_INPUT_BYTES`, `_bytes`, `_text`, `_sha256` → sufixo `__w3_17c`.

### `operator_workbench.py`
- `w3-23b`: `VERSION`, `_text`, `_digest`, `_inline` → sufixo `__w3_23b`.
- `w3-23c`: `_text`, `_mapping`, `_sequence` → sufixo `__w3_23c`.

## Verificação

- Cobertura de identificadores: para cada uma das 17 versões de origem, todos os IDs `G-xxxx`, todas as funções de módulo e todas as classes estão presentes no arquivo unificado (nome original ou sufixado).
- Testes direcionados: `python3 -m unittest tests.test_w3_09a ... tests.test_w3_23c` → **533 testes, OK**.
- Suíte completa: `python3 -m unittest discover -s tests` → **3055 testes, OK (34 skipped)**.

## Hashes SHA-256 dos módulos finais

```
6f0b916040f12ba630422031a8b762b207054df977b7e5cab1fe5e1ee0977fcb  garbage_intel/cloud_posture.py
95aafb0b36d46c797bf642ba38719f8d5c298273c61e8d693156f3f6feb3980b  garbage_intel/vuln_lifecycle.py
557cdaa71129beb241a5e5d02599abcb7bc450c581aea1d1b01e14831ba66e6d  garbage_intel/supply_chain.py
ff15139a6fe3cad714b946de592eae49d0e471da45de1a1defadd9c246d018e8  garbage_intel/detection_lifecycle.py
d200fbb9572ba73902e67d79e3f96dc3c01e832c28ea7835bdb01976b0a2e119  garbage_intel/data_governance.py
2c6b5bb309ed8678638918cb621b4a3cbacda5e2a5dd3bcfabe667961c5b0500  garbage_intel/static_triage.py
a7af61ebf31057850f396e9944b6745537f7bed3a1687f34accd053b6ae0cae6  garbage_intel/operator_workbench.py
```
