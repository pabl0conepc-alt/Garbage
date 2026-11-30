# W6 FIX 10 — consistência dos módulos unificados Wave 3

Branch: `orchestration/w6-fix-10`. Base: `orchestration/w3-fix-conflicts`
(commit `9105383`). Escopo: os 7 módulos unificados listados na missão
(`cloud_posture`, `vuln_lifecycle`, `supply_chain`, `detection_lifecycle`,
`data_governance`, `static_triage`, `operator_workbench`).stdlib-only,
offline; nenhum documento proibido foi editado.

## Verificação realizada

Análise AST (sem executar os módulos) e comparação com as 17 versões de origem
presentes no histórico git (`orchestration/w3-09a..w3-23c`):

| Verificação | Resultado |
|---|---|
| Renomes `__w3_XXy` presentes no código | 33 (conferem com o doc) |
| `__all__`: entradas inexistentes | 0 |
| Funções/classes de origem ausentes no unificado | 0 (768 funções + 204 classes) |
| Funções extras/órfãs | apenas o dispatcher `export_package` (documentado) |
| Referências internas quebradas por rename | 0 (contagem de chamadas por versão idêntica à origem) |
| Imports `from garbage_intel.<módulo> import X` com nome inexistente | 0 |
| IDs `G-xxxx` de origem ausentes | 0 (312 IDs) |
| Renomes ausentes em `docs/W3_CONFLICT_RESOLUTION.md` | 0 |

Observação: `_CONTAINER_KEYS__w3_09b` e `VERSION__w3_23b` não são chamados,
mas também não eram chamados nas versões de origem — são constantes preservadas
intencionalmente, não funções órfãs introduzidas pelo merge.

## Inconsistência corrigida

- `garbage_intel/detection_lifecycle.py`: `'export_package__w3_18b'` constava
  duas vezes em `__all__` (na lista principal e no `__all__.extend([...])`).
  Removida a entrada redundante da lista principal; as duas variantes
  (`export_package__w3_18a`, `export_package__w3_18b`) continuam exportadas
  pelo `extend`, e o dispatcher público `export_package` permanece intacto.

## Testes

Adicionado `tests/test_w3_consistency.py` (4 testes): valida `__all__`
(resolução e unicidade), definição única de cada rename, presença de todos os
renomes no documento de conflitos e validade dos imports nos `test_w3_*.py`.

Comando executado (somente testes destes módulos):

```
python3 -m unittest tests.test_w3_09a tests.test_w3_09b tests.test_w3_09c \
  tests.test_w3_13b tests.test_w3_13c tests.test_w3_14a tests.test_w3_14b \
  tests.test_w3_17a tests.test_w3_17b tests.test_w3_17c \
  tests.test_w3_18a tests.test_w3_18b tests.test_w3_21a tests.test_w3_21b \
  tests.test_w3_23a tests.test_w3_23b tests.test_w3_23c \
  tests.test_w3_consistency
```

Resultado: **537 testes, OK** (533 originais + 4 novos).

## Hashes SHA-256 finais

```
6f0b916040f12ba630422031a8b762b207054df977b7e5cab1fe5e1ee0977fcb  garbage_intel/cloud_posture.py
95aafb0b36d46c797bf642ba38719f8d5c298273c61e8d693156f3f6feb3980b  garbage_intel/vuln_lifecycle.py
557cdaa71129beb241a5e5d02599abcb7bc450c581aea1d1b01e14831ba66e6d  garbage_intel/supply_chain.py
98133948acb28cf258df6a5f89563777bb4db05473f1427b2616cc33aaa9e73b  garbage_intel/detection_lifecycle.py
d200fbb9572ba73902e67d79e3f96dc3c01e832c28ea7835bdb01976b0a2e119  garbage_intel/data_governance.py
2c6b5bb309ed8678638918cb621b4a3cbacda5e2a5dd3bcfabe667961c5b0500  garbage_intel/static_triage.py
a7af61ebf31057850f396e9944b6745537f7bed3a1687f34accd053b6ae0cae6  garbage_intel/operator_workbench.py
```
