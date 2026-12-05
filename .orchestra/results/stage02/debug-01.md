# D01 — ETAPA 002 (Fase B): desambiguação de nomes públicos

## Objetivo

Corrigir as 5 falhas preexistentes em `tests/test_w6_fix_07.py` sem enfraquecer
ou remover testes. As classes já existiam com os nomes novos; o problema era a
presença de aliases de compatibilidade com os nomes ambíguos antigos, que o
teste exige que não existam (`assertFalse(hasattr(module, old))`).

## Estado inicial (reprodução)

`python3 -m unittest tests.test_w6_fix_07 -q` → 26 testes, 5 falhas, todas em
`test_old_ambiguous_names_are_gone_and_new_names_are_exported`:

- `garbage_intel.supply_chain` ainda expunha `Dependency`
- `garbage_intel.ir_dossier` ainda expunha `Dependency`
- `garbage_intel.hunt_timeline` ainda expunha `HuntEvent`
- `garbage_intel.hunt_workbench` ainda expunha `HuntEvent`
- `garbage_intel.ir_dossier` ainda expunha `Statement`

## Alterações

### Módulos (escopo principal)

- `garbage_intel/ir_dossier.py`
  - Removidos os aliases `Dependency = OperationalDependency` e
    `Statement = DossierStatement`.
  - `__all__`: removidos `"Dependency"` e `"Statement"` (mantidos
    `"OperationalDependency"` e `"DossierStatement"`).
- `garbage_intel/supply_chain.py`
  - Removido o alias `Dependency = SbomDependency`.
  - `__all__`: removido `'Dependency'` (mantido `'SbomDependency'`).
  - A classe `SbomDependency` (G-0680) já era a definição canônica; nenhuma
    lógica foi alterada.
- `garbage_intel/hunt_timeline.py`
  - Removido o alias `HuntEvent = TimelineEvent`.
  - `__all__`: removido `"HuntEvent"` (mantido `"TimelineEvent"`).
- `garbage_intel/hunt_workbench.py`
  - Removido o alias `HuntEvent = WorkbenchEvent`.
  - `__all__`: removido `"HuntEvent"` (mantido `"WorkbenchEvent"`).
  - O alias não ambíguo `IndexEntry = HuntIndexEntry` foi preservado.

Nenhuma assinatura, comportamento ou conjunto de campos de dataclass foi
modificado — somente a remoção dos nomes ambíguos e a atualização de `__all__`.

### Testes dedicados (escopo permitido: "only if required")

A remoção dos aliases quebrou dois testes dedicados que ainda referenciavam os
nomes antigos. Foram feitas apenas renomeações nos pontos de referência, sem
alterar asserções nem enfraquecer os testes:

- `tests/test_w10_gap_14b.py` (testes dedicados do bloco `supply_chain.py`):
  `REQUIRED_IDS["Dependency"]` → `REQUIRED_IDS["SbomDependency"]` e 3 chamadas
  `sc.Dependency(...)` → `sc.SbomDependency(...)` (G-0682, G-0683, G-0684).
- `tests/test_w10_gap_19c.py` (testes dedicados do bloco `hunt_workbench.py`):
  na lista de API pública preservada, `"HuntEvent"` → `"WorkbenchEvent"`.

## Verificação de importadores

- `garbage_intel/**`: nenhum importador dos nomes antigos como classe/símbolo.
  As únicas ocorrências restantes de `"Statement"` em
  `garbage_intel/cloud_audit.py:470` e
  `garbage_intel/cloud_posture.py:394,423,424` são chaves de política IAM
  (`policy.get("Statement")`), não aliases de modelo — fora de escopo e sem
  necessidade de alteração.
- `tests/**`: nenhum importador restante dos nomes ambíguos antigos como símbolo
  de classe; os dois testes dedicados que os usavam foram atualizados acima.
- Documentação (fora do escopo de edição e sem impacto em código/ Testes):
  referências históricas aos aliases permanecem em `docs/W3_19A.md:32`,
  `docs/W3_19C.md:12`, `docs/W10_GAP_19C.md:43`,
  `docs/W13_FINAL_MERGE.md:28-30,58-59`. `docs/W6_FIX_07.md` e
  `docs/W8_FIX_01.md` já descrevem a remoção como estado desejado. Nenhum outro
  agente precisa alterar código fora do escopo para esta correção.

## Comandos e saída exata

```
$ python3 -m unittest tests.test_w6_fix_07 -q
----------------------------------------------------------------------
Ran 26 tests in 0.012s

OK
```

```
$ python3 -m compileall -q garbage_intel tests
$ echo "compileall exit: $?"
compileall exit: 0
```

Verificação adicional dos testes relacionados (incluindo os dois testes
dedicados atualizados):

```
$ python3 -m unittest tests.test_w10_gap_14b tests.test_w10_gap_19c tests.test_w3_14b tests.test_w3_19c tests.test_w3_19a tests.test_w3_20a -q
----------------------------------------------------------------------
Ran 139 tests in 4.386s

OK
```

Verificação adicional de toda a suíte (`python3 -m unittest discover -s tests
-q`, saída filtrada com `tail -50`): não concluiu em 300 s e foi encerrada por
`SIGTERM` (exit 143). As 50 linhas capturadas continham apenas logs de servidor
HTTP (`garbage-api: ...`), sem linhas `FAIL:`/`ERROR:`/`Ran`/`FAILED`; portanto
essa execução é inconclusiva e **não** é usada como evidência de sucesso. Os
comandos obrigatórios e os testes dedicados relacionados passaram conforme
acima.

Conferência direta das APIs (saída resumida): para os 5 pares
(`ir_dossier`/`Statement`→`DossierStatement`, `ir_dossier`/`Dependency`→
`OperationalDependency`, `supply_chain`/`Dependency`→`SbomDependency`,
`hunt_timeline`/`HuntEvent`→`TimelineEvent`, `hunt_workbench`/`HuntEvent`→
`WorkbenchEvent`), `hasattr(module, old) == False`,
`hasattr(module, new) == True`, `new in module.__all__ == True` e
`old in module.__all__ == False`.

## Status

Concluído: as 5 falhas de `tests/test_w6_fix_07.py` foram eliminadas pela
correção dos módulos-fonte, sem alterar o arquivo de teste alvo. Nenhum
importador de código fora do escopo precisa de atualização; apenas referências
documentais históricas (listadas acima) permanecem, fora do escopo.
