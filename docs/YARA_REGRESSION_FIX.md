# Correção da regressão YARA: `match_count == 0`

## Sintoma

`tests.test_yara.StorageTests.test_enabled_sets_run_on_new_analyses` falhava
com `AssertionError: 0 != 1` em `analysis["yara"]["match_count"]` quando a
suíte era executada por um harness que alimenta o Python via stdin (por exemplo
`python - <<'PY' ...` ou um runner embarcado). Executado como
`python -m unittest tests.test_yara`, o mesmo teste passava — o que explicou a
falha intermitente após a integração das correções de debug da Onda 1.

## Causa raiz

`yara_engine.run_isolated()` sempre usa o contexto `multiprocessing` com
`start_method="spawn"`. O `spawn` **reimporta o módulo `__main__` no processo
filho**. Nesses harnesses, `__main__.__file__` vale um caminho pseudo (por
exemplo `<stdin>`) que não existe em disco; `spawn.prepare()` então encerra o
filho com `FileNotFoundError` antes de executar `_isolated_worker`.

O filho nunca envia resultados pelo `Pipe`. `run_isolated()` interpreta a
ausência de saída como timeout e devolve, para cada ruleset,
`matches=[]` e `error="scan stopped after 20 s"`. Consequência:
`scan_with_enabled()` reporta `match_count == 0` — sem nenhuma exceção que
denuncie o problema. A causa não era o motor de regras, o cache de compilação
da Onda 2 nem `modules/file_intel.py`.

Reprodução mínima (antes da correção):

```bash
python - <<'PY'
import unittest
suite = unittest.defaultTestLoader.loadTestsFromName(
    'tests.test_yara.StorageTests.test_enabled_sets_run_on_new_analyses')
unittest.TextTestRunner().run(suite)
PY
# AssertionError: 0 != 1
```

## Correção

Em `garbage_intel/modules/yara_engine.py`:

* Novo auxiliar `_main_module_is_importable()` detecta se o `spawn` consegue
  reimportar o `__main__` (por nome de módulo ou por um arquivo real).
* Novo auxiliar `_start_isolated()` oculta temporariamente um
  `__main__.__file__` não importável apenas durante `process.start()`, fazendo
  o `spawn` ignorar o *fixup* do módulo principal. O alvo do worker está em
  `yara_engine`, um módulo importável, e não depende de estado do `__main__`.
* Um `threading.Lock` protege essa janela para scanners concorrentes.
* Execuções normais (`python script.py`, `python -m unittest`) não são
  alteradas. Nenhuma dependência externa, nenhuma rede.

Em `tests/test_yara_engine_improvements.py`:

* `IsolationTests.test_worker_starts_when_main_module_is_not_importable`
  simula `__main__.__file__ = "<stdin>"` e exige que o worker devolva a
  correspondência `hit`, sem timeout e sem erro.
* `CompilationCacheTests.setUp()` passou a limpar o cache global de
  compilação: ele é process-wide e vazava entre casos de teste, fazendo
  `test_cache_is_opt_in_and_hits_are_detached` observar 5 entradas em vez de 0.

O teste original **não** foi alterado para aceitar zero.

## Verificação

```bash
python -m unittest tests.test_yara tests.test_yara_engine_improvements \
    tests.test_file_intel tests.test_file_intel_improvements -v
# Ran 58 tests ... OK

python - <<'PY'   # mesmo harness que reproduzia a falha
import unittest
names = ['tests.test_yara','tests.test_yara_engine_improvements',
         'tests.test_file_intel','tests.test_file_intel_improvements']
r = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromNames(names))
raise SystemExit(0 if r.wasSuccessful() else 1)
PY
# Ran 58 tests ... OK
```
