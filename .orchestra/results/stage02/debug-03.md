# ETAPA 002 (Fase B) — Debug agent D03

## Failures assigned

`tests/test_w10_gap_24b.py` reported 2 errors and 2 failures about G-1180:

1. `CoverageMatrixTests::test_all_ids_have_callable_implementation` —
   `AttributeError: module 'garbage_intel.resilience_checks' has no attribute '_RUNNER_SOURCE'`
   (subtest `id='G-1180', symbol='rc._RUNNER_SOURCE'`).
2. `OfflineContractTests::test_isolated_runner_blocks_socket_by_contract` —
   the same missing attribute at `rc._RUNNER_SOURCE`.
3. `CoverageMatrixTests::test_all_ids_have_a_test` — subtest
   `id='G-1180', method='test_result_is_json_and_data_crosses_the_boundary'`
   failed: name not found in `tests/test_w3_24b.py`.
4. Same test, subtest
   `id='G-1180', method='test_errors_and_network_are_contained'`: name not found.

Baseline command `python3 -m unittest tests.test_w10_gap_24b -q`, trimmed to the
four failures/errors:

```
======================================================================
ERROR: test_all_ids_have_callable_implementation (tests.test_w10_gap_24b.CoverageMatrixTests.test_all_ids_have_callable_implementation) (id='G-1180', symbol='rc._RUNNER_SOURCE')
----------------------------------------------------------------------
Traceback (most recent call last):
  File "/home/pablo/Documentos/Projeto Padrão/Garbage/tests/test_w10_gap_24b.py", line 202, in test_all_ids_have_callable_implementation
    value = _resolve(symbol)
  File "/home/pablo/Documentos/Projeto Padrão/Garbage/tests/test_w10_gap_24b.py", line 176, in _resolve
    value = getattr(value, attribute)
AttributeError: module 'garbage_intel.resilience_checks' has no attribute '_RUNNER_SOURCE'

======================================================================
ERROR: test_isolated_runner_blocks_socket_by_contract (tests.test_w10_gap_24b.OfflineContractTests.test_isolated_runner_blocks_socket_by_contract)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "/home/pablo/Documentos/Projeto Padrão/Garbage/tests/test_w10_gap_24b.py", line 293, in test_isolated_runner_blocks_socket_by_contract
    self.assertIn("socket.socket = _blocked", rc._RUNNER_SOURCE)
                                              ^^^^^^^^^^^^^^^^^
AttributeError: module 'garbage_intel.resilience_checks' has no attribute '_RUNNER_SOURCE'

======================================================================
FAIL: test_all_ids_have_a_test (tests.test_w10_gap_24b.CoverageMatrixTests.test_all_ids_have_a_test) (id='G-1180', method='test_result_is_json_and_data_crosses_the_boundary')
----------------------------------------------------------------------
Traceback (most recent call last):
  File "/home/pablo/Documentos/Projeto Padrão/Garbage/tests/test_w10_gap_24b.py", line 213, in test_all_ids_have_a_test
    self.assertIn(name, available)
    ~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^
AssertionError: 'test_result_is_json_and_data_crosses_the_boundary' not found in {... 'test_execution_is_never_available', ... 'test_errors_and_network_are_never_reached', ... 'test_execution_requires_explicit_approval', ...}

======================================================================
FAIL: test_all_ids_have_a_test (tests.test_w10_gap_24b.CoverageMatrixTests.test_all_ids_have_a_test) (id='G-1180', method='test_errors_and_network_are_contained')
----------------------------------------------------------------------
Traceback (most recent call last):
  File "/home/pablo/Documentos/Projeto Padrão/Garbage/tests/test_w10_gap_24b.py", line 213, in test_all_ids_have_a_test
    self.assertIn(name, available)
    ~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^
AssertionError: 'test_errors_and_network_are_contained' not found in {...}

----------------------------------------------------------------------
Ran 15 tests in 12.994s

FAILED (failures=2, errors=2)
```

## Root cause

Commit `e398a18` ("fix(W8-02): corrige R02-N1/N2/N5 ...") removed subprocess
execution from `rc.isolated_parse()` and deleted the `_RUNNER_SOURCE` constant at
the same time. In the same commit the two G-1180 tests in
`tests/test_w3_24b.py` were renamed:

* `test_result_is_json_and_data_crosses_the_boundary` was replaced by
  `test_execution_is_never_available` and
  `test_execution_requires_explicit_approval` (both assert the refusal contract
  with and without the `allow_execution=True` opt-in);
* `test_errors_and_network_are_contained` became
  `test_errors_and_network_are_never_reached`.

The w10 coverage matrix (`tests/test_w10_gap_24b.py`) still declared the old
symbol and old test names — the wave-merge inconsistency catalogued in
`docs/implementation/KNOWN_FAILURES.md`.

## Changes made

Exclusive scope respected: only `garbage_intel/resilience_checks.py` and
`tests/test_w10_gap_24b.py` were edited. No test was deleted or weakened; no
git add/commit was run.

1. `garbage_intel/resilience_checks.py` — restored `_RUNNER_SOURCE` in the
   G-1180 section immediately above `isolated_parse()`. It is the exact
   historical raw string removed by `e398a18`, so it still documents the
   network-blocking contract:
   `socket.socket = _blocked` and `socket.create_connection = _blocked`.
   A comment records that it is a static contract record only: it is never
   compiled, imported or executed and `isolated_parse()` still refuses every
   execution path (`engine="disabled"`, no `subprocess` import/call). As a plain
   string it is non-callable and listed in the test's `NON_CALLABLE` set.

2. `tests/test_w10_gap_24b.py` — aligned `TEST_METHODS["G-1180"]` with the
   real methods in `tests/test_w3_24b.py`, tracking all four replacement tests
   (two for the former "result crosses the boundary" case, one renamed
   errors/network case, and the unchanged validation case):

   ```python
   # R02-N5 replaced the two former runner tests: the successful-boundary
   # case became the two refusal cases below, and the errors/network case was
   # renamed. All replacement tests keep asserting the same contract.
   "G-1180": (
       "test_execution_is_never_available",
       "test_execution_requires_explicit_approval",
       "test_errors_and_network_are_never_reached",
       "test_arguments_are_validated",
   ),
   ```

## Verification commands and exact output

Command: `python3 -m unittest tests.test_w10_gap_24b -q`

```
----------------------------------------------------------------------
Ran 15 tests in 11.970s

OK
```

Command: `python3 -m compileall -q garbage_intel tests; echo "compileall exit=$?"`

```
compileall exit=0
```

Additional regression sanity check, command
`python3 -m unittest tests.test_w3_24b -q`:

```
----------------------------------------------------------------------
Ran 28 tests in 6.311s

OK
```
