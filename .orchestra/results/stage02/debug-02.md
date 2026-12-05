# ETAPA 002 (Fase B) — Debug agent D02

## Failure assigned

`tests/test_w3_consistency.py::W3ConsistencyTests::test_all_entries_are_defined_and_unique`
failed with `data_governance: __all__ has duplicates`.

Baseline (before the fix), command
`python3 -m unittest tests.test_w3_consistency -q`:

```
======================================================================
FAIL: test_all_entries_are_defined_and_unique (tests.test_w3_consistency.W3ConsistencyTests.test_all_entries_are_defined_and_unique) (module='data_governance')
----------------------------------------------------------------------
Traceback (most recent call last):
  File "/home/pablo/Documentos/Projeto Padrão/Garbage/tests/test_w3_consistency.py", line 91, in test_all_entries_are_defined_and_unique
    self.assertEqual(duplicated, [], f"{module}: __all__ has duplicates")
    ~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: Lists differ: ['RetentionPolicy'] != []

First list contains 1 additional elements.
First extra element 0:
'RetentionPolicy'

- ['RetentionPolicy']
+ [] : data_governance: __all__ has duplicates

----------------------------------------------------------------------
Ran 4 tests in 4.436s

FAILED (failures=1)
```

## Root cause

`garbage_intel/data_governance.py` declares `__all__` once (line 3068, now 3067)
with 81 entries but only 80 unique names: `'RetentionPolicy'` was listed twice —
once at the top of the list next to the canonical `DataRetentionPolicy` (the
W8-FIX-01 canonical + compatibility pair recorded in `docs/W11_MERGE_RESOLUTION.md`
and `docs/W13_FINAL_MERGE.md`) and once again in the trailing W10-21B block.
This is the merge artefact already catalogued in
`docs/implementation/KNOWN_FAILURES.md`.

Both names are genuine exports and must stay:

* `DataRetentionPolicy` — class defined at line 2141;
* `RetentionPolicy` — compat alias `RetentionPolicy = DataRetentionPolicy`
  at line 2168 (`W8-FIX-01`); asserted by `tests/test_w8_fix_01.py` and used by
  `tests/test_w3_21b.py` / `tests/test_w10_gap_21b.py`.

The failure was caused solely by the duplicated entry in this module; no other
module needed a change.

## Change made

Exclusive edit scope respected: only `garbage_intel/data_governance.py` was
modified. No test file was touched (not required), no git add/commit was run.

Removed the redundant second `'RetentionPolicy',` entry from the W10-21B tail of
`__all__` (previously between `'LocalKeyVault',` and `'RotationResult',`),
keeping the canonical `DataRetentionPolicy` / `RetentionPolicy` pair together at
the head of the list. Net effect: one line deleted, 81 -> 80 `__all__` entries,
80 unique entries preserved, no export removed.

## Verification

### 1. Target test

Command: `python3 -m unittest tests.test_w3_consistency -q`

```
----------------------------------------------------------------------
Ran 4 tests in 4.791s

OK
```

### 2. Syntax / bytecode compilation

Command: `python3 -m compileall -q garbage_intel/data_governance.py`

```
compileall exit=0
```

(no compiler output; exit status 0)

### 3. `__all__` integrity (AST + live module)

Command: `python3 - <<'PY' ... PY` (ast parse of the module plus runtime
`hasattr` checks against the imported module); exact output:

```
entries: 80 unique: 80
AST undefined: []
runtime missing: []
duplicates: []
alias intact: True
RetentionPolicy in __all__: True
DataRetentionPolicy in __all__: True
```

This confirms every `__all__` name is defined at module level and resolvable on
the imported module, no duplicates remain, and no real export (canonical class
or compat alias) was lost.

### 4. Regression checks on dependent tests

Command: `python3 -m unittest tests.test_w8_fix_01 tests.test_w10_gap_21a tests.test_w10_gap_21b tests.test_w3_21b -q`

```
----------------------------------------------------------------------
Ran 63 tests in 1.705s

OK
```

## Result

Pre-existing failure fixed within the assigned edit scope; all checks above
pass. No changes outside `garbage_intel/data_governance.py`.
