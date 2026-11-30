# Debug D01 — ETAPA 003 (Fase B): series_common / series_catalog

## Verdict

**PASS.** 8 real defects found and fixed inside the exclusive edit scope; 9 regression tests added (45 → 54 targeted tests). The required targeted suite and a cross-check of the integration module both pass. The full discovery suite was **not** run.

## Bugs fixed

1. **`garbage_intel/series_common.py:60-61,295-299` — byte tag can be forged by a mapping key (canonicalisation of bytes).**
   - Failing input: `canonical(b"\x00")` and `canonical({"__series_common_bytes__": "00"})`.
   - Observed: both return `{"__series_common_bytes__":"00"}`; `event_digest({"raw": b"\x00"}) == event_digest({"raw": {"__series_common_bytes__": "00"}})` → `True`.
   - Expected: distinct canonical forms so byte payloads cannot collide with caller mappings.
   - Fix: added `_RESERVED_PREFIX = "__series_common"`; caller mapping keys beginning with it are prefixed with one extra `_` (injective, ordinary keys untouched).
   - Regression: `tests/test_series_common.py::IdentityTests::test_bytes_tag_cannot_be_forged_by_a_mapping_key`.

2. **`garbage_intel/series_common.py:455-457,487-489` — wrapper `memoryview` rejected (wrapper/text/bytes equivalence).**
   - Failing input: `coerce_events({"events": memoryview(b"[]")})`.
   - Observed: `ValidationError: WRAPPER_INVALID: events must be a sequence, mapping or JSON text`.
   - Expected: `[]`, identical to `bytes`/`bytearray` wrappers (memoryview is documented as an accepted byte container).
   - Fix: added `memoryview` to both wrapper-nested type tuples in `_entries`; mirrored in catalog fallback coercion and `_source_size`.
   - Regression: `tests/test_series_common.py::CoercionTests::test_wrapper_memoryview_matches_bytes_and_bytearray`, `tests/test_series_catalog.py::test_memoryview_json_source_matches_list`.

3. **`garbage_intel/series_common.py:372-386` — non-finite floats make a coerced record uncanonicalisable (NaN).**
   - Failing input: `series_key([{"timestamp": float("nan"), "value": float("inf")}])` after `validate_events` kept the record with `TIMESTAMP_INVALID`.
   - Observed: `ValueError: canonical does not support non-finite floats` from identity helpers; record held raw `nan`/`inf`.
   - Expected: malformed data stays a reason-coded issue and identity remains computable.
   - Fix: `_clip` replaces non-finite floats by stable text (`"nan"`, `"inf"`, `"-inf"`) with `NON_FINITE_FLOAT` (or `TIMESTAMP_INVALID` for time fields). `canonical()` itself still raises `ValueError` as documented.
   - Regression: `tests/test_series_common.py::CoercionTests::test_non_finite_floats_are_flagged_but_keep_identity_usable`.

4. **`garbage_intel/series_common.py:253-264` — extreme datetime offsets leak a raw `OverflowError` (datetime canonicalisation).**
   - Failing input: `normalise_timestamp(datetime.min.replace(tzinfo=timezone(timedelta(hours=14))))` (and `datetime.max` with `-14:00`).
   - Observed: `OverflowError: date value out of range`.
   - Expected: `ValidationError` with reason `TIMESTAMP_INVALID`; `canonical({"t": ...})` should raise a `ValueError` subclass.
   - Fix: `_iso` catches `OverflowError`/`OSError`/`ValueError` around the UTC conversion and raises `ValidationError(issue("TIMESTAMP_INVALID", "datetime out of range"))`.
   - Regression: `tests/test_series_common.py::TimestampTests::test_extreme_datetime_offsets_are_validation_errors_not_overflow`.

5. **`garbage_intel/series_catalog.py:112-120` — hash-seed dependent `series_id` for set-valued fields.**
   - Failing input: event with `raw={"alpha","beta","gamma","delta","epsilon"}` under `PYTHONHASHSEED` 0/1/2/7.
   - Observed series ids: `4056c2383bf01165`, `81f64fbb5f0cca36`, `e73a961724257389`, `e8d8b87a5c754dea` (different per seed); `content_hashes` differed too.
   - Expected: one identical id/hash in every process.
   - Fix: `_jsonable` sorts `set`/`frozenset` members by `_canonical_text` before hashing; sequences keep their order.
   - After: `ce8a0a5c3d8e700d590f` for all four seeds.
   - Regression: `tests/test_series_catalog.py::test_series_id_is_independent_of_python_hash_seed` (3 subprocess seeds + in-process insertion-order check).

6. **`garbage_intel/series_catalog.py:299-317` — oversized wrapper JSON Lines silently loses events (20000-event cap).**
   - Failing input: `{"events": json.dumps([20005 events])}` (also `bytes` wrapper).
   - Observed: `totals.truncated=False`, `events=20000`, `skipped=0` — 5 events dropped without notice.
   - Expected: `truncated=True`, `events=MAX_EVENTS`, `INPUT_TRUNCATED` note.
   - Fix: `_source_size` recurses into wrapper `events` text/`bytes`/`memoryview` and counts all non-empty JSON-Lines lines (matching `_entries.input_entries`).
   - After: `True 20000`, `skipped=5`.
   - Regression: `tests/test_series_catalog.py::test_oversized_wrapper_json_text_and_bytes_are_reported_truncated`.

7. **`garbage_intel/series_catalog.py:438-446` — nested `provenance` mapping bypassed the non-person allowlist.**
   - Failing input: `{"provenance": {"username": "alice", "email": "alice@example.test", "system": "alpha"}, ...}`.
   - Observed: catalog emitted `{"provenance.username": "alice", "provenance.email": "alice@example.test", "provenance.system": "alpha"}` — person fields copied to output.
   - Expected: only declared non-person provenance fields; no person field read or emitted.
   - Fix: nested mapping keys are filtered through `_PROVENANCE_KEYS`; arbitrary keys ignored, never inferred.
   - After: `{'provenance.system': 'alpha'}`.
   - Regression: `tests/test_series_catalog.py::test_nested_provenance_mapping_cannot_carry_person_fields`.

8. **`garbage_intel/series_catalog.py:609-708,776` — `duplicate_events` double counts overlapping duplicate groups.**
   - Failing input: three identical events (same native id and same raw content).
   - Observed: `totals["duplicate_events"] == 4` (native group excess 2 + content group excess 2) although only 2 events are duplicates.
   - Expected: 2 — count each duplicate once across overlapping groups.
   - Fix: `_report_duplicates` tracks event indices, unions members of every duplicate group (native id or raw content) and sums `size - 1` per connected component; `totals` reads the new count.
   - Regression: `tests/test_series_catalog.py::test_duplicate_events_are_not_double_counted_across_overlapping_groups` (identical trio and overlapping chain).

Docs updated: `docs/SERIES_COMMON.md` (reserved-prefix escaping, `NON_FINITE_FLOAT`, memoryview wrapper, extreme offsets) and `docs/SERIES_CATALOG.md` (allowlisted nested provenance, hash-seed-stable sets, connected-component duplicate count, wrapper truncation).

## Commands and exact output

Baseline (before fixes, existing 45 tests):

```
$ python3 -m unittest tests.test_series_common tests.test_series_catalog -q
----------------------------------------------------------------------
Ran 45 tests in 28.792s

OK
```

Final required command (after fixes and new regression tests):

```
$ python3 -m unittest tests.test_series_common tests.test_series_catalog -q
----------------------------------------------------------------------
Ran 54 tests in 28.992s

OK
```

Targeted cross-check (not the full discovery suite):

```
$ python3 -m unittest tests.test_series_integration -q
----------------------------------------------------------------------
Ran 10 tests in 15.488s

OK
```

Post-fix probe output (exact):

```
B01 canonical bytes vs forged: {"__series_common_bytes__":"00"} {"___series_common_bytes__":"00"}
B02 wrapper memoryview: []
B03 non-finite: ['TIMESTAMP_INVALID: index 0: timestamp', 'NON_FINITE_FLOAT: index 0: value'] [{'timestamp': 'nan', 'value': 'inf'}] d3b029c782501c17
B04 extreme offset: ValidationError TIMESTAMP_INVALID: datetime out of range
B05 wrapper jsonlines: True 20000
B06 nested provenance: {'provenance.system': 'alpha'}
B07 duplicate_events: 2
B08 set canonical: {"tags":["alpha","beta","delta","gamma"]}
```

Hash-seed probe after fix (exact):

```
seed 0 sid ce8a0a5c3d8e700d590f
seed 1 sid ce8a0a5c3d8e700d590f
seed 2 sid ce8a0a5c3d8e700d590f
seed 7 sid ce8a0a5c3d8e700d590f
```
