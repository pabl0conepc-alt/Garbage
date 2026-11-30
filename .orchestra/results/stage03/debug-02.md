# D02 — adversarial audit & fixes (ETAPA 003, Fase B)

Scope audited: `garbage_intel/series_index.py`, `garbage_intel/series_validation.py`
(and their tests/docs). Method: break-first probing of path containment, 10 MiB
cap, atomic write, malformed JSON/schema, query filters/limit, byte-identical
round-trip, reason codes, truncation, timezone cross-check and malformed-record
robustness. No other files were touched; no git add/commit was run.

## Baseline

`python3 -m unittest tests.test_series_index tests.test_series_validation -q`
→ 48 tests OK. All bugs below were confirmed with standalone repro scripts
before changing code, and each has a regression test.

## Confirmed bugs and fixes

### 1. Non-deterministic signature for set-valued payloads (byte-identical round-trip)
- **Where:** `series_index.py:257` (`_json_safe`, old set/list branch).
- **Failing input:** `build_series_index([{"message":"x","tags":{"alpha","beta","gamma","delta","epsilon"}}])`
  run in 6 fresh interpreters.
- **Observed:** 6 distinct `signature` values (set iteration is hash-randomised);
  `series_id` from the shared primitive was stable, so id/signature disagreed.
- **Expected:** identical bytes on every rebuild, including across processes.
- **Fix:** sort `set`/`frozenset` items by `_canonical_bytes(_json_safe(item))`
  before returning the list (`series_index.py:259-264`).
- **Regression:** `BuildSeriesIndexTests.test_set_payload_values_are_canonical_and_sorted`.

### 2. `read_index` accepted invalid and reversed timestamps
- **Where:** `series_index.py` `_validate_document` (around old lines 471-473).
- **Failing input:** valid document with `series[0].first_seen = "garbage"`, or
  `first_seen = 2026-01-03Z`, `last_seen = 2026-01-02Z`.
- **Observed:** `read_index` returned `valid=True`; docs promise rejection of
  "invalid timestamps/counts". Query time filters then compared junk strings.
- **Expected:** `ValidationError` for unparseable/empty/reversed timestamps.
- **Fix:** normalise `first_seen`/`last_seen` via `_normalise_timestamp`, reject
  when normalisation fails and when normalised first > last
  (`series_index.py:483-499`). Ordering is compared on normalised instants so
  equal instants in different ISO forms are accepted.
- **Regression:** `PersistenceTests.test_read_rejects_invalid_or_reversed_timestamps`,
  `test_read_accepts_equal_instants_in_different_iso_forms`.

### 3. `series_id` depended on provenance and native ids
- **Where:** `series_index.py` old `build_series_index` passed raw events to
  `_stable_series_id` (old line 597).
- **Failing input:** `{"message":"x","event_id":1,"provenance":"alpha"}` vs
  `{"message":"x","event_id":999,"provenance":"beta"}`.
- **Observed:** identical signatures but different `series_id`s, contradicting
  "content identity, not attribution / same content from two systems is one series".
- **Expected:** same `series_id` for the same normalised payload.
- **Fix:** store normalised payloads per group and derive the id from those
  (`series_index.py:633,639,655`).
- **Regression:** `BuildSeriesIndexTests.test_series_id_is_content_identity_not_attribution`.

### 4. Non-canonical index timestamps broke query windows
- **Where:** `series_index.py` old `query_series_index` time filter compared raw
  strings with the normalised `since`/`until`.
- **Failing input:** index entry `first_seen = last_seen = "2026-02-01T00:00:00+00:00"`,
  query `since=until="2026-02-01T00:00:00Z"`.
- **Observed:** 0 matches — `"...+00:00" < "...Z"` lexicographically.
- **Expected:** 1 match (the same instant).
- **Fix:** normalise both entry bounds with `_normalise_timestamp` before
  comparison (`series_index.py:738-756`).
- **Regression:** `QuerySeriesIndexTests.test_time_filter_normalises_noncanonical_index_timestamps`.

### 5. Hostile paths leaked raw exceptions / read accepted internal symlinks
- **Where:** `series_index.py` `_safe_path` (old lines 530-537) and `read_index`
  (old line 754, `target.is_symlink()` after `resolve()` = dead code).
- **Failing input:** `write_index(index, "bad\x00name.json", root)` → `ValueError:
  lstat: embedded null character`; `read_index("link.json", root)` where
  `link.json -> real.json` inside root → accepted.
- **Observed:** wrong exception type for hostile paths; internal symlinks read
  despite docs saying symlinks are rejected.
- **Expected:** `ValidationError` in both cases.
- **Fix:** catch `ValueError/OSError/RuntimeError` around path resolution
  (`series_index.py:557-565`) and check symlinks on the unresolved path
  components (`_path_has_symlink`, `series_index.py:570-582`, used at `:826-829`).
- **Regression:** `PersistenceTests.test_path_with_null_byte_raises_validation_error`,
  `test_internal_symlink_is_rejected_by_read`.

### 6. Malformed caller objects aborted index building
- **Where:** `series_index.py` old `_json_safe`/`_provenance_text` used bare `str(value)`.
- **Failing input:** `build_series_index([{"message": obj}])` where
  `obj.__str__` raises `RuntimeError`.
- **Observed:** `RuntimeError` propagated out of the verb.
- **Expected:** malformed data is counted/skipped, never raised.
- **Fix:** `_safe_text` helper (`series_index.py:227-233`) used for keys, values,
  provenance and native ids; `build_series_index` wraps `_normalise_event` in
  `try/except Exception` and records `normalisation_failed` + skipped
  (`series_index.py:610-617`).
- **Regression:** `BuildSeriesIndexTests.test_malformed_values_never_abort_the_batch`.

### 7. `query_series_index` accepted a non-string signature filter
- **Where:** `series_index.py:707-708`.
- **Failing input:** `query_series_index(index, signature=42)`.
- **Observed:** silently returned 0 matches; docs say invalid filter arguments
  raise `ValidationError`.
- **Expected:** `ValidationError`.
- **Fix:** explicit type check.
- **Regression:** `QuerySeriesIndexTests.test_invalid_query_arguments` (extended).

### 8. Reason counts read the code out of caller-controlled detail text
- **Where:** `series_validation.py` old `_reason` used `text.rsplit("reason=", 1)`.
- **Failing input:** `validate_series([{"event_id":"e","timestamp":"...","x reason=evil":"v"}])`.
- **Observed:** issue is `record[0]: reason=unknown_field detail=x reason=evil`,
  but `series_schema_report()["reason_counts"] == {"evil": 1}` — the real code
  was lost and an un-documented code appeared.
- **Expected:** `{"unknown_field": 1}`; counts must sum to issue count and stay
  inside `REASON_CODES`.
- **Fix:** take the **first** `reason=<identifier>` match (`series_validation.py:283-288`).
- **Regression:** `ValidateSeriesTests.test_reason_counts_read_the_first_code_not_text_in_details`.

### 9. Hostile key object aborted validation
- **Where:** `series_validation.py` old `_clip` caught only `TypeError/ValueError`
  around `json.dumps(..., default=str)`.
- **Failing input:** a mapping key whose `__str__` raises `RuntimeError`.
- **Observed:** `RuntimeError` escaped from `validate_series`.
- **Expected:** `unknown_field` issue, no exception.
- **Fix:** broad `except Exception` plus stable `<unserialisable:<type>>` fallback
  (`series_validation.py:249-262`).
- **Regression:** `ValidateSeriesTests.test_hostile_key_objects_never_abort_validation`.

### 10. Malformed timezone-review output escaped as an exception
- **Where:** `series_validation.py` old `try/except` covered only the reviewer
  call; parsing of its result (`int(...)`, `.get`, `len`) was in the unprotected
  `else` branch.
- **Failing input:** reviewer patched to return
  `{"reviewed_sources":"x","divergences":None,"unresolved":None}`.
- **Observed:** `ValueError: invalid literal for int() with base 10: 'x'`.
- **Expected:** `timezone_review_failed` note, no exception.
- **Fix:** validate/parse reviewer output inside the protected block
  (`series_validation.py:665-706`).
- **Regression:** `ValidateSeriesTests.test_malformed_timezone_review_becomes_a_note`.

## Probes that found no bug (no change)

- `..` escapes, absolute paths outside the root, and symlinks pointing outside
  are rejected by `_safe_path` (`resolve()` + `base in resolved.parents`).
- 10 MiB cap: enforced on build (`canonical_index_bytes`), on write, on read via
  `stat()` and again after read, and on canonical re-serialisation. A 10 MiB + 10
  byte provenance string raised `SeriesLimitError` (a `ValidationError`).
- Atomic write: `mkstemp` in the target directory, `fsync`, `os.replace`, temp
  cleanup on failure; a patched `os.replace` is called exactly once and no
  `.series-index-*.tmp` files remain.
- Truncation: `MAX_EVENTS` cap and `input_truncated` reason code work;
  `MAX_SERIES` cap sets `truncated=True` with 500 entries.
- Query `limit` clamps to 1000; `limit=0`, bad provenance, bad `since`/`until`,
  and inverted windows raise `ValidationError`.
- Malformed records (non-mappings, bad JSON lines, NaT/NaN/inf/bool timestamps,
  cyclic lists) never raise and map to documented reason codes.

## Known limitation (not changed)

`write_index` does not `fsync` the parent directory after `os.replace`. The
replace itself is atomic for concurrent readers; directory fsync would only
improve crash durability after a power loss, and adding it after the replace
could turn a successful write into an exception if the fsync failed. Left as-is.

## Documentation updated

`docs/SERIES_INDEX.md`, `docs/SERIES_VALIDATION.md` now describe the fixed
behaviour and the new test counts (32 index, 27 validation).

## Verification

```
$ python3 -m unittest tests.test_series_index tests.test_series_validation -q
Ran 59 tests in 11.000s
OK
```
