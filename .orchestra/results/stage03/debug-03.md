# ETAPA 003 (Fase B) — Debug agent D03 — series integrity & classifier

Agent: D03. Scope (exclusive): `garbage_intel/series_integrity.py`,
`tests/test_series_integrity.py`, `garbage_intel/series_classifier.py`,
`tests/test_series_classifier.py`, `docs/SERIES_INTEGRITY.md`,
`docs/SERIES_CLASSIFIER.md`. No `git add`/`git commit`, no full `unittest discover`,
no other file touched.

## Verdict

**Three real bugs found and fixed** (two fail-open / misleading-verification bugs
in `series_integrity.py`, one source-shape accounting bug in `series_classifier.py`),
plus one stale documentation claim in each module. Five regression tests added.
Targeted suite: **57/57 pass** (27 integrity + 30 classifier).

The remaining checklist items — reorder/edit/insert/delete `first_mismatch_index`,
declared-digest override parsing, dict-key-order stability, rule precedence
(flat/spiky/falling/gappy/rising/insufficient), parameter validation and
hash-seed determinism — were probed adversarially and behaved as documented;
no defect found there.

## Bugs fixed

### B1 — Headless seal trivially verifies any series (fail-open)

- **file:line**: `garbage_intel/series_integrity.py:631-642` (`_read_seal`;
  before fix the `head_raw is None` branch was silently skipped).
- **Failing input**: `verify_series_seal(events, {})`, `verify_series_seal(events, {"head": None})`
  and `verify_series_seal(events, {"chain": seal.chain})`, with valid events.
- **Observed**: `valid=True`, `issues=[]`, `first_mismatch_index=None` — an empty
  mapping is accepted as a seal for *any* series.
- **Expected**: a declaration with no usable head cannot be checked and must fail
  closed with `HEAD_INVALID` (`REASON_CODES` already defines this code as a bad
  declared head). A bare digest string and normal seal objects/mappings keep their
  documented behaviour.
- **Minimal fix**: emit `HEAD_INVALID` when neither `head` nor `digest` yields a
  parsed digest; keep the existing issue for a present-but-malformed head.
- **Regression test**: `tests/test_series_integrity.py:361`
  `VerifyTests.test_headless_seal_does_not_verify`.

### B2 — Invalid `algorithm` suppressed all tamper comparisons

- **file:line**: `garbage_intel/series_integrity.py:728-771` (`verify_series_seal`).
- **Failing input**: `seal = seal_series(events).as_dict(); seal["algorithm"] = "md5";`
  then edit `events[2]` and call `verify_series_seal(edited_events, seal)`.
- **Observed**: `valid=False` with only `ALGORITHM_INVALID`;
  `first_mismatch_index=None`, `HEAD_MISMATCH`/`CHAIN_MISMATCH` absent — the actual
  record tampering was hidden.
- **Expected**: per the docstring and `docs/SERIES_INTEGRITY.md`, a malformed
  declaration is an issue, not an exemption: with a declared chain available the
  first divergent index must still be reported.
- **Minimal fix**: remove the `if algorithm_ok:` gate around the head/count/series_id/
  chain comparisons (the `ALGORITHM_INVALID` issue from `_read_seal` still sets
  `valid=False`). Comparisons are safe because declared head/chain entries are
  parsed as `sha256` data independently of the declared algorithm label.
- **Regression test**: `tests/test_series_integrity.py:371`
  `VerifyTests.test_invalid_algorithm_does_not_hide_record_tampering` (expects
  `ALGORITHM_INVALID`, `CHAIN_MISMATCH` and `first_mismatch_index == 2`).

### B3 — JSON/bytes sources under-report skipped and truncated records; truncation mislabelled

- **file:line**: `garbage_intel/series_classifier.py:429-461` (`classify_series`)
  and binding at `:65`.
- **Failing input**: `sc.classify_series(json.dumps(flat + ["junk"]))` and
  `sc.classify_series(json.dumps(events_of_MAX_EVENTS + 5))` (`flat` = five dated
  events). Also the equivalent UTF-8 `bytes` inputs.
- **Observed**: for JSON/bytes, `evidence["skipped"] == 0`, no
  `MALFORMED_ENTRY_SKIPPED` issue and no `INPUT_TRUNCATED` issue for oversized
  input; for the list form of the oversized input, `INPUT_TRUNCATED` was present
  *and* `MALFORMED_ENTRY_SKIPPED: 5 non-mapping entries skipped` was emitted even
  though those five entries were dropped by truncation, not because they were
  malformed. Cause: `declared_total` was derived from the Python source type only
  (zero for JSON text/bytes) and `skipped` was computed as
  `declared_total - len(records)`, conflating skipped and truncated.
- **Expected**: documented "overshoot is reported in issues/totals, never silently
  hidden" and "skipped = non-mapping entries skipped during coercion" for every
  accepted source shape.
- **Minimal fix**: bind `series_common.validate_events`; use its
  `totals["input_entries"]`, `totals["skipped"]` and `totals["truncated"]` when
  available (with the original source-type derivation as fallback for a
  pre-integration shared contract). Emit `MALFORMED_ENTRY_SKIPPED` only for the
  real skipped count and `INPUT_TRUNCATED` for real truncation; mirror the same
  `skipped` value into `evidence`.
- **Regression tests**: `tests/test_series_classifier.py:224`
  `EvidenceTests.test_skipped_entries_are_reported_for_json_and_bytes_sources`
  and `:236` `EvidenceTests.test_truncation_is_reported_and_not_mislabelled_as_skipped`.

### Documentation drift (fixed, no behaviour change)

- `docs/SERIES_INTEGRITY.md` and `series_digest`'s docstring claimed malformed JSON
  text raises `ValidationError`; the shared coercion treats it as data and the
  integrity verbs report issues. Both now describe the real issue-based behaviour.
- `docs/SERIES_INTEGRITY.md`: `HEAD_INVALID` now covers a *missing* head, and the
  verify section states that a bad `algorithm` no longer suppresses mismatch
  reporting.
- `docs/SERIES_CLASSIFIER.md`: documents that skip/truncate counts come from the
  shared validator for all source shapes, that truncated entries are not also
  counted as malformed, and updates the test count from 28 to 30.

## Checklist probes with no defect found

| Probe | Result |
| --- | --- |
| edit at `k`, swap first two, delete at `0/2/last`, insert at `2`/end, full reverse | `valid=False`, `first_mismatch_index` = first divergent index, reasons `CHAIN_MISMATCH` / `RECORD_MISSING` / `RECORD_ADDED` as documented |
| `declared_digest` valid mismatch, bare-hex, uppercase `SHA256:`/`A-F` | reported `HEAD_MISMATCH` as an issue, or accepted when it matches; no exception |
| dict key order (top level, nested, reordered records) | identical head/chain (`series_integrity`) and identical `series_id`/report (`series_classifier`) |
| rule precedence with flat, spiky, falling, gappy, rising, insufficient fixtures | documented first-match order holds; `gappy` outranks `falling`, `spiky` outranks `rising` |
| `bucket_seconds`, `window`, `threshold`, `min_count`, `min_samples`, `gap_factor`: zero, negative, bool, non-numeric, NaN/inf, over-max | all rejected with `ValueError` (or `TypeError` for unsupported event sources) |
| `PYTHONHASHSEED` in {0,1,5,42,777,999} with sets and unordered mappings | byte-identical digests, series ids and JSON reports |
| `MAX_EVENTS`/`MAX_SERIES` overshoot after fix | bounded, reported for list/wrapper/JSON/bytes; no silent truncation |

Out-of-scope edge cases noted but **not changed** (not in the audit checklist, and
documented shapes do not include them): `classify_series_set` raises `KeyError`
for a `SeriesReport` produced by `classify_series` (it has no `series` key), and a
bare single event mapping passed to `classify_series_set` is split into one row per
field. Neither is a documented input shape; changing them would alter the public
input contract.

## Verification

Run from `/home/pablo/Documentos/Projeto Padrão/Garbage` exactly as requested:

```
python3 -m unittest tests.test_series_integrity tests.test_series_classifier -q
Ran 57 tests in 16.142s
OK
```

Per-module: `tests.test_series_integrity` 27 tests OK; `tests.test_series_classifier`
30 tests OK. No full `discover` run; no staging/commit operations.
