# Series classifier (`classificar`) — ETAPA 003 / P06

`garbage_intel/series_classifier.py` closes the only previously *planned*
capability of **Anomalias — classificar séries temporais** with a deterministic,
standard-library, rule-based classifier. It assigns one stable label to a
series of analyst-supplied, JSON-like events and returns the reason codes and
evidence counts that produced it.

## Scope and non-goals

- The label is a **lead for review, not attribution**. It describes the shape
  of a count series; it does not identify a person, infer intent, assign a
  cause, verify an external truth or judge whether the activity was malicious.
- **No scikit-learn.** The classifier has no fitted model, no training step and
  no third-party dependency. `sklearn`/`scikit-learn` is neither imported nor
  required; the only anomaly primitive it reuses is the offline stdlib function
  `garbage_intel/temporal_hunt.py:543` `detect_frequency_shifts()`.
- Offline and pure: no socket, subprocess, database, scheduler, file read/write
  or wall-clock value in a result. Caller data is copied through the shared
  `series_common.coerce_events()` contract and never mutated.
- Inputs are caller-supplied exports only. Malformed records become reason-coded
  issues; invalid argument types raise `TypeError`/`ValueError`; oversized input
  is bounded and reported, not executed.

## Public API

| Function | Purpose |
| --- | --- |
| `classify_series(events, *, bucket_seconds=3600, window=3, threshold=2.0, min_count=1, min_samples=4, gap_factor=3.0, series_id_value=None)` | Classify one series; returns a `SeriesReport`. |
| `classify_series_set(value, **kwargs)` | Classify a catalog-like collection; returns a `SeriesReport` with one row per `series_id`, class counts and totals. |
| `SeriesReport.as_dict()` | Fresh, JSON-normalised copy of the public report. |
| `SeriesReport.to_result()` / `as_contract_result(report)` | Convert to `series_common.Result` (`valid`, `issues`, `notes`, `totals`, `as_dict()`). |
| `CLASSES`, `REASON_CODES` | Stable vocabularies for downstream filtering. |

Accepted `events` shapes are the documented ones from
[`SERIES_COMMON.md`](SERIES_COMMON.md): a list of mappings, `{"events": [...]}`,
JSON text or UTF-8 bytes. `classify_series_set` additionally accepts a
`series_catalog` inventory report, a `series_id -> events` mapping, a list of
series entries or a single series. The `skipped`, `input_entries` and
`truncated` counts come from `series_common.validate_events()` for every source
shape, so JSON text/bytes report skipped and truncated entries exactly like a
list does.

### Parameters and validation

| Parameter | Default | Rule |
| --- | --- | --- |
| `bucket_seconds` | `3600` | Positive integer ≤ 604800. Non-positive raises `ValueError`. |
| `window` | `3` | Positive integer ≤ 30 baseline buckets. Non-positive raises `ValueError`. |
| `threshold` | `2.0` | Finite number > 0. Non-positive raises `ValueError`. |
| `min_count` | `1` | Positive integer ≤ 1000; minimum count in a shift/baseline. |
| `min_samples` | `4` | Positive integer; fewer dated events yields `insufficient`. |
| `gap_factor` | `3.0` | Finite number > 0; spacing above factor × typical spacing is a gap. |

Sub-unit `threshold` values are supported: the value is recorded verbatim in
`config`, while the frequency-shift primitive (which requires ≥ 1) is called
with the value clamped to 1 for evidence collection.

## Labels and decision precedence

The first matching rule wins, in this documented order:

1. `insufficient` — fewer than `min_samples` dated events
   (`TOO_FEW_SAMPLES`) or fewer than two occupied buckets
   (`TOO_FEW_BUCKETS`). A missing/empty series is never asserted as flat.
2. `gappy` — an occupied-bucket spacing exceeds `gap_factor` times the median
   spacing, with at least three occupied buckets so the gap has evidence on
   both sides (`GAP_EXCEEDS_FACTOR`).
3. `spiky` — at least one upward frequency shift from
   `detect_frequency_shifts` (`SPIKE_ABOVE_THRESHOLD`).
4. `falling` — at least one downward frequency shift
   (`DROP_BELOW_THRESHOLD`).
5. `rising` — no abrupt shift, but at least `window` increasing bucket steps
   and the last bucket count ≥ `threshold` × the first
   (`RISING_COUNT_TREND`).
6. `flat` — no rule matched (`COUNTS_WITHIN_THRESHOLD`).

Precedence matters: a gap can also look like a drop, so `gappy` is decided
before `falling`; an abrupt spike outranks a gradual rise.

Other stable codes carried in `reason_codes`/notes/issues:
`UNDATED_EVENTS`, `MALFORMED_ENTRY_SKIPPED`, `INPUT_TRUNCATED`,
`SERIES_LIMIT_REACHED`.

## Evidence returned with every label

`evidence` (mirrored as `evidence_counts`) always contains integer counters:

| Key | Meaning |
| --- | --- |
| `events` | canonical records consumed |
| `dated` | records with a usable declared timestamp |
| `undated` | records without one (counted, never bucketed) |
| `skipped` | non-mapping entries skipped during coercion |
| `buckets` | distinct occupied time buckets |
| `spikes`, `drops` | frequency shifts by direction |
| `gaps` | silent intervals above the gap factor |
| `rise_steps`, `fall_steps` | increasing/decreasing adjacent bucket pairs |

The report also carries `classification` (aliases `class` and `category`),
`reason_codes`, bounded `buckets`, `shifts` and `gaps` detail lists, `config`,
`series_id`, `issues`, `notes` and `totals`. `as_dict()` is stable under
`json.dumps(sort_keys=True)`, so repeated runs produce identical bytes.

## Bounds and failure behaviour

- `MAX_EVENTS` (20000) and `MAX_SERIES` (500) come from `series_common`;
  overshoot is reported in `issues`/`totals` for every accepted source shape,
  never silently hidden. Entries dropped only by truncation are not additionally
  counted as malformed.
- Detail lists are capped (`buckets` 200, `shifts` 5, `gaps` 100) while
  totals always reflect the full input.
- Non-positive or non-numeric rule parameters raise `ValueError`; an
  unsupported event source raises `TypeError`. No network or process is
  started on any path.
- Events with no usable timestamp are counted and excluded from buckets; they
  never cause a label to be inferred from undated data.

## Capability closure and verification

| Verb | Function | Test |
| --- | --- | --- |
| classificar | `garbage_intel/series_classifier.py:383` `classify_series()` | `tests/test_series_classifier.py:54` `test_flat_fixture`, `:64` `test_spike_fixture`, `:71` `test_drop_fixture`, `:78` `test_gap_fixture`, `:85` `test_too_few_samples_is_insufficient` |
| classificar (collection) | `garbage_intel/series_classifier.py:641` `classify_series_set()` | `tests/test_series_classifier.py:249` `test_set_is_stable_sorted_and_counts_every_class` |

```sh
python3 -m unittest tests.test_series_classifier -v
```

All 30 tests pass. Fixtures are hand-built timestamps in memory; no test
opens a socket, starts a process, writes a file or imports an ML package.

This document attests only to the offline library function, its tests and the
rule semantics above. API/UI wiring, status bookkeeping and end-to-end
composition belong to separate ETAPA 003 work packages and are not claimed
here.
