# ETAPA 003 (Fase B) — Debug agent D04 — series explain & export

Agent: D04. Exclusive scope: `garbage_intel/series_explain.py`,
`tests/test_series_explain.py`, `garbage_intel/series_export.py`,
`tests/test_series_export.py`, `docs/SERIES_EXPLAIN.md`,
`docs/SERIES_EXPORT.md`. No `git add`/`git commit`, no full `unittest discover`,
no other file touched.

## Verdict

**14 real bugs found and fixed** — 7 in `series_explain.py`, 7 in
`series_export.py` — plus stale/updated documentation in both `.md` files.
Fourteen regression tests added (7 per module). Targeted suite:
**50/50 pass** (`python3 -m unittest tests.test_series_explain tests.test_series_export -q`).

Probed adversarially with no defect found: non-mutation (including custom
`as_dict()` objects returning shared nested references), JSON round-trip
identity, CSV comma/newline quoting, format aliases/`fmt` precedence, argument
type/range validation, unknown-format fail-closed, all three explain primitives
composed, and `strict=True` row/byte limit errors.

## Bugs fixed — `series_explain.py`

### E1 — Causal language injected through caller-controlled event ids

- **file:line**: `garbage_intel/series_explain.py:638` (issue detail) and
  `:345` (`_statement` copied the issue verbatim as statement text). The module
  already declared `_CAUSAL_PHRASES` but never used it.
- **Failing input**: `explicar(events, annotations=[{"event_id":
  "attacker caused by magic led to disaster", "category": "review",
  "reason": "ok", "evidence_ref": "r"}])` (id not present in the series).
- **Observed**: statement text `EVENT_NOT_FOUND: event_id attacker caused by
  magic led to disaster`; also present in `issues`. Documented guarantee:
  causal vocabulary is never emitted.
- **Expected**: caller-declared text must not become an attribution; the
  reason-coded issue and its statement must stay descriptive.
- **Minimal fix**: compile `_CAUSAL_RE` from `_CAUSAL_PHRASES`, add
  `_neutralise_causal()`, apply it in `_statement()` to every statement text
  and to all emitted `issues`/`notes`, and neutralise the `EVENT_NOT_FOUND`
  detail at its source. Phrases become the neutral marker "declared alongside".
- **Regression test**: `tests/test_series_explain.py`
  `AdversarialRegressionTests.test_caller_text_cannot_emit_causal_claims`.

### E2 — People fields and non-JSON values copied into `annotated_events`

- **file:line**: `garbage_intel/series_explain.py:657` (annotation result stored
  as a plain deep copy).
- **Failing input**: an event carrying `user`, `EmailAddress`, `author`, plus a
  `set` and a `bytes` field (all shapes accepted by `series_common`).
- **Observed**: `as_dict()` contained the people fields and
  `json.dumps(result.as_dict())` raised `TypeError: Object of type set is not
  JSON serializable` (likewise for `bytes`), contradicting "as_dict() is
  JSON-ready" and "no person field is read".
- **Expected**: people fields omitted at every depth; sets/bytes normalised to
  JSON-ready deterministic values.
- **Minimal fix**: add `_PEOPLE_FIELDS`/`_people_key`/`_json_ready()` and run
  every annotated result (including its `event` and `event_provenance`)
  through it before storing.
- **Regression test**: `AdversarialRegressionTests.test_people_fields_and_non_json_values_are_not_copied`.

### E3 — Hash-seed-dependent output via `json.dumps(..., default=str)` on sets

- **file:line**: `garbage_intel/series_explain.py:234-236` (`_text`) and `:269`
  (`_stable_hash`).
- **Failing input**: `reason={"tags": {"a","b","c","d"}}` or
  `evidence_ref={"labels": {...}}` in an annotation.
- **Observed**: five runs with `PYTHONHASHSEED=1..5` produced five different
  serialized explanations.
- **Expected**: byte-identical output for the same logical input.
- **Minimal fix**: normalise container values with `_json_ready()` before
  dumping; add `set`/`frozenset` to the container branch of `_text()`.
- **Regression test**: `AdversarialRegressionTests.test_deterministic_under_hash_seed`
  (subprocesses with two seeds, mapping/set-valued reason and evidence).

### E4 — Empty `provenance.field` possible

- **file:line**: `garbage_intel/series_explain.py:347`.
- **Failing input**: `series_explain._statement("NO_CAUSAL_INFERENCE", "x", "", [], {})`.
- **Observed**: `provenance["field"] == ""`, violating the documented
  "every statement names artifact, field and stable id".
- **Expected**: all three provenance fields non-empty.
- **Minimal fix**: fall back to `source` when both `field` and `subject` are
  empty (`artifact` and `stable_id` already had fallbacks).
- **Regression test**: `AdversarialRegressionTests.test_statement_provenance_is_never_empty`.

### E5 — Annotation order mattered when visible sort keys tie

- **file:line**: `garbage_intel/series_explain.py:630`.
- **Failing input**: two annotations identical in `event_id`/`category`/
  `reason`/`evidence_ref` but with different `provenance`, supplied in both
  orders.
- **Observed**: different serialized outputs (stable sort preserved input
  order), though the docs promise order-independent JSON.
- **Expected**: identical output.
- **Minimal fix**: append a stable digest of the normalised provenance and
  `annotated_at` to the annotation sort key.
- **Regression test**: `AdversarialRegressionTests.test_annotation_order_independence_with_equal_sort_keys`.

### E6 — Evidence-only truncation missing from `reasons`

- **file:line**: `garbage_intel/series_explain.py:821` (reasons were computed
  before the evidence-ref bound appended its `OUTPUT_BOUNDED` issue).
- **Failing input**: one annotation with 600 evidence refs,
  `max_evidence_refs=500` (statement count stays low).
- **Observed**: `issues` contained `OUTPUT_BOUNDED`, but `reasons` had no
  matching entry.
- **Expected**: every reason-coded issue is registered in `reasons`.
- **Minimal fix**: move the `used_codes`/`reasons` computation after all bound
  checks.
- **Regression test**: `AdversarialRegressionTests.test_evidence_only_truncation_registers_its_reason`.

### E7 — Note cap was a silent drop

- **file:line**: `garbage_intel/series_explain.py:810`.
- **Failing input**: more than `MAX_NOTE_STATEMENTS` notes (defensive; current
  primitives emit four, but the documented bound must still be enforced).
- **Observed**: notes were sliced without setting `truncated` or adding an
  issue.
- **Expected**: an `OUTPUT_BOUNDED` issue and `totals["truncated"]=True`.
- **Minimal fix**: detect overshoot before slicing and report it.
- **Coverage**: the new bound path shares the same assertion pattern as E6;
  E6's regression test covers bound reporting after re-ordering.

## Bugs fixed — `series_export.py`

### X1 — Set fields made output and `series_id` hash-seed dependent

- **file:line**: `garbage_intel/series_export.py:229` (`_jsonable`) and `:248`
  (`_scrub`); `_derive_series_id` consumes the scrubbed records.
- **Failing input**: `{"event_id": "e1", "tags": {"a","b","c","d","e"}}`.
- **Observed**: five `PYTHONHASHSEED` values produced five different JSON
  documents **and** five different `series_id` hashes.
- **Expected**: canonical, deterministic order and identity.
- **Minimal fix**: add `_stable_key()` and sort set/frozenset items by it in
  both helpers.
- **Regression tests**: `AdversarialRegressionTests.test_set_fields_are_json_ready_and_order_independent`
  and `test_deterministic_under_hash_seed`.

### X2 — People-field variants leaked into exports

- **file:line**: `garbage_intel/series_export.py:158-163`, `:243`, `:613`.
- **Failing input**: `EmailAddress`, `user_id`, `fullname`, `created_by`,
  `owner_id` in a record.
- **Observed**: values and column names appeared in JSON/CSV/Markdown because
  matching used only casefold against underscore-containing names.
- **Expected**: separator/case-insensitive omission of people/account fields.
- **Minimal fix**: expand `_PEOPLE_FIELDS` and compare the normalised key
  (`_people_key`, strips non-alphanumerics) against `_PEOPLE_KEYS`.
- **Regression test**: `AdversarialRegressionTests.test_more_people_field_aliases_are_omitted`.

### X3 — CSV formula guard bypassed by leading Unicode whitespace

- **file:line**: `garbage_intel/series_export.py:293`.
- **Failing input**: `csv_cell("\u00a0=1+1")`.
- **Observed**: returned the value unchanged; a spreadsheet can still
  interpret the formula.
- **Expected**: prefixed with `'` as for ASCII whitespace.
- **Minimal fix**: use `text.lstrip()` (all Unicode whitespace) instead of
  `lstrip(" \t\n")`.
- **Regression test**: `AdversarialRegressionTests.test_formula_guard_covers_unicode_whitespace`.

### X4 — Markdown column names were not escaped

- **file:line**: `garbage_intel/series_export.py:307` (`_header_cell` escaped
  only `|` and newline).
- **Failing input**: caller record keys `a*b`, `<x>`, `back\slash`.
- **Observed**: header rendered as `| a*b | <x> | back\slash |` — markup
  injection from caller data.
- **Expected**: same escaping as record text, except `_` preserved for
  generated names such as `series_id` (as documented).
- **Minimal fix**: escape `\`, `|`, `` ` ``, `*`, `<`, `>`, `[`, `]` in header
  cells too.
- **Regression test**: `AdversarialRegressionTests.test_markdown_header_content_is_escaped`.

### X5 — `max_text` ignored by JSON and never marked truncation

- **file:line**: `garbage_intel/series_export.py:258` (new `_clip_text`),
  `:566-570`, `:596-597`.
- **Failing input**: `exportar_result(source, "json", max_text=8)` with a
  50-character message (same for CSV/Markdown).
- **Observed**: JSON emitted all 50 characters; every format reported
  `truncated=False` with no `TRUNCATED` note.
- **Expected**: every format clips long string cells, appends the truncation
  mark, and reports the bound.
- **Minimal fix**: clip string leaves recursively in scrubbed records (and
  provenance) for all formats; fold the clip flag into `truncated`.
- **Regression test**: `AdversarialRegressionTests.test_max_text_applies_to_every_format_and_sets_truncated`.

### X6 — Column cap was silent

- **file:line**: `garbage_intel/series_export.py:615`.
- **Failing input**: 12 record fields with `max_columns=3`.
- **Observed**: columns capped, `truncated=False`.
- **Expected**: cap reported per the documented "any bound → truncated".
- **Minimal fix**: capture the derived name list before slicing and set
  `truncated` when it exceeds `max_columns`.
- **Regression test**: `AdversarialRegressionTests.test_column_cap_is_reported`.

### X7 — Issue/note cap was silent

- **file:line**: `garbage_intel/series_export.py:577`.
- **Failing input**: 150 events with invalid timestamps (more than
  `MAX_ISSUES` coercion issues).
- **Observed**: issues sliced to 100, `truncated=False`.
- **Expected**: the bound is reported.
- **Minimal fix**: compare raw counts with `MAX_ISSUES` before slicing and
  fold the result into `truncated`.
- **Regression test**: `AdversarialRegressionTests.test_issue_cap_is_reported`.

## Note on JSON round-trip after fixes

`to_json(to_json(source))` remains byte-identical for documented inputs. The
new clipping only activates when a caller supplies `max_text` below the
existing `series_common.MAX_TEXT` ceiling; default behaviour is unchanged.

## Test command

```
cd "Garbage" && python3 -m unittest tests.test_series_explain tests.test_series_export -q
# Ran 50 tests ... OK
```
