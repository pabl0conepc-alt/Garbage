# ETAPA 003 (Fase B) — debug agent D05 — adversarial audit of series_report / series_watch

Agent: D05. Exclusive edit scope honoured: only
`garbage_intel/series_report.py`, `tests/test_series_report.py`,
`garbage_intel/series_watch.py`, `tests/test_series_watch.py`,
`docs/SERIES_REPORT.md`, `docs/SERIES_WATCH.md`, plus this result file.

No `git add` / `git commit` was run. The full `unittest discover` suite was NOT
run; only the two required modules were executed.

## Verdict

**6 real bugs found and fixed; 8 regression tests added. All 71 targeted tests pass.**

| Command | Result |
| --- | --- |
| `python3 -m unittest tests.test_series_report tests.test_series_watch -q` | `Ran 71 tests ... OK` |
| `python3 -m unittest tests.test_series_report -q` | `Ran 35 tests ... OK` |
| `python3 -m unittest tests.test_series_watch -q` | `Ran 36 tests ... OK` |
| `python3 -m compileall -q <4 scope .py files>` | clean |

## Findings (each reproduced before fixing)

### 1. People-field leakage via key variants — `series_report.py:151` (now `:151-176`, `:266`)

*Failing input:* an enriched inventory record
`{" author ": "SPACED_AUTHOR", "Author Name": "COMPOUND_AUTHOR",
" EMAIL ": "SPACED_EMAIL", "token": "SECRET_TOKEN", "user\u200bname":
"ZERO_WIDTH_USER"}`.
*Observed:* every one of those values appeared in the composed report; the old
check was `name.lower() in _PEOPLE_FIELDS` with no normalisation and a blocklist
missing `author_name`, `author_email`, `committer_name`, `tagger`, `token`,
`api_key`, etc.
*Expected:* all people/account values omitted, matching the documented
"people/username keys are dropped" guarantee.
*Minimal fix:* expand `_PEOPLE_FIELDS`; add `_is_people_field()` which removes
zero-width characters, casefolds, collapses non-alphanumerics to `_` and trims
before matching; use it in `_scrub`.
*Regression:* `SeriesReportTests.test_people_field_variants_are_dropped`.

### 2. Nondeterministic report from opaque objects — `series_report.py:227` / `:269` (now `:252`, `:296`)

*Failing input:* work-package output containing a plain object (`Opaque(1)`) as a
value and inside a set.
*Observed:* two identical calls produced different JSON (`0x7f...` addresses in
`repr`/`str`); set ordering also varied, so `_stable_id`/`series_id` were
unstable. A `repr` can also contain people data.
*Expected:* byte-equal reports for logically identical records.
*Minimal fix:* `_canonical` emits `{"__type__": type(value).__name__}` and
`_scrub` emits `<TypeName>` for unrecognised types instead of `repr`/`str`.
*Regression:* `SeriesReportTests.test_opaque_object_values_are_deterministic`.

### 3. CSV formula injection past leading whitespace — `series_report.py:718` (now `:751-758`)

*Failing input:* validation notes `"  =HYPERLINK(\"http://evil\")"`,
`"\t@SUM(A1,A2)"`, `"  +2+2"` (tabs are not in `_CONTROL_CHARS`, so they survive
scrubbing).
*Observed:* cells written unprefixed: `validation,notes[0],  =HYPERLINK(...)`.
*Expected:* formula-like cells prefixed with `'`, as documented and as
`series_export.csv_cell` already does.
*Minimal fix:* guard the first non-blank character using
`text.lstrip(" \t\r\n")[:1] in _FORMULA_PREFIXES`.
*Regression:* `SeriesReportTests.test_csv_formula_guard_covers_leading_whitespace`.

### 4. Section allowlist rejected generators despite documented contract — `series_report.py:406` (now `:433-450`)

*Failing input:* `sr.parse_sections(name for name in ("integrity", "inventory"))`.
*Observed:* `ValidationError: unknown series report sections: <generator object ...>`.
*Expected:* any iterable of names is accepted (docs: "any iterable of names"),
returned in canonical order; mappings and non-iterables still rejected; an
unbounded iterator must not hang the selector.
*Minimal fix:* branches on `(str, bytes, bytearray, Mapping)` for comma strings;
otherwise `itertools.islice(iter(raw), MAX_ITEMS)`; `TypeError` becomes
`ValidationError`.
*Regressions:* `SeriesReportTests.test_parse_sections_accepts_any_bounded_iterable`,
`SeriesReportTests.test_unbounded_section_iterable_is_rejected_not_hung`.

### 5. Markdown/method line injection from scalar values — `series_report.py:551` / `:765` (now `:606`, `:810-826`)

*Failing input:* classification label `"flat\n## FAKE SECTION\n[click](http://evil)"`.
*Observed:* rendered output contained a real `## FAKE SECTION` heading and a
new line starting with `[click]`; the method statement was split across lines.
*Expected:* one record value stays on one rendered line; method statement is a
single descriptive line.
*Minimal fix:* new `_single_line()` helper applied to classification label in
`_method_statement`, and to heading, key, value, series id and method text in
`_render_markdown` (HTML escaping remains unchanged).
*Regression:* `SeriesReportTests.test_record_values_cannot_inject_markdown_lines`.

### 6. Tampered state seal bypass by removing/blanking the seal — `series_watch.py:514` (now `:521-524`)

*Failing input:* valid watch state, history `head` changed to `"tampered"`, then
`state_seal` deleted / set to `""` / `None` / `12345`.
*Observed:* `read_watch_state` and `watch_series` accepted the tampered file
because the old check only compared the seal when it was a non-empty string.
*Expected:* untrusted state fails closed; dropping the seal is itself tampering.
*Minimal fix:* require `state_seal` to match `[0-9a-f]{64}` and equal
`_digest(history)`; also validate `run_count` as a non-negative int, converting
`TypeError` to `ValidationError` so a malformed state cannot crash
`watch_series` with an unhandled `ValueError`.
*Regressions:* `StatePathTests.test_missing_or_malformed_state_seal_is_rejected`,
`StatePathTests.test_non_integer_run_count_is_rejected`.

## Surfaces probed with no additional bug found

* **Section allowlist** — unknown names, duplicates, comma forms, sets,
  mappings, bools and non-iterables all fail closed or canonicalise correctly.
* **Method statement** — tracks different data (label/issue counts), reports
  "not reported" for unselected sections, includes no causal/attribution claim
  beyond the documented lead-for-review phrasing.
* **Escaping** — `<script>`, `&`, quotes and pipes stay escaped; CSV quoting of
  commas/newlines still works; JSON stays sorted and canonical.
* **Determinism** — repeated composition/rendering and explicit-clock watch
  runs remain byte-equal after the fixes.
* **State-path containment** — `../` escapes, absolute sibling-prefix paths and
  symlinks pointing outside `base_dir` are all rejected; relative paths inside
  the operator directory are allowed; atomic write leaves no temp residue.
* **50/500 caps** — history capped at 50, diff at 500 (combined budget),
  `MAX_DUE_WATCHES` at 50; tighter caller bounds and clamping notes work.
* **Catch-up burst prevention** — one catch-up after 10 missed slots, repeated
  checks at the same `now` return none, `limit=0` emits nothing and writes nothing.
* **No scheduler/network imports** — both source-guard tests still pass;
  `series_watch` reimplements cadence without importing `monitoring`.
* **People-field leakage in watch** — records' `author`/`username`/`email`
  values never reach the state file; only hashes and operator labels are stored.

## Files changed

* `garbage_intel/series_report.py` — fixes 1-5.
* `garbage_intel/series_watch.py` — fix 6.
* `tests/test_series_report.py` — 6 new regression tests (35 total).
* `tests/test_series_watch.py` — 2 new regression tests (36 total).
* `docs/SERIES_REPORT.md`, `docs/SERIES_WATCH.md` — document hardened behavior
  and updated test counts.
* `.orchestra/results/stage03/debug-05.md` — this report.

Working tree also contains unrelated modifications from other agents; this
agent did not touch them.
