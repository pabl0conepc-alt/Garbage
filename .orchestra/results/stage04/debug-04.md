# D04 — ETAPA 004 (Fase B): adversarial audit and fix of CTI bundle reporting

Audit/fix agent: D04. Exclusive edit scope honoured: only
`garbage_intel/cti_bundle_reporting.py`, `tests/test_cti_bundle_reporting.py` and
`docs/CTI_BUNDLE_REPORTING.md` were changed. No `git add`/`git commit`; no other
project file was touched. No files outside the session were consulted.

## Verdict

**10 real defects found, fixed and regression-tested. 73/73 targeted tests green.**
Baseline was 61/61 green, so every defect below was latent and had to be provoked
with adversarial inputs. All seven requested vectors were exercised: causal
language leakage, people-field aliases/padding/zero-width, hash-seed determinism,
CSV formula injection, Markdown/header injection, truncation flags, section
allowlist, STIX export escaping and tracking semantics. Two vectors (hash-seed
determinism and STIX escaping) produced no additional defect beyond the existing
tests; their invariants were re-checked after the fixes.

## Method

Each candidate was first reproduced with throwaway `python3 -` probes against the
unmodified module (raw provenance values containing causal phrases, totals keys,
plural/compound people aliases, column-only and index-only bound hits, exact
change budgets, crafted precomputed reports with newline-bearing section names,
Unicode-whitespace formula prefixes, and upstream hooks returning free-text reason
codes). Observed outputs were compared to the documented contract, then each bug
was fixed minimally in scope and pinned with a regression test. A final
all-entry-points scan with hostile hooks now reports zero causal words and zero
people values in `explain`, report (JSON/Markdown/CSV) and `track` output.

## Defects found and fixed

### D04-01 — Causal language leaked through explanation values (HIGH, contract)

* `garbage_intel/cti_bundle_reporting.py:632-653`, `_statement()` used
  `_scrub(value)` and `_clean_text()` for provenance `artifact`/`field`.
* Failing input: `{"objects":[{"id":"x","provenance":{"source":"caused by attacker",
  "field":"because of x"}}],"totals":{"caused by foo":3}}`.
* Observed: `explain_cti()` JSON contained `caused`, `because`, while
  `test_no_causal_language` only covered statement *text*.
  Expected: no causal vocabulary anywhere in an explanation.
* Fix: added `_neutral_tree()` (`:366`, recursive over mappings/keys/lists/strings)
  and applied it to statement values, plus `_neutral_causal()` on provenance
  artifact/field (`:649`, `:652-653`).
* Tests: `test_causal_language_in_values_and_provenance_is_neutralised`,
  `test_caller_causal_text_is_neutralised` (existing).

### D04-02 — Causal language leaked through report notes, issue details and reason codes (HIGH)

* `:1097-1122` `_issue_rows()`/`_note_list()` used `_clean_text()`; `:1220`
  `validation_codes` accepted arbitrary upstream strings; top-level
  `reason_codes` were built before neutralisation.
* Failing input: hooks returning `{"detail":"because of a mistake"}`,
  `{"notes":["destroyed because of operator error"]}` and
  `{"reason_codes":["because code"]}`.
* Observed: `because` appeared in `cti_report_sections()` / `report_manifest()`
  output. Expected: neutralised text and only valid reason-code tokens.
* Fix: `_neutral_causal()` in `_issue_rows`, `_note_list` and manifest reason
  codes (`:1389`); upstream codes filtered by `_CODE_RE` with invalid tokens
  mapped to `MALFORMED_INPUT` (`:1188`, `:1220-1226`); selected sections
  neutralised via `_neutral_tree()` (`:1361`).
* Tests: `test_causal_hook_text_is_neutralised`,
  `test_upstream_reason_codes_are_tokens_not_free_text`.

### D04-03 — People-field aliases bypassed the blocklist (HIGH, privacy)

* `_PEOPLE_FIELDS` (`:263-283`) omitted plural/identity-spelling aliases, though
  normalisation already handles padding, case and zero-width separators.
* Failing input: `{"id":"x"," authors ":"SECRET","analyst":"Bob","reporter":"R",
  "reported_by":"R","submitter":"S"}`; `export_cti()` emitted every value.
* Expected: all keys identifying a person/account are dropped in every format.
* Fix: added `authors`, `analyst`, `analyst_name`, `reporter`, `reported_by`,
  `reporter_name`, `submitter`, `submitted_by`, `investigator`, `reviewer`,
  `assignee`, `assigned_to` and related aliases (`:275-280`).
* Test: `test_additional_people_aliases_are_dropped`.

### D04-04 — Column-only truncation was not flagged (MEDIUM)

* `export_cti()` (`:988-1005`) computed `truncated` from rows only; columns were
  silently sliced at `max_columns`.
* Failing input: `export_cti([{"c0":0,...,"c9":9}], max_rows=5, max_columns=3)`.
* Observed: `truncated=False`, no `OUTPUT_BOUNDED`.
  Expected: `truncated=True` and `OUTPUT_BOUNDED` (docs: reaching a cap sets both).
* Fix: track `column_truncated` for both derived and caller-supplied column
  lists and combine it with row truncation (`:988-1005`).
* Test: `test_column_truncation_is_flagged`.

### D04-05 — Index section truncation was never flagged (MEDIUM)

* `cti_report_sections()` set a dead `tracker["truncated"]` for index caps but
  the `index` payload had no `truncated` key.
* Failing input: `index_cti()` returning 5 entries, `max_items=3` (with
  explanation under its own cap so no other section could mask it).
* Observed: `sections["index"]["truncated"]` absent, report `truncated=False`.
  Expected: both `true` plus `OUTPUT_BOUNDED`.
* Fix: compute `idx_truncated` for Mapping/list/fallback index shapes (`:1203`)
  and expose it in the payload (`:1294`). Removed the dead `tracker` writes.
* Test: `test_index_truncation_is_flagged`.

### D04-06 — Truncation from *unselected* sections leaked into a report (MEDIUM)

* Report-level `truncated`/`reason_codes` aggregated over all composed
  payloads, not over `chosen`.
* Failing input: `cti_report_sections(bundle, "summary", max_items=2)` with an
  inventory hook yielding 10 items.
* Observed: report contains only `summary` but reports `truncated=True` and
  `OUTPUT_BOUNDED`. Expected: flags describe the returned report only.
* Fix: aggregate over `selected = {name: payloads[name] for name in chosen}`
  (`:1345-1353`).
* Test: `test_unselected_section_truncation_does_not_leak`.

### D04-07 — `track_cti()` claimed truncation at an exactly-filled budget (MEDIUM)

* Return used `"truncated": len(changes) >= max_changes`.
* Failing input: 3 removed objects with `max_changes=3`; every check reported
  `truncated=False`.
* Observed: report-level `truncated=True` although nothing was dropped.
  Expected: `truncated` only when `_bounded()` actually dropped a change.
* Fix: accumulate `any_truncated` from per-check `_bounded()` results (`:1619`,
  `:1668`) and return it (`:1694`). A later check with real drops still flags.
* Tests: `test_exact_change_limit_is_not_reported_as_truncated`,
  `test_further_check_with_changes_after_exact_limit_is_flagged`.

### D04-08 — Markdown heading/bullet injection from a precomputed report (HIGH)

* `render_cti_report()` (markdown) passed `bundle_id`, `method_statement`,
  section names and keys through `_clean_text()` only, which preserves `\n`/`\r`.
* Failing input: `report={"order":["summary","EVIL\n## FAKE SECTION"], ...}` and
  `bundle_id="x\n## EVIL HEADER"`.
* Observed: literal `## FAKE SECTION` / `## EVIL HEADER` lines in the Markdown.
  Expected: no caller-controlled newline can start a Markdown line.
* Fix: local `inline()` helper replaces `\r`/`\n` with spaces for metadata,
  names, keys and values (`:1490-1503`).
* Test: `test_markdown_metadata_cannot_inject_headings`.

### D04-09 — Section allowlist bypass via a crafted `report` (HIGH)

* JSON/JSONL/CSV/Markdown renderers trusted `report["order"]` and
  `report["sections"]` verbatim; JSON emitted unknown sections entirely.
* Failing input: `order=["summary","EVIL\n## FAKE SECTION"]` with a matching
  section payload.
* Observed: `## FAKE SECTION` rendered; JSON `sections` contained the injected
  key. Expected: only allowlisted `SECTIONS` are ever rendered.
* Fix: `_report_order()` filters to `SECTIONS`, existing sections and dedupes
  (`:1396`); used by all renderers, and JSON payload `sections`/`order`/
  `section_count` are rebuilt from it (`:1466-1474`).
* Test: `test_render_filters_non_allowlisted_sections`.

### D04-10 — CSV formula injection via Unicode leading whitespace (MEDIUM)

* `_csv_safe_cell()` (`:881`) stripped only ` \t\r\n` before checking formula
  prefixes.
* Failing input: cells `"\u00a0=SUM(1)"`, `"\u2028=SUM(1)"`.
* Observed: emitted without the `'` guard. Expected: guard any leading
  whitespace a spreadsheet may ignore.
* Fix: `text.lstrip()` (`:888`), covering NBSP, U+2028 and other Unicode space.
* Test: `test_csv_formula_guard_covers_unicode_whitespace`.

## Verified, no defect found

* **Hash-seed determinism** — `_canonical()` sorts mapping keys and sets;
  `_scrub()`/`_ordered()` sort sets by canonical text; renderers sort keys.
  Existing byte-identical `PYTHONHASHSEED` test re-passed after all fixes.
* **STIX export escaping** — type allowlist, `_stix_uuid()` from a 64-hex digest,
  sorted object ids, `ensure_ascii=True`, and backslash/single-quote escaping in
  `_stix_pattern()` all hold; order-insensitivity and escaping tests re-passed.
* **Tracking semantics** — declared-id vs exact-fingerprint pairing, issue
  `recorded`/`resolved` and lead-only upstream verdicts remain intact; all
  tracking invariants re-passed.
* **Section allowlist at selection time** — `parse_sections()` still rejects
  unknown names and canonically orders results (existing tests green).

## Verification

| Command | Outcome |
| --- | --- |
| `python3 -m unittest tests.test_cti_bundle_reporting -q` (baseline, before fixes) | `Ran 61 tests ... OK` |
| `python3 -m unittest tests.test_cti_bundle_reporting -q` (after fixes) | `Ran 73 tests ... OK` |
| `python3 -m compileall -q garbage_intel/cti_bundle_reporting.py tests/test_cti_bundle_reporting.py` | exit 0, no output |
| Final hostile-hook scan across explain / report (json, md, csv) / track | 0 causal words, 0 people values |

Docs `docs/CTI_BUNDLE_REPORTING.md` were updated to describe recursive
neutralisation, reason-code token validation, the expanded people aliases,
Unicode-whitespace CSV guards, section filtering, and the corrected truncation
semantics. No git index operation was performed.
