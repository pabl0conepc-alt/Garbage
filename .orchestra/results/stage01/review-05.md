# Reviewer R5 — Stage 01 (Fase C) → Stage 002 implementation plan

## Verdict

Stage 01's audited inventory (`docs/implementation/FEATURE_STATUS.json`, generated
2026-11-30T04:33:57+00:00; `docs/implementation/MASTER_ROADMAP.md`) is a sound
base for a single-domain Stage 002. Of the 732 capabilities, 148 are `planned`,
360 `partial`, 181 `existing` and 43 `needs_research`. The correct next move is
**not** to spread implementers across many domains, but to close one cohesive
domain whose gaps are almost all `partial` (glue work over already-tested
primitives) and whose primitives are standard-library-only. I recommend
**Anomalias (séries temporais)** for Stage 002, executed as **14 non-overlapping
work packages**, closing **all 9 open capabilities** of that domain (8 `partial`
+ 1 `planned`) while leaving its 3 `existing` capabilities as regression
guards. No source, docs, tests or git index were modified by this review; only
this file was written.

## Selected domain

**Anomalias — séries temporais.** Data supporting the choice:

| Domain (from MASTER_ROADMAP) | Open caps | Status mix | Building blocks already in repo | Stdlib feasibility | Effort |
| --- | ---: | --- | --- | --- | --- |
| **Anomalias** | **9** | 8 partial, 1 planned | `temporal_hunt.py` (`compare_timelines` :1067, `detect_frequency_shifts` :543, `group_by_temporal_signature` :1459, `annotate_event` :1313, `review_timezone_divergence` :1351, `detect_event_duplicates` :1410, `import_plaso_timeline` :38, `import_timesketch_results`, `record_parser_versions`), tested by `tests/test_w3_19b.py` (449 lines, G-0918..G-0934); `static_triage.py:1209` / `malware_triage.py:1168` `analyze_timestamp_anomalies`; `monitoring.py:146,262` (cadence + diff); `reporting.py:234,390,659,856`; `validation.py:55,497`; `docs/W3_19B.md` | 100% — no third-party dep; the only `planned` item (`classificar`) is feasible as a rule-based classifier reusing `detect_frequency_shifts`; scikit-learn stays deliberately absent | **Low** (flows + glue) |
| Disco | 3 | 3 partial | `partition_tables.py` (MBR/GPT, CRC32, overlap detection) | 100% | Low, but only 3 caps → poor value |
| Supply chain / SBOM CycloneDX / SBOM SPDX | 2 + 4 + 4 | all partial | `supply_chain.py` (1.2k+ lines, SBOM/VEX/VDR/attestations/licences) | 100% | Medium; spans 3 domains, high function-count per cap |
| Linux forensics | 12 | 12 partial | `linux_artifacts.py`, `unix_artifacts.py`, `temporal_hunt.py` | 100% | High: many parsers and per-verb flows, less cohesive |
| OCR / Vídeo / Áudio / Integridade Git / Inventário de serviços / Threat modeling / Segurança de IA | 12 each | mostly `planned`/`needs_research` | no parser or data model in repo | External tools/data models needed | Very high → defer |

Anomalias has the highest open-capability count among domains whose gaps are
overwhelmingly `partial` with proven, deterministic, tested, stdlib primitives
already present. The 3 `existing` capabilities (`comparar`, `correlacionar`,
`detectar alterações`) are not reimplemented; they become the regression
backbone of the integration package. All 9 gaps share one input model
(an ordered series of timestamped events with provenance), one bounded size
regime (`temporal_hunt.py` caps input at 20 000 events), and one output style
(plain dicts / frozen dataclasses with `as_dict()`, `issues`, `notes`,
`totals`) — so 10 small modules can be written in parallel without design
drift.

Policy fit: the domain operates on operator-supplied bytes/exports only; it
introduces no people, username, breach or stealer-log data; no network and no
execution of input; no new module-registry row (gate on the existing
`analytics` module, `db.py:360`) and no schema migration (version stays 20).

## Module layout

Every path below has **exactly one owning work package**. No two packages edit
the same file. New modules follow the `partition_tables.py` / `supply_chain.py`
contract: stdlib only, caller-supplied data, no network/device/exec, bounds,
deterministic ordering, no input mutation, malformed *data* → `issues`, invalid
*arguments* → `TypeError`/`ValueError`.

**New analysis modules (`garbage_intel/`)** — prefix `series_` (no collision
with existing files; verified):

| File | Responsibility | Closes |
| --- | --- | --- |
| `garbage_intel/series_common.py` | Pure shared primitives: `coerce_events` (list / `{"events": ...}` / JSON text / bytes), `normalise_timestamp`, `series_key`/`series_id` (stable SHA-256 over canonical events), bounds constants (`MAX_EVENTS=20000`, `MAX_SERIES=500`, `MAX_TEXT`, `MAX_INDEX_BYTES=10MiB`), `bounds_check` | foundation |
| `garbage_intel/series_catalog.py` | `inventory_series`, `catalog_summary`: group events into distinct series, dedup by native id and raw content, stable ids, time range, provenance kept separate | inventariar |
| `garbage_intel/series_index.py` | `build_series_index`, `query_series_index`, `write_index`, `read_index`, `index_stats`: deterministic serializable index; explicit operator-supplied JSON path only (atomic temp+replace), **no DB/schema change** | indexar |
| `garbage_intel/series_validation.py` | `validate_series`, `series_schema_report`, `assert_parseable_series`: per-record errors with stable reason codes; reuses `validation.clean_text/json_records` and `review_timezone_divergence` read-only | validar |
| `garbage_intel/series_integrity.py` | `series_digest`, `seal_series`, `verify_series_seal`: SHA-256 + per-record hash chain with `first_mismatch_index`; explicit "not a signature / not a trusted timestamp" notes | verificar integridade |
| `garbage_intel/series_classifier.py` | `classify_series`, `classify_series_set`: rule-based `flat/rising/falling/spiky/gappy/insufficient` with reason codes and evidence counts, built on `detect_frequency_shifts` | classificar |
| `garbage_intel/series_explain.py` | `explain_series`: one entry point composing `annotate_event`, `review_timezone_divergence` and anomaly notes; stable reason codes, provenance per statement, no inferred causality | explicar |
| `garbage_intel/series_export.py` | `export_series_csv`, `export_series_json`, `export_series_markdown`, `SUPPORTED_FORMATS`: bounded, deterministic, formula-safe CSV, escaped output | exportar |
| `garbage_intel/series_report.py` | `series_report_sections`, `render_series_report`, `report_manifest`: section selector composing the above, method statement from `report_sections.py` | gerar relatório |
| `garbage_intel/series_watch.py` | `create_series_watch`, `run_series_watch`, `list_series_watches`, `watch_diff`, `due_series_watches`: offline baseline/change tracking reusing `monitoring.py` cadence semantics; **manual run only**, no scheduler thread and no webhook in Stage 002 | acompanhar |

**Tests (`tests/`)** — one file per module plus API/integration:
`tests/test_series_common.py`, `tests/test_series_catalog.py`,
`tests/test_series_index.py`, `tests/test_series_validation.py`,
`tests/test_series_integrity.py`, `tests/test_series_classifier.py`,
`tests/test_series_explain.py`, `tests/test_series_export.py`,
`tests/test_series_report.py`, `tests/test_series_watch.py`,
`tests/test_series_api.py`, `tests/test_series_integration.py`. Fixtures follow
`tests/test_w3_19b.py`: synthetic timestamps, in-memory only, no file/socket
except explicit temp-dir index/watch paths.

**Docs (`docs/`)** — one file per module plus one index:
`docs/SERIES_COMMON.md`, `docs/SERIES_CATALOG.md`, `docs/SERIES_INDEX.md`,
`docs/SERIES_VALIDATION.md`, `docs/SERIES_INTEGRITY.md`,
`docs/SERIES_CLASSIFIER.md`, `docs/SERIES_EXPLAIN.md`, `docs/SERIES_EXPORT.md`,
`docs/SERIES_REPORT.md`, `docs/SERIES_WATCH.md`, `docs/SERIES_ANALYSIS.md`.
Each states its limits explicitly (no reputation/attribution, no verification
of external truth, bounds).

**API / UI wiring (exclusive owners):**
- `garbage_intel/api.py` — additive only: `_STATIC_FILES["views-series.js"]`
  and read-only routes under `/api/series/*`; gate on `analytics`; unknown-field
  rejection via the existing `_reject_unknown` helper; no schema/migration.
- `web/views-series.js` (new), `web/index.html` (one `<script>` tag),
  `web/app.js` (one additive `G.NAV` item with `module: "analytics"`).
- `README.md` (one capability-table row + one offline-doc bullet),
  `docs/implementation/FEATURE_STATUS.json` and
  `docs/implementation/MASTER_ROADMAP.md` (status/evidence updates) — owned by
  the final bookkeeping package only.

## Work packages

Dependencies are listed as WP ids; "none" means the package can start
immediately. Files are disjoint across all 14 packages.

**WP-01 — shared primitives (foundation).**
Objective: implement the pure primitives every other module imports.
Files: `garbage_intel/series_common.py`, `tests/test_series_common.py`, `docs/SERIES_COMMON.md`.
Acceptance: `coerce_events` gives identical canonical records for a list, a
`{"events": ...}` wrapper, a JSON string and bytes; input never mutated
(assert with `copy.deepcopy`); canonical SHA-256 identical across dict key
orders; malformed entries counted in `totals.skipped`; non-bytes/text types
raise `TypeError`; oversized input returns `truncated=True` at 20 000 events;
≥ 12 tests.
Dependencies: none.
Verification: `python3 -m unittest tests.test_series_common -v`

**WP-02 — inventory of series (`inventariar`).**
Objective: group imported events into stable, deduplicated series.
Files: `garbage_intel/series_catalog.py`, `tests/test_series_catalog.py`, `docs/SERIES_CATALOG.md`.
Acceptance: two logically identical series in different input orders yield
identical `series_id` and catalog JSON; undated events counted but never
fused; provenance systems kept in separate entries; duplicate native ids and
duplicate raw contents both reported; result contains `totals`, `issues`,
`notes`, `valid`; no people fields are read.
Dependencies: WP-01.
Verification: `python3 -m unittest tests.test_series_catalog -v`

**WP-03 — persistent sidecar index (`indexar`).**
Objective: deterministic serializable index with explicit-path persistence.
Files: `garbage_intel/series_index.py`, `tests/test_series_index.py`, `docs/SERIES_INDEX.md`.
Acceptance: `build_series_index` output round-trips byte-identically under
`json.dumps(sort_keys=True)`; `query_series_index` returns ≤ `limit` entries
sorted by `series_id` and honours signature/provenance/time filters;
`read_index` rejects a >10 MiB or malformed file with `ValidationError`;
`write_index` uses temp+replace and refuses paths outside the caller-supplied
directory; no import of `db.py`, no SQL, no schema change.
Dependencies: WP-01, WP-02.
Verification: `python3 -m unittest tests.test_series_index -v`

**WP-04 — series validation (`validar`).**
Objective: per-record schema validation with stable reason codes.
Files: `garbage_intel/series_validation.py`, `tests/test_series_validation.py`, `docs/SERIES_VALIDATION.md`.
Acceptance: invalid timestamp, missing required field, unknown field and
duplicate id each map to a documented reason code; `series_schema_report`
aggregates counts deterministically; malformed records never raise; bad
argument types raise `TypeError`/`ValueError`; >20 000 events truncated with a
counter; timezone declarations cross-checked via `review_timezone_divergence`.
Dependencies: WP-01.
Verification: `python3 -m unittest tests.test_series_validation -v`

**WP-05 — integrity seal and verification (`verificar integridade`).**
Objective: series-level tamper evidence, distinct from generic evidence custody.
Files: `garbage_intel/series_integrity.py`, `tests/test_series_integrity.py`, `docs/SERIES_INTEGRITY.md`.
Acceptance: reordering, editing or deleting one record sets `valid=False` and
reports the correct `first_mismatch_index`; identical events with different
dict key order produce the same `head`; a declared-digest mismatch is an
`issue`, not an exception; output `notes` state that this is not a digital
signature or trusted timestamp; input not mutated.
Dependencies: WP-01.
Verification: `python3 -m unittest tests.test_series_integrity -v`

**WP-06 — rule-based classifier (`classificar`).**
Objective: close the only `planned` capability without adding a dependency.
Files: `garbage_intel/series_classifier.py`, `tests/test_series_classifier.py`, `docs/SERIES_CLASSIFIER.md`.
Acceptance: synthetic flat, spike, drop and gap fixtures classify exactly as
`flat`, `spiky`, `falling`, `gappy`; too-few samples → `insufficient`;
`bucket_seconds<=0`, `window<=0` or `threshold<=0` raise `ValueError`; every
class carries reason codes and evidence counts; deterministic and non-mutating;
docs say "lead for review, not attribution" and confirm no scikit-learn.
Dependencies: WP-01, WP-02.
Verification: `python3 -m unittest tests.test_series_classifier -v`

**WP-07 — unified explanation (`explicar`).**
Objective: tie the existing annotation/timezone/anomaly primitives into one flow.
Files: `garbage_intel/series_explain.py`, `tests/test_series_explain.py`, `docs/SERIES_EXPLAIN.md`.
Acceptance: output contains `notes`, `reasons`, `evidence_refs`, `totals`; every
statement carries its source/provenance; annotated events are copies (input
unchanged, assert with `copy.deepcopy`); no causal claim from mere proximity;
unknown annotation category rejected; deterministic.
Dependencies: WP-01, WP-02, WP-06.
Verification: `python3 -m unittest tests.test_series_explain -v`

**WP-08 — export serializers (`exportar`).**
Objective: bounded, deterministic, safe output in three formats.
Files: `garbage_intel/series_export.py`, `tests/test_series_export.py`, `docs/SERIES_EXPORT.md`.
Acceptance: JSON round-trip preserves `series_id` and provenance; CSV quotes
newlines/commas and prefixes formula-like cells (per README); Markdown escapes
record content; >cap output sets `truncated=True`; functions return `str`/`bytes`
only (no file or network write); unknown format raises `ValidationError`.
Dependencies: WP-01, WP-02.
Verification: `python3 -m unittest tests.test_series_export -v`

**WP-09 — report generation (`gerar relatório`).**
Objective: a series-specific section selector over the existing renderers.
Files: `garbage_intel/series_report.py`, `tests/test_series_report.py`, `docs/SERIES_REPORT.md`.
Acceptance: default render includes inventory, validation, classification,
explanation, integrity and a generated method statement; any subset of known
sections can be selected; unknown section or format raises `ValidationError`;
output deterministic; all record content escaped; no data leaves the process.
Dependencies: WP-01, WP-02, WP-04, WP-06, WP-07, WP-08.
Verification: `python3 -m unittest tests.test_series_report -v`

**WP-10 — offline series watch (`acompanhar`).**
Objective: baseline/change tracking for a series, reusing cadence semantics.
Files: `garbage_intel/series_watch.py`, `tests/test_series_watch.py`, `docs/SERIES_WATCH.md`.
Acceptance: first run has `status="baseline"`, an identical second run
`"unchanged"`, a changed run `"changed"` with added/removed `series_id`s;
`due_series_watches` produces one catch-up after missed slots, never a burst;
history capped at 50 runs and diff at 500 items; state written atomically only
to an explicit operator-supplied path; no import of `net`, no webhook and no
background thread in this package.
Dependencies: WP-01, WP-02, WP-03, WP-05.
Verification: `python3 -m unittest tests.test_series_watch -v`

**WP-11 — API wiring (exclusive owner of `api.py`).**
Objective: read-only HTTP surface plus the JS MIME allow-list entry.
Files: `garbage_intel/api.py` (additive only), `tests/test_series_api.py`.
Acceptance: routes `/api/series/inventory`, `/validate`, `/classify`,
`/explain`, `/export`, `/report`, `/integrity`, `/index`, `/watch` accept only
the documented fields and reject unknown fields; all are read-only (no mutation
of case records or schema); disabled `analytics` module yields the existing
`ModuleDisabledError` path; payloads obey existing body caps; `_STATIC_FILES`
contains `views-series.js`; no migration and schema version remains 20.
Dependencies: WP-02, WP-03, WP-04, WP-05, WP-06, WP-07, WP-08, WP-09, WP-10.
Verification: `python3 -m unittest tests.test_series_api -v`

**WP-12 — UI wiring (exclusive owner of the three web files).**
Objective: one vanilla-JS screen that drives the new read-only routes.
Files: `web/views-series.js` (new), `web/index.html` (one script tag),
`web/app.js` (one additive `G.NAV` item with `module: "analytics"`).
Acceptance: `node --check web/views-series.js` passes; the existing web/API
contract test `tests/test_web_surface.py` still passes; nav entry hidden when
the `analytics` module is disabled; all rendered record content escaped; no
`eval`, no people/username fields; no new CSS file needed.
Dependencies: WP-11 (for the MIME entry and routes).
Verification: `node --check web/views-series.js && python3 -m unittest tests.test_web_surface -v`

**WP-13 — integration and negative matrix.**
Objective: prove the 9 capabilities compose offline and that failures are bounded.
Files: `tests/test_series_integration.py` (new).
Acceptance: one end-to-end flow (Plaso-like events → inventory → index
round-trip → validate → seal/verify → classify → explain → export → report →
watch baseline/change) exercises all 9 open capabilities; negative cases cover
tampered seal, malformed/oversized index, unknown API fields, oversized event
input, disabled module, cross-provenance fusion attempt and a socket guard that
fails if any network call is attempted; all files written only under
`tempfile.TemporaryDirectory`.
Dependencies: WP-02..WP-10 and WP-11.
Verification: `python3 -m unittest tests.test_series_integration -v`

**WP-14 — docs and status bookkeeping (exclusive owner).**
Objective: make the capability closure auditable.
Files: `docs/SERIES_ANALYSIS.md`, `README.md` (additive row + doc bullet),
`docs/implementation/FEATURE_STATUS.json`, `docs/implementation/MASTER_ROADMAP.md`.
Acceptance: all 9 Anomalias rows move to `existing` with evidence citations to
the exact new functions/tests; the 3 formerly-`existing` rows keep their
citations; status counts become existing 190 / partial 351 / planned 147 /
needs_research 43 (total 732 unchanged); README table gains one row and the
offline-doc list one bullet; no claim of live monitoring, attribution or
people data.
Dependencies: WP-01..WP-13.
Verification: `python3 -m json.tool docs/implementation/FEATURE_STATUS.json >/dev/null && git diff --check`

Parallelism summary: wave 1 = WP-01; wave 2 = WP-02, WP-04, WP-05, WP-08;
wave 3 = WP-03, WP-06; wave 4 = WP-07, WP-09, WP-10; wave 5 = WP-11; wave 6 =
WP-12, WP-13; wave 7 = WP-14. At no point do two active packages share a file.

## Definition of done

Stage 002 is done only when **all** of the following hold:

1. **Unit tests** — every package's named test module passes; ≥ 100 new tests
   added across the 12 new test files; no test skipped except the 34 baseline
   platform skips.
2. **Integration check** — `tests/test_series_integration.py` completes the
   full 9-capability flow; `python3 -m unittest discover -s tests -v` reports
   `OK` with total tests ≥ 3823 and skips ≤ 34 (baseline 3723 / 34 from
   `DEVELOPMENT_STATUS.md` and `README.md`).
3. **Negative tests** — explicit coverage for tamper/reorder, malformed and
   oversized index, unknown API fields, oversized input, disabled module,
   provenance-fusion attempt and the no-network socket guard; all must fail
   closed with documented reason codes, never silently succeed.
4. **Docs** — 11 new `docs/SERIES_*.md` files, one README row/bullet, and
   `FEATURE_STATUS.json` / `MASTER_ROADMAP.md` status/evidence updates; every
   capability's evidence string names a real new function and a real test.
5. **No policy violations** — Python 3.10+ stdlib only; no new package; no
   network, no execution of operator input, no device/mount; no people,
   username, breach or stealer-log data or profile correlation; loopback-only
   server, CSP, `no-store` and escaping untouched; schema version stays 20
   (no migration, no new module-registry row — gate on `analytics`); read-only
   API; watch/export state confined to explicit operator-supplied paths.
6. **Clean tree checks** — `python3 -m compileall -q garbage_intel tests`,
   `for f in web/*.js; do node --check "$f"; done`, `git diff --check` all
   produce no errors.

## Deferred

- **Stage 002 scope limits:** continuous/scheduled series watcher thread and
  opt-in webhook delivery (manual `run_series_watch` only in Stage 002);
  DB-backed persistent index with a v21 migration (sidecar JSON only now);
  third-party/statistical classifiers (rule-based only now); cross-domain
  correlation of series with Windows artifacts or IDS alerts.
- **Stage 003+ by roadmap order:** the remaining 60+ domains, especially the
  high-count `planned`/`needs_research` families — OCR, Vídeo, Áudio (12 each),
  Integridade Git, Inventário de serviços, Threat modeling, Segurança de IA
  (12 each), Resposta endpoint/VQL (12 `needs_research`), Testes de API (12
  `needs_research`), Transparência/Rekor (12), Memória/Volatility (12),
  SAST AST flows, and Invader/DAST external-tool adapters. These need external
  tooling, licensing decisions or new data models and must not be smuggled into
  Stage 002 to protect the value/effort ratio.
- **Never implemented by policy:** people/username search, breach and
  stealer-log data, profile correlation, live target exploitation or covert
  collection; expanded media forensics beyond the existing planned module.
- **Verification gaps that remain open across stages:** live API keys against
  real services, native builds off Linux, real-browser suite, Parquet
  cross-implementation checks (see `DEVELOPMENT_STATUS.md` § Not verified).

## Verification commands

Per-package (run as each package completes):

```sh
python3 -m unittest tests.test_series_common -v
python3 -m unittest tests.test_series_catalog -v
python3 -m unittest tests.test_series_index -v
python3 -m unittest tests.test_series_validation -v
python3 -m unittest tests.test_series_integrity -v
python3 -m unittest tests.test_series_classifier -v
python3 -m unittest tests.test_series_explain -v
python3 -m unittest tests.test_series_export -v
python3 -m unittest tests.test_series_report -v
python3 -m unittest tests.test_series_watch -v
python3 -m unittest tests.test_series_api -v
node --check web/views-series.js && python3 -m unittest tests.test_web_surface -v
python3 -m unittest tests.test_series_integration -v
python3 -m json.tool docs/implementation/FEATURE_STATUS.json >/dev/null && git diff --check
```

Stage-wide gate:

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q garbage_intel tests
for f in web/*.js; do node --check "$f"; done
git diff --check
python3 tools/check_fixtures.py
```
