# CTI bundle reporting (`explicar`, `exportar`, `gerar relatório`, `acompanhar`)

`garbage_intel/cti_bundle_reporting.py` closes the four reporting verbs for the
offline CTI-bundle domain (ETAPA 004/T006). It composes the sibling work
packages without reimplementing them:

| Work package | Hooks used here |
| --- | --- |
| `cti_bundle_model` | `coerce_bundle`, `stable_id`, `Result`, `ValidationError`, `CtiLimitError` |
| `cti_bundle_inventory` | `inventory_cti`, `classify_cti`, `index_cti` |
| `cti_bundle_compare` | `compare_cti_bundles`, `detect_cti_changes`, `correlate_cti_records` |
| `cti_bundle_integrity` | `validate_cti`, `verify_cti_integrity` |

The hooks are optional at import time: the module imports cleanly before
integration and derives equivalent, bounded views directly from caller-supplied
data when a hook is absent. When a hook raises `CtiLimitError`, its verdict is
captured as a bounded `OUTPUT_BOUNDED` issue rather than propagated. Verification
against the real implementations is complete in this workspace; the local views
keep the entry points independently testable if a sibling package has not
landed.

## Scope and limits

- **Offline, in-process.** Data comes only from caller-supplied snapshots. No
  network, polling, scheduler, webhook, subprocess, execution of caller data or
  file write occurs. Renderers return text to the caller; no stream or handle is
  ever returned.
- **Read-only.** No workspace, case or schema mutation; no database access.
- **No people/attribution.** People/account keys are dropped before anything is
  rendered. Keys are normalised (case, padding, zero-width characters, compound
  spellings such as `"Author Name"` or `"reported_by"`) before matching, so an
  enriched export cannot leak a value under a mangled field name. Correlations
  join only declared object references, never people. Statements are
  descriptive: no cause, intent or identity is inferred. Caller text carrying
  causal vocabulary (e.g. `"caused by"`) is neutralised to `"declared alongside"`
  recursively, including nested values, mapping keys, provenance, notes and
  issue details in both explanations and reports. Upstream reason codes are
  validated as stable tokens (a malformed token becomes `MALFORMED_INPUT`), so
  free text cannot masquerade as a reason code.
- **Bounded.** Every collection is capped (`MAX_STATEMENTS = 200`,
  `MAX_ROWS = 500`, `MAX_COLUMNS = 64`, `MAX_ITEMS = 256`,
  `MAX_SECTION_ITEMS = 100`, `MAX_CHANGES = 500`, nesting depth `MAX_DEPTH = 8`,
  text `MAX_TEXT_CHARS = 2000`). Reaching a cap sets `truncated: true` and adds
  the `OUTPUT_BOUNDED` reason code.
- **Deterministic.** Mapping keys are sorted recursively, sets are rendered in
  canonical order (independent of `PYTHONHASHSEED`), unknown object types are
  reduced to a stable type token instead of `repr`, and no wall-clock value or
  locale enters the output. Two runs over logically identical snapshots are
  byte-equal.
- **Escaped.** CSV cells are guarded against spreadsheet formula injection
  (including leading spaces, tabs and Unicode whitespace such as NBSP),
  Markdown escapes table and markup characters, and report values are
  HTML-escaped before rendering. Newlines in report metadata and keys cannot
  create new Markdown headings or bullets, and every renderer exposes only
  allowlisted sections, even when a precomputed report is supplied.

## Snapshot shape

The four entry points accept a tolerant *snapshot* mapping with any of these
optional keys:

```text
objects        list of CTI object mappings (STIX/MISP/OpenCTI records)
relationships  list of relationship/correlation mappings
issues         list of mappings with code/reason_code, subject, detail
totals         mapping of counter name -> number
notes          list of strings recorded by upstream analysis
valid          boolean validation outcome
digest         declared digest string for tamper evidence
changes        list of change mappings
```

A `Result` from `validate_cti` or `verify_cti_integrity` (which exposes
`as_dict()`) is accepted directly, as is a plain list of CTI records or a
`{"objects": [...]}` wrapper. `source` is an optional alias for the snapshot.
Caller data is deep-copied before use and is never mutated.

## Public API

| Symbol | Purpose |
| --- | --- |
| `explain_cti(snapshot=None, *, source=None, max_statements=200)` | Provenance statements with reason codes and no inferred causality |
| `export_cti(records, *, format="json", columns=None, max_rows=500, max_columns=64, max_text=2000)` | Bounded, escaped, deterministic text in five formats |
| `cti_report_sections(snapshot=None, sections=None, *, source=None, max_items=100)` | Compose validated report sections |
| `render_cti_report(snapshot=None, *, sections=None, format="json", report=None, source=None, max_items=100)` | Validate selection and render the report to text |
| `report_manifest(report=None, *, fmt=None, format=None)` | Bounded manifest of a composed report |
| `track_cti(snapshots, *, max_changes=500, notes=None)` | Compare supplied snapshots in order (no scheduler or network) |
| `parse_sections(raw)` / `parse_format(raw)` / `validate_format(format)` | Validate section/format selections |
| `canonical(value)` / `stable_id(value)` | Deterministic canonical form and SHA-256 identifier |

`ValidationError`, `CtiLimitError`, `Result`, `coerce_bundle` and `stable_id`
are re-exported from the shared contract where available, so callers can import
them from one place. Portuguese aliases (`explicar_cti`, `exportar_cti`,
`acompanhar_cti`) and `render_report` are provided.

### `explain_cti`

Each returned statement has:

```json
{
  "kind": "observation | limitation",
  "text": "descriptive statement, no causal language",
  "subject": "<stable id>",
  "predicate": "was_supplied | was_recorded | was_reported | ...",
  "value": "<bounded, people-free value>",
  "reason_codes": ["RECORD_PRESENT"],
  "provenance": {"artifact": "...", "field": "...", "stable_id": "<64 hex>"}
}
```

Reason codes explain *why* a statement exists, never what produced the data.
`NO_CAUSAL_INFERENCE`, `PEOPLE_FIELDS_OMITTED` and `NO_PEOPLE_CORRELATION`
limitation statements are always appended. Reason codes from `REASON_CODES` are
the only ones emitted. Malformed entries become reason-coded issues instead of
exceptions. The result also carries `bundle_id`, `reason_codes`, `issues`,
`limitations` and `notes`.

### `export_cti`

Supported formats: `json`, `jsonl` (aliases `jsonlines`, `json-lines`), `csv`,
`markdown` (alias `md`) and `stix`.

- **json** — `format`, `format_version`, `columns`, `row_count`, `rows`,
  `truncated`; sorted keys and stable ordering.
- **jsonl** — one canonical JSON object per row.
- **csv** — deterministic header plus quoted rows; formula-like cells are
  prefixed with `'`.
- **markdown** — escaped table with `|`, `` ` ``, `*`, `_`, `<`, `>`, `[]`,
  backslashes and line breaks neutralised.
- **stix** — a STIX 2.1 bundle with deterministic UUIDv5-style identifiers
  derived from the canonical record digest, sorted object ids, and escaped
  indicator patterns. No external STIX library is used.

The result object has `format`, `content` (text only), `columns`, `row_count`,
`truncated` and `reason_codes`. Rows are ordered by stable id, so input order
does not affect the output. Dropping columns at `max_columns` sets `truncated`
and adds `OUTPUT_BOUNDED` just like dropping rows at `max_rows`.
People/account fields are omitted in every format.

### `cti_report_sections` / `render_cti_report`

`sections` accepts `None`/`""`/`"all"`, a comma-separated string, or any
bounded iterable of names. Unknown names raise `ValidationError`. Results are
always ordered by `SECTIONS`:

```text
summary, inventory, classification, index, validation, integrity,
correlation, explanation, methodology, limitations
```

The `methodology` section carries a generated method statement derived only
from the records actually processed. It reports object/relationship counts, the
validation verdict, the offline guarantees and that no causal relationship is
asserted. The `limitations` section restates the no-causality, no-people and
tamper-evidence-only boundaries. An integrity section always states that the
digest is tamper evidence, not a digital signature or a trusted timestamp.

Report render formats are `json`, `jsonl`, `csv` and `markdown`. The format is
validated before any section is composed. The JSON renderer uses canonical,
sorted, escaped values; CSV uses `section,key,value` rows with formula-safe and
HTML-escaped cells; Markdown blocks cannot be injected from record values or
from report metadata. Each section reports its own `truncated` flag (including
`index`), and the report-level `truncated` / `OUTPUT_BOUNDED` marker reflects
only the selected sections.

### `track_cti`

Consecutive supplied snapshots are diffed by declared record identifier first
and exact-content fingerprint second. A record that keeps its declared `id` but
changes content is `changed`; undeclared records are matched only by exact
content. No fuzzy or guessed identity is used, and no cause is inferred for a
difference. Issues are reported as `recorded`/`resolved`. Optional upstream
`compare_cti_bundles` / `detect_cti_changes` verdicts are included as leads with
their own artifact names. The result has `check_count`, `checks` (with before/
after stable ids), `changes`, `truncated`, `reason_codes` and `notes`. No
wall-clock timestamps are produced. `truncated` is set only when a change is
actually dropped, so reaching `max_changes` exactly does not claim truncation.

## Invariants tested

- every explanation statement carries a reason code and provenance, and no
  causal language appears in the output;
- caller causal text is neutralised recursively (nested values, mapping keys,
  provenance, report notes and issue details), people/account fields and their
  aliases are omitted, and malformed entries become reason-coded issues;
- all five export formats produce deterministic, escaped text; STIX ids are
  order-insensitive and patterns are escaped;
- CSV formulas are guarded (including Unicode leading whitespace), Markdown
  headings cannot be injected via metadata/keys, JSON is sorted;
- section selection is validated and canonically ordered; unknown sections or
  formats raise `ValidationError`; generated method text tracks the supplied
  data;
- reports are bounded, people-free, deterministic, expose only allowlisted
  sections, flag column/index truncation and cannot inject Markdown lines or
  CSV formulas;
- tracking detects added/removed/changed records with stable identities, needs
  at least two snapshots, produces no timestamps, and does not claim truncation
  at an exactly-filled change budget;
- input is never mutated and no network/filesystem/thread calls appear in the
  module source;
- output is byte-identical under different `PYTHONHASHSEED` values.

## Verification

```sh
python3 -m unittest tests.test_cti_bundle_reporting -v
python3 -m compileall -q garbage_intel/cti_bundle_reporting.py tests/test_cti_bundle_reporting.py
```

No data leaves the process, and no status or API file is modified by this work
package.
