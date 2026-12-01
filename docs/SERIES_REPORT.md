# Series report generation (`gerar relatório`)

`garbage_intel/series_report.py` is a series-specific **section selector**. It
composes the existing series work packages into one bounded, deterministic
report and renders it in-process. It does not reimplement inventory,
validation, classification, explanation, integrity or export logic.

## Scope and limits

- **Offline, in-process.** Records come only from caller-supplied data. There
  is no network access, no file write, no scheduler, no webhook and no
  execution of caller data. Rendering returns a `str` to the caller.
- **Read-only.** No workspace, case or schema mutation; no database access.
- **No people/attribution.** People/username keys (author, email, user,
  account, profile, reputation, …) are dropped before rendering. Keys are
  normalised (case, padding, zero-width characters and compound spellings such
  as `"Author Name"` or `"author_name"`) before matching, so an enriched export
  cannot leak a value under a mangled field name. A classification is a *lead
  for review*, not an attribution; no cause, identity, intent or behaviour is
  inferred from proximity.
- **Bounded.** Lists are capped at `MAX_ITEMS = 100`, text at
  `MAX_TEXT = 2000`, nested depth at `MAX_DEPTH = 8`, CSV output at
  `MAX_CSV_ROWS = 500`. When a cap is reached the report sets
  `truncated: true` and adds the `OUTPUT_BOUNDED` reason code. Section
  selection scans at most `MAX_ITEMS` names, so an unbounded iterator cannot
  hang the selector.
- **Escaped.** Every record value has control characters removed and is
  HTML-escaped before it enters a section. Renderers do not re-escape
  already-scrubbed text; pipes are rendered as `&#124;` in Markdown/CSV and
  formula-like CSV cells (including ones preceded by spaces or tabs) are
  prefixed with `'`. Markdown values and generated method text have line
  breaks flattened, so one record value cannot inject a new heading or line.
- **Deterministic.** Unrecognised object types are represented by a stable
  type token instead of `repr`, which may embed a memory address or people
  data. Two reports composed from logically identical records are byte-equal.
- **Test status.** `python3 -m unittest tests.test_series_report -v` passes
  (35 tests). The selector tests inject contract-shaped stand-ins and one
  integration test exercises the real sibling work packages when they are on
  disk. Verification against the real implementations is complete in this
  workspace; the stand-ins keep the selector independently testable if a
  sibling package has not landed.

## Public API

| Symbol | Purpose |
| --- | --- |
| `SECTIONS` | `("inventory", "validation", "classification", "explanation", "integrity", "methodology")` |
| `FORMATS` | `("json", "csv", "markdown")` |
| `REASON_CODES` | Documented codes emitted by the selector |
| `parse_sections(raw)` | Validate and canonically order a section selection (any bounded iterable) |
| `parse_format(raw)` | Validate a renderer format |
| `series_report_sections(events, sections=None, *, max_items=100)` | Compose selected sections into a report dict |
| `render_series_report(events=None, *, sections=None, format="json", report=None, max_items=100)` | Validate selection and return the rendered `str` |
| `report_manifest(report=None, *, fmt=None, format=None)` | Bounded manifest of a composed report |

`ValidationError`, `SeriesLimitError` and `Result` are re-exported from the
shared contract (`series_common` / `errors.py`) so callers can import them from
one place.

## Section selection

`sections` accepts:

- `None`, `""` or `"all"` — every known section (the default);
- a comma-separated string, e.g. `"inventory,integrity"`;
- any iterable of names, e.g. `["integrity", "inventory"]` or a generator.

Unknown names raise `ValidationError`. Results are always ordered by
`SECTIONS`, so the output does not depend on the order in which a caller
listed them. Duplicate names are deduplicated. Mappings and non-iterable
values are rejected; iterables are scanned at most `MAX_ITEMS` names deep.

The default render includes all six sections. Five sections are composed from
the work packages; the sixth, `methodology`, carries a **generated method
statement** derived only from the records actually processed. The statement
reports how many series were inventoried, how many validation issues were
recorded, the classification lead ("for review, not attribution"), how many
explanations carried their sources, the integrity verdict, the sections
included, and the offline/no-causality guarantees.

## Composition

| Section | Work package | Key output fields |
| --- | --- | --- |
| `inventory` | `series_catalog.inventory_series` | `items`, `totals`, `issues`, `notes`, `valid` |
| `validation` | `series_validation.validate_series` | `valid`, `issues` (stable reason codes), `reason_codes`, `totals` |
| `classification` | `series_classifier.classify_series` | `label`, `reason_codes`, `evidence`, `totals` |
| `explanation` | `series_explain.explain_series` | `statements` (with provenance), `reasons`, `evidence_refs`, `totals` |
| `integrity` | `series_integrity.series_digest` + `verify_series_seal` | `digest`, `valid`, `first_mismatch_index`, `issues`, `notes` |
| `methodology` | generated here | `statement`, `steps`, `reason_codes`, `notes` |

Inputs are coerced once through `series_common.coerce_events` on a deep copy;
the caller's object is never mutated. A `SeriesLimitError` from a work package
is recorded as a `SERIES_LIMIT` issue rather than propagating. Values of an
unrecognised object type are reduced to a stable `<TypeName>` token during
scrubbing and canonicalisation, keeping digests and set ordering deterministic.

Because the sibling modules are owned by separate work packages, imports are
optional at module import time. Each section raises a clear `RuntimeError`
naming the missing callable only if that section is actually requested before
integration. Validation awaits integration only in environments where those
packages have not landed.

## Renderers

`render_series_report` validates the format **before** composing sections, so
an invalid format never triggers work. Three formats are supported:

- **json** — canonical `json.dumps(sort_keys=True, separators=(",", ":"))`;
  `export_series_json`/`export_series` is preferred when available.
- **csv** — columns `section,key,value`, one row per scalar/leaf; formula-like
  cells are prefixed with `'`, pipes become `&#124;`, and rows are capped.
- **markdown** — a `# Series report` heading, the series id, the method
  statement, and one `## <section>` block per selected section. Line breaks in
  record values are flattened to spaces so a value cannot start a new line.

All three are deterministic: two renders of the same records are byte-equal,
and `json.dumps(report, sort_keys=True)` round-trips identically. The output
string is returned to the caller; nothing is written or transmitted.

## Invariants tested

- default render has six sections plus a generated method statement;
- any known subset can be selected, in canonical order;
- unknown section or format raises `ValidationError`;
- output is deterministic, input is not mutated, record content is escaped and
  people fields are dropped;
- bounds set `truncated` / `OUTPUT_BOUNDED`;
- padded, compound and zero-width people-field names are dropped;
- opaque object values render deterministically without memory addresses;
- CSV formula guards cover leading spaces/tabs, and record values cannot
  inject Markdown lines;
- generators are accepted as section selections and unbounded iterables are
  rejected under the scan bound;
- a seal verifier with either one or two positional arguments is supported;
- a missing work package names the unavailable callable;
- no network/filesystem/thread calls appear in the module source.

## Verification

```sh
python3 -m unittest tests.test_series_report -v
python3 -m compileall -q garbage_intel/series_report.py tests/test_series_report.py
```

No data leaves the process, and no status or API file is modified by this
work package.
