# Offline Git reporting (`garbage_intel.git_reporting`)

This module closes the four Git-domain verbs that turn collected evidence into
something an analyst can read, move or monitor:

| Verb | Function | Purpose |
| --- | --- | --- |
| `explicar` | `explain_git()` | Descriptive statements with reason codes and provenance |
| `exportar` | `export_git()` | Bounded, escaped, deterministic interchange formats |
| `gerar relatorio` | `git_report_sections()` | Validated sections plus a generated method statement |
| `acompanhar` | `track_git()` | Offline comparison of caller-supplied snapshots |

It is standard-library only. There is no subprocess, no network, no scheduler,
no webhook, no execution of input and no wall-clock value in any output, so the
same input always produces the same bytes. Inputs are read and never mutated.
There are no people or username fields anywhere in the results.

## Shared snapshot shape

All four functions accept a mapping (or any object exposing `as_dict()` or a
public `__dict__`) with any of these optional keys:

| Key | Meaning |
| --- | --- |
| `root` | Source root label; only a stable hash is emitted, never the raw path |
| `objects` | Object id -> bytes, or -> mapping of object fields |
| `refs` | Reference name -> object id |
| `packed_refs` | Packed reference name -> object id |
| `packs` | Pack id -> bytes, or -> mapping of pack fields |
| `issues` | List of mappings with `code`/`reason_code`, `subject`, `detail` |
| `totals` | Counter name -> number |
| `notes` | List of strings recorded by upstream analysis |
| `valid` | Boolean validation outcome |
| `changes` | List of change mappings |

A `Result` from `validate_git` or `verify_git_integrity` is accepted directly.
A `GitSource` is accepted through `coerce_source` when `git_model` is present;
before that dependency is integrated the module uses local equivalents of
`ValidationError`, `GitLimitError` and `coerce_source`, so it remains importable
and testable on its own.

Malformed entries are not exceptions and are never executed. They become issues
carrying a reason code (for example `MALFORMED_INPUT`), and processing
continues within bounded limits.

## `explain_git(snapshot, *, source=None, max_statements=200)`

Returns `{"format": "git-explanation", "statements": [...], "reason_codes":
[...], "issues": [...], "limitations": [...], "notes": [...]}`.

Each statement has:

- `statement_id`-free, stable structure: `kind`, `text`, `subject`, `predicate`,
  `value`, `reason_codes`, `provenance`;
- `reason_codes`: why the statement exists (e.g. `OBJECT_PRESENT`,
  `REF_PRESENT`, `VALIDATION_FAILED`, `CHANGE_OBSERVED`), always drawn from the
  public `REASON_CODES` registry;
- `provenance`: `artifact` (which supplied collection), `field` and `stable_id`
  of the exact entry it was read from;
- `subject` and `provenance.stable_id`: hashes, so no raw path or identifier
  leaks into the explanation.

Statements are strictly descriptive — presence, counts, references, recorded
issues, validation outcomes and observed differences. Limitation statements
always include `NO_CAUSAL_INFERENCE` and `PEOPLE_FIELDS_OMITTED`; no causal
vocabulary (`caused`, `because`, `led to`, `due to`, `triggered`, `resulted`,
`therefore`, `consequently`, `as a result`, `implies`) is emitted.

`max_statements` (1..200) bounds the output. Overshoot produces an
`OUTPUT_BOUNDED` issue instead of silent truncation.

## `export_git(records, *, format="json", columns=None, max_rows=500, max_columns=64)`

Returns `{"format", "format_version", "content", "columns", "row_count",
"truncated", "reason_codes"}`. `content` is the rendered string.

Supported formats:

- `json` — one object with `columns`, `row_count` and `rows`, `sort_keys=True`;
- `jsonl` — one compact JSON object per row, no envelope;
- `csv` — header plus quoted rows via `csv.writer` with `\n` line endings;
- `markdown` — pipe table with an escaped header and separator row;
- `html` — `<table>` with `html.escape(..., quote=True)` on every cell.

Safety and determinism:

- **Formula-safe CSV:** any cell whose first (non-leading-whitespace) character
  is `=`, `+`, `-` or `@`, or that starts with a tab/carriage return, is prefixed
  with a single quote.
- **Escaping:** HTML escapes all text; Markdown escapes backslash, pipe,
  backtick, `*`, `_`, `<`, `>`, `[`, `]` and flattens line breaks to `<br>`;
  JSON families use standard JSON string escaping.
- **Ordering:** columns are sorted (or taken from an explicit, de-duplicated
  list) and rows are sorted by a stable SHA-256 id of their canonical content,
  so input order cannot change the output.
- **People:** top-level and nested keys such as `author`, `committer`, `name`,
  `email`, `username`, `login`, `actor`, `owner` and the `*_name`/`*_email`
  variants are dropped before rendering.
- **Bounds:** `max_rows` (1..500) and `max_columns` (1..64) cap the export;
  over-size strings and nested lists are truncated and `truncated`/`OUTPUT_BOUNDED`
  record it. Control characters are replaced with spaces.

An unknown format or bad limit raises `ValidationError`.

## `git_report_sections(sections=None, *, snapshot=None, source=None, max_items=100)`

Returns `{"format": "git-report", "order": [...], "sections": {...},
"method_statement": ..., "reason_codes": [...]}`.

Sections are validated against the allow-list
`summary, methodology, objects, refs, packs, integrity, changes, limitations`.
`None`, `""` or `"all"` selects every section; a comma-separated string or a
sequence of names is accepted, output follows the allow-list order, and an
unknown name raises `ValidationError`.

The `methodology` section carries a **generated** method statement built only
from the supplied snapshot: the number of objects, references and packs, the
number of recorded issues, whether validation was reported, and explicit
statements that no network/scheduler/webhook/execution happened and that no
causal relationship is asserted. It cannot claim work that was not supplied.
Each section payload is a bounded, people-free, scrubbed copy of the relevant
artifacts.

## `track_git(snapshots, *, max_changes=500, notes=None)`

Returns `{"format": "git-tracking", "check_count", "checks", "changes",
"truncated", "reason_codes", "notes"}`.

Consecutive supplied snapshots are compared by identity (stable id) of objects,
refs, packed refs and packs; issues are compared by stable id and reported as
`recorded` or `resolved`. Changes are labelled `added`, `removed`, `changed`,
`recorded` or `resolved` and always carry `CHANGE_OBSERVED` plus provenance
identifying the check index and artifact. Checks are numbered from zero — there
are no timestamps. Notes state explicitly that the comparison is offline over
supplied snapshots only, that no scheduler, webhook, polling or network is
used, and that no cause is inferred. Fewer than two snapshots yields a
zero-check result with an explanatory note.

`max_changes` (1..500) caps the total number of changes across all checks.

## Limits

| Constant | Default |
| --- | --- |
| `MAX_STATEMENTS` | 200 |
| `MAX_ROWS` | 500 |
| `MAX_COLUMNS` | 64 |
| `MAX_ITEMS` | 256 (per nested collection) |
| `MAX_TEXT_CHARS` | 2000 |
| `MAX_SECTION_ITEMS` | 100 |
| `MAX_TRACK_CHANGES` | 500 |

## Verification

```sh
python3 -m unittest tests.test_git_reporting -v
```

The 37 tests cover explanation provenance and reason codes, absence of causal
language and people fields, all five export formats with escaping and
formula-safe CSV, deterministic ordering, section validation and generated
method text, and offline snapshot tracking with bounded, timestamp-free output.
