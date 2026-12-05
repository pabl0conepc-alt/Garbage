# Secure configuration baselines (Configuração segura)

`garbage_intel/secure_config.py` reads a configuration baseline that the
analyst already exported from their own tooling and answers inventory,
validation, integrity, indexing, correlation, change-detection, export and
reporting questions about it.

It is **offline and metadata-only**: the document is parsed, bounded,
normalised and compared in memory. Nothing opens a socket, executes supplied
content, resolves a remote check or writes a file. Only the Python standard
library is used.

## Input document

A mapping (already parsed) or JSON text/bytes:

```json
{"baseline": [
  {"id": "b-1", "target": "db-01", "check": "tls.min_version",
   "expected": "1.2", "actual": "1.1", "severity": "critical"}
]}
```

| Field | Rule |
| --- | --- |
| `id`, `target`, `check` | required, non-empty after stripping |
| `expected`, `actual` | required strings; may be empty (reported by integrity) |
| `severity` | `low`, `medium`, `high`, `critical` (case-insensitive, normalised to lower case) |

Unknown record and document keys are ignored. Strings are stripped; the
severity is lower-cased. A document that is not an object with a `baseline`
list of objects raises `garbage_intel.errors.ValidationError`.

## Limits

| Constant | Value | Meaning |
| --- | --- | --- |
| `MAX_BASELINE_ENTRIES` | `100_000` | maximum records in `baseline` |
| `MAX_STRING_LENGTH` | `4096` | maximum characters per record field |
| `MAX_DOCUMENT_BYTES` | `8 MiB` | maximum JSON text/bytes accepted |

`BASELINE_FIELDS` and `SEVERITIES` expose the canonical field and severity
order used by every result.

## API

### `inventory_baselines(document)`

Returns `total`, `by_target` (sorted), `by_severity` (all four severities in
`SEVERITIES` order, zeros included) and `items`, sorted by
`(id, target, check, expected, actual, severity)`. Duplicate ids are kept.

### `validate_baselines(document)`

Structural validation. Returns `valid`, `problems` (one line per problem, in
record/field order) and `counts` (`entries`, `valid`, `invalid`,
`by_severity` for valid records). A malformed *document* raises
`ValidationError`; malformed *records* are reported, not raised, so one pass
shows every problem.

### `verify_baselines_integrity(document)`

Returns `valid`, `issues` and `digest`.

* duplicate ids (`duplicate id: <id> (<n> occurrences at [...])`), sorted first;
* empty fields (`baseline[i].field: empty field`);
* expected/actual drift (`baseline[i] id=...: drift (expected=..., actual=...)`).

`digest` is `sha256:<hex>` over the normalised document: canonical fields only,
stripped strings, lower-case severity, records sorted. Reordering the input
therefore does not change the digest, while duplicate records still do.
Empty identifier fields are tolerated here so they can be reported.

### `index_baselines(document)`

Returns `count`, `unique`, `duplicates` (sorted) and `by_id`, sorted by id.
Each entry has `position` (first occurrence), `positions` (all occurrences in
document order), `record` (first record) and `duplicate`.

### `correlate_baselines(left, right)`

Matches records by `(target, check)`. Records sharing a key are paired in
sorted order. Returns `matched` (`target`, `check`, `left`, `right`),
`missing` (left only), `extra` (right only), `counts` (`left`, `right`,
`matched`, `missing`, `extra`) and `problems`.

### `detect_baseline_changes(before, after)`

Compares per id using the **first occurrence** of each id (repeated ids are
listed in `problems`). Returns `added`, `removed`, `changed`
(`id`, `fields` as `{field: {"before": ..., "after": ...}}`, `before`,
`after`), `unchanged` (ids), `counts` and `problems`.

### `export_baselines(document, *, fmt="json")`

`fmt="json"` returns a compact, key-sorted `{"baseline": [...]}` string;
`fmt="jsonl"` returns one record per line sorted by id, with a trailing
newline. The format name is case-sensitive; anything else raises
`ValidationError`.

### `baseline_report(document)`

Returns `valid`, `summary`, `lines`, `counts`, `problems` and `digest`.
Record-level problems never raise here: they are reported and `digest` is
`None`. A document whose shape is malformed raises `ValidationError`.
When the document is structurally valid, integrity issues and the
digest are added. `counts` includes `entries`, `valid`, `invalid`,
`by_severity`, `by_target`, `duplicate_ids` and `drifts`.

## Design rulings

* Document-shape errors raise; record-level errors are diagnosed by
  `validate_baselines` and `baseline_report`.
* Every other function requires id/target/check to be non-empty, because they
  use them as keys.
* Duplicate ids are never silently merged: inventory keeps them, index records
  every position, correlation pairs them, change detection documents that it
  uses the first occurrence.
* Nothing is ever written to disk and no input is executed.

## Example

```python
from garbage_intel.secure_config import baseline_report, export_baselines

report = baseline_report(document)
print("\n".join(report["lines"]))
print(export_baselines(document, fmt="jsonl"))
```
