# Series validation (ETAPA 003, P04)

`garbage_intel/series_validation.py` closes the **validar** verb for an
analyst-supplied time series. It validates each record against a small,
explicit schema and returns per-record findings with **stable reason codes**.
It is pure standard library and offline: no network, subprocess, file read,
database, scheduler or execution of caller data. Input is copied and never
mutated; no people, username or identity field is read or emitted.

The shared series contract comes from `garbage_intel/series_common.py`:
`Result(valid, issues, notes, totals, as_dict())`, `ValidationError`,
`SeriesLimitError`, `MAX_EVENTS = 20000`, `coerce_events` and
`normalise_timestamp`. While that module is not on disk during parallel
development, a contract-faithful in-memory fallback provides the same surface;
when the real module lands it is used without changing this file.

## Input and argument errors

`validate_series(events, *, source=None, schema=None, max_issues=500)` accepts:

- a sequence of mappings (`list` / `tuple`);
- a mapping with an `events`, `records`, `items`, `data`, `results`, `hits` or
  `objects` wrapper (otherwise the mapping itself is one record);
- JSON text (`str`) or `bytes` / `bytearray`, including a JSON-lines fallback
  for partially damaged exports.

Supported **argument types** are checked up front: an unsupported `events`
type, a non-string `source`, an empty `source`, a non-mapping `schema`, an
invalid `schema` entry, a non-integer or non-positive `max_issues` raise
`TypeError` / `ValueError` (the shared `ValidationError` is a `ValueError`).

Malformed **data** never raises: a non-mapping entry becomes a
`record_type_invalid` issue, an unparseable line stays in the input view and is
reported the same way, a timestamp that cannot be normalised becomes an
`invalid_timestamp` issue, and objects whose `__str__` fails are rendered as a
stable `<unserialisable:<type>>` marker instead of aborting validation.

## Default schema

A record must declare one non-empty value for each logical field:

| Logical field | Accepted aliases (first non-empty wins) |
| --- | --- |
| `timestamp` | `timestamp`, `@timestamp`, `time`, `datetime`, `date`, `ts`, `Timestamp`, `DateTime`, `Time`, `realtime` |
| `event_id` | `event_id`, `native_id`, `record_id`, `id`, `guid`, `uuid` |

Optional declared fields are `source`, `source_name`, `channel`, `provider`,
`system`, `origin`, `parser`, `data_type`, `timezone`, `declared_timezone`,
`time_zone`, `tz`, `tz_offset`, `utc_offset`, `offset`, `raw`, `raw_content`,
`message`, `data`, `body`, `payload`, `fields`, `provenance`, `kind`, `type`,
`category`, `event_type`, `raw_timestamp`, `duration`, `notes`, `tags`,
`references`, `metadata`, `attributes`. Every other key is reported as an
`unknown_field`; only the key name is echoed, never its value.

Callers can override the schema with `schema={"required": (...), "allowed":
(...), "timestamp_fields": (...), "id_fields": (...)}`. Any subset is allowed;
omitted keys keep the defaults. Unknown schema keys raise `ValidationError`,
wrong types raise `TypeError`, empty strings raise `ValueError`.

Timestamps are parsed by `series_common.normalise_timestamp` (a bounded
ISO-8601 fallback is used when the shared primitive is absent). Results are
ISO-8601 UTC strings. The original value is never rewritten in the caller's
input. If two declared timestamp aliases normalise to different instants in
the same record, `conflicting_timestamp` is reported.

## Stable reason codes

All codes are exported in `REASON_CODES`, `SCHEMA_REASONS` and
`TIMEZONE_REASONS`. Issues are single-line strings with the form
`record[<index>]: reason=<code> detail=<clipped detail>`; timezone findings use
`timezone[<source>]: reason=<code> detail=<clipped detail>`.

| Code | Meaning |
| --- | --- |
| `invalid_timestamp` | Declared timestamp cannot be normalised to UTC. |
| `missing_required_field` | A required logical field has no non-empty alias. |
| `unknown_field` | Key is outside the declared allowlist (value is not read). |
| `duplicate_id` | Identifier already seen earlier in the same series. |
| `record_type_invalid` | Entry is not a mapping (including a bad JSON line). |
| `field_type_invalid` | Reserved for field-level type defects in future schemas. |
| `conflicting_timestamp` | Two timestamp aliases disagree after normalisation. |
| `input_truncated` | More than `MAX_EVENTS` entries; surplus was not validated. |
| `timezone_divergence` | Declared timezone offsets conflict for one source. |
| `timezone_unresolved` | Timezone declaration could not be resolved to an offset. |
| `timezone_review_failed` | Read-only reviewer could not inspect the records. |
| `issue_limit_reached` | Note: the per-call issue cap was reached. |

## Timezone cross-check (read-only)

Declared timezones are cross-checked with
`temporal_hunt.review_timezone_divergence(records, source=source)`. The reviewer
receives a canonical, read-only view of the records; nothing is written back,
no timestamp is silently converted, and a failed review — including malformed
reviewer output such as non-sequence findings — becomes a `timezone_review_failed`
note instead of an exception. Divergences and unresolved declarations are emitted
as reason-coded issues (review flags, not proof of error) and counted in
`totals["timezone_divergences"]` and `totals["timezone_unresolved"]`.
`source=` filters the review to one declared source.

## Result and report

`validate_series` returns the shared `Result`:

```python
from garbage_intel.series_validation import validate_series

report = validate_series([
    {"event_id": "e-1", "timestamp": "2026-01-01T00:00:00Z", "source": "host-a"},
])
assert report.valid and report.issues == []
assert report.totals["records_valid"] == 1
```

`totals` always carries `received`, `validated`, `truncated`, `malformed`,
`records_valid`, `records_invalid`, `issues`, `timezone_sources`,
`timezone_divergences` and `timezone_unresolved`. Notes state that schema
validation checks structure only (not authenticity), that the operation is
offline, and that timezone review is read-only.

`series_schema_report(events_or_result, *, source=None, schema=None,
max_issues=500, report=None) -> dict` aggregates counts deterministically:
`reason_counts` (and its identical alias `by_reason`) lists observed codes
sorted by code, reading the **first** `reason=` token of each finding so a
caller-controlled detail (for example a field named `x reason=evil`) can never
be mistaken for an extra finding. `records` summarises the bounded counts, and
`issues` / `notes` are copied verbatim. It accepts raw events or an existing `Result` as the sole
positional argument (or via `report=`). `schema_report_json(SchemaReport)`
serialises the same data with the shared `validation.json_records` helper
(`sort_keys=True`, compact separators).

`assert_parseable_series(...)` accepts the same inputs and fails closed: it
returns the `Result` when valid and raises `ValidationError` (a `ValueError`)
with the issue count and first issue otherwise. It never converts a schema
finding into a different exception type.

## Bounds and determinism

- At most `MAX_EVENTS` (20 000) records are validated. The number of omitted
  records is kept in `totals["truncated"]` and an `input_truncated` issue is
  emitted; `totals["received"]` records the original count.
- At most `MAX_ISSUES` (500) issues are emitted; a `issue_limit_reached` note
  records truncation. Notes are capped at 16 and de-duplicated.
- Records are visited in input order; keys and detail text are clipped and
  stripped of control characters, so the same input always produces the same
  issues, notes and counts. Duplicate ids are detected in that same order.
- No claim of authenticity, external truth, attribution or identity is made.
  A passing result means the declared structure is consistent, nothing more.

## Verification

```
python3 -m unittest tests.test_series_validation -v
```

The 27 tests in `tests/test_series_validation.py` are synthetic and in memory.
They cover the required reason codes, detail-safe reason counting, malformed
records and hostile objects, deterministic aggregation, argument errors,
truncation, timezone cross-check (including malformed reviewer output), custom
schemas, no-mutation and JSON-ready results. API/UI wiring and status updates
are owned by other packages.
