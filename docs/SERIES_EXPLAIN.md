# Unified series explanation (`garbage_intel.series_explain`)

This module closes the `explicar` verb of the series domain (ETAPA 003/T007).
It composes three existing offline primitives into a single, provenance-carrying
explanation flow:

| Primitive | What it contributes |
| --- | --- |
| `temporal_hunt.annotate_event` | A declared category, reason and evidence reference attached to one event |
| `temporal_hunt.review_timezone_divergence` | Conflicting declared offsets, reported without rewriting a timestamp |
| `temporal_hunt.detect_frequency_shifts` | Count changes between adjacent time buckets |
| `series_common.coerce_events` / `series_id` | Detached canonical records and a stable series identifier |

It is standard-library only. There is no subprocess, network, scheduler,
database or wall-clock value in its output. Caller input is copied with
`copy.deepcopy` before coercion: annotated events are detached copies, and
mutating an explanation can never change the supplied events or annotations.

## Contract

```python
from garbage_intel.series_explain import explicar, ExplanationResult

result = explicar(
    events,                 # list, {"events": [...]} wrapper, JSON text or bytes
    annotations=[           # optional mapping or sequence of mappings
        {
            "event_id": "e1",
            "category": "review",
            "reason": "Declared for manual review.",
            "evidence_ref": "ticket-42",
            "annotated_at": None,                    # optional, opaque label
            "provenance": {"artifact": "note", "field": "review"},
        }
    ],
    source="host-a",        # optional filter for the timezone review
    bucket_seconds=3600,    # 1..604800
    window=3,               # 1..30
    threshold=2.0,          # 1.0..1000.0
    max_statements=300,
    max_evidence_refs=500,
)
```

`explain_series` is an ASCII alias of `explicar`. The return value is an
`ExplanationResult`, a subclass of the shared `series_common.Result`; it keeps
the documented `valid`, `issues`, `notes` and `totals` fields and extends
`as_dict()` with the structured explanation fields.

### Annotation validation

`category` must be one of `temporal_hunt.ANNOTATION_CATEGORIES`:
`context`, `correlation`, `false_positive`, `review`, `suspicious`,
`telemetry_gap`. An unknown (or empty) category raises
`series_common.ValidationError` **before** any primitive runs. `reason` and
`evidence_ref` must be non-empty. An annotation may target an event with
`event_id` (resolved against the coerced series) or carry an explicit `event`
mapping; if neither identifies a real event, an `EVENT_NOT_FOUND` issue is
recorded and the annotation is not guessed onto another record.

Wrong argument types/ranges raise `ValidationError`; exceeding
`MAX_ANNOTATIONS` (2000) raises `SeriesLimitError`.

## Output schema

`result.as_dict()` is JSON-ready and contains:

| Field | Type | Meaning |
| --- | --- | --- |
| `valid` | bool | `False` when any issue was recorded |
| `issues` | list[str] | Stable `CODE: detail` strings from `series_common.issue()` |
| `notes` | list[str] | Bounded context, each prefixed with its `[source]` |
| `totals` | dict | Numeric counts plus a `truncated` flag |
| `series_id` | str | Stable SHA-256 id from `series_common.series_id` |
| `reasons` | list[dict] | `code`, `text`, `source`, `evidence_refs` per reason |
| `evidence_refs` | list[str] | Sorted, unique, bounded references |
| `statements` | list[dict] | The provenance-carrying statements (see below) |
| `annotated_events` | list[dict] | Copies of `annotate_event()` results |
| `format`, `format_version` | str, int | `series-explanation`, version 1 |

Every statement has `kind`, `text`, `subject`, `reason_code`, `source`,
`evidence_refs` and `provenance` (`artifact`, `field`, `stable_id`). The
`source` is always the primitive or policy that declared the statement; no
statement is anonymous, and all three provenance fields are always non-empty.
Statements and evidence references are sorted; the sort key also includes a
canonical digest of the annotation provenance, so the same logical input gives
byte-identical JSON under `json.dumps(sort_keys=True)` even when annotations
with identical visible fields arrive in a different order. Sets, byte strings
and other non-JSON values in caller data are normalised at the boundary, so
`as_dict()` is always JSON-ready and independent of `PYTHONHASHSEED`.

`REASON_CODES` is the closed registry of reason codes; `REASON_SOURCES` maps
each one to its source:

| Reason code | Source |
| --- | --- |
| `SERIES_IDENTIFIED` | `series_common.series_id` |
| `EVENTS_COERCED` | `series_common.coerce_events` |
| `ANNOTATION_ATTACHED` | `temporal_hunt.annotate_event` |
| `TIMEZONE_DIVERGENCE_OBSERVED`, `TIMEZONE_UNRESOLVED` | `temporal_hunt.review_timezone_divergence` |
| `FREQUENCY_SHIFT_OBSERVED` | `temporal_hunt.detect_frequency_shifts` |
| `CLASSIFICATION_RECORDED`, `CLASSIFIER_UNAVAILABLE` | `series_classifier` / `series_explain:policy` |
| `NO_CAUSAL_INFERENCE`, `NO_TIMESTAMP_REWRITE`, `EVIDENCE_OPAQUE` | `series_explain:policy` |
| `EVENT_NOT_FOUND`, `MALFORMED_ANNOTATION` | `series_explain:validation` |
| `OUTPUT_BOUNDED` | `series_explain:limits` |
| `COERCION_ISSUE` | `series_common.validate_events` |

When `series_classifier` is importable, its rule-based classification is added
as a lead for review only; if it is absent or incompatible, a
`CLASSIFIER_UNAVAILABLE` statement is emitted instead. Neither case changes the
core explanation.

## No causal claims from proximity

Statements describe only what was supplied: a declared annotation, a declared
offset that differs from another declaration, or a count that changed between
two time buckets. A frequency shift is explicitly reported as a count change
"with no attributed cause". Every explanation includes limitation statements
`NO_CAUSAL_INFERENCE`, `NO_TIMESTAMP_REWRITE` and `EVIDENCE_OPAQUE`; causal
vocabulary (`caused by`, `led to`, `triggered by`, `because of`, `responsible
for`, `as a result of`, `proves that`) is never emitted. Caller-declared text
(such as an event id in an `EVENT_NOT_FOUND` detail) is neutralised before it
reaches a statement, issue or note. No person, username or identity field is
read or inferred: `annotated_events` omit those fields at every nesting depth,
including inside declared provenance.

Evidence references are opaque declarations. The module never opens the
artifact they name and never verifies a host, file or network target.

## Bounds

`MAX_ANNOTATIONS` (2000), `MAX_STATEMENTS` (300), `MAX_EVIDENCE_REFS` (500)
and `MAX_NOTE_STATEMENTS` (100) cap the explanation. Raw event limits come from
`series_common` (`MAX_EVENTS` = 20000). Overshoot is reported as an
`OUTPUT_BOUNDED` issue and sets `totals['truncated'] = True`; it is never a
silent drop. A cap reached only by evidence references or notes also registers
an `OUTPUT_BOUNDED` reason, because reasons are computed after all bounds are
applied.

## Verification

```bash
python3 -m unittest tests.test_series_explain -v
```

The suite covers the shared contract, provenance on every statement,
non-mutation via `copy.deepcopy`, rejection of unknown categories, absence of
causal claims, composition of all three primitives, bounded/deterministic
output and JSON round-tripping. `AdversarialRegressionTests` adds hostile
event ids, people-field/non-JSON payloads, equal annotation sort keys and
`PYTHONHASHSEED` subprocess checks.
