# Series integrity seal (ETAPA 003 / T005)

`garbage_intel/series_integrity.py` closes the **verificar integridade** verb
for an analyst-supplied time series. It is pure standard library, synchronous
and offline: no socket, no subprocess, no file write and no execution of
caller-supplied data.

> **This is tamper evidence, not authenticity.** A seal is a SHA-256 hash chain
> over the supplied events. It detects later changes to those events. It is
> **not a digital signature** (no key, identity or non-repudiation) and **not a
> trusted timestamp** (no external clock or timestamp authority). A matching
> head does not prove who produced the data, when, or why, and does not verify
> any external truth. These limits are repeated in every result's `notes`.

## Shared contract

The module reuses `garbage_intel.series_common`:

* `coerce_events` — accepts a list, a `{"events": [...]}` wrapper, JSON text or
  bytes and returns detached canonical records; timestamps are normalised,
  malformed entries skipped, dict key order ignored;
* `series_id` — the shared stable series identifier, kept as metadata only;
* `Result` — the `valid` / `issues` / `notes` / `totals` surface with
  `as_dict()`;
* `ValidationError` / `SeriesLimitError` — shared typed errors;
* `MAX_EVENTS` (20 000) — the hard event ceiling.

Until `series_common` is on disk, an in-module fallback with the same behaviour
is used; the public API does not change.

## API

### `series_digest(events, *, algorithm="sha256") -> str`

Return the chain head as `sha256:<64 lowercase hex>`. The same events with
different dict key order produce the same head. Bad argument types raise
`TypeError`/`ValueError`; malformed JSON text and malformed records are data
issues, never exceptions here (use `seal_series` to see those issues).

### `seal_series(events, *, algorithm="sha256") -> IntegrityResult`

Return a `Result`-shaped seal. `IntegrityResult` adds these fields to the shared
four and exposes them from `as_dict()`:

| field | meaning |
| --- | --- |
| `head` | final chain digest, `sha256:<hex>` |
| `chain` | one digest per accepted record, in input order |
| `count` | number of accepted records |
| `series_id` | shared stable identifier of the accepted records |
| `algorithm` | always `sha256` |
| `first_mismatch_index` | always `None` for a seal |

`totals` holds `events`, `skipped`, `truncated`, `chain_entries`,
`bytes_hashed` and `issues`. Skipped or truncated records are reported as
issues, so `valid` is `False` when the seal is incomplete. The input is never
mutated.

### `verify_series_seal(events, seal, *, declared_digest=None) -> IntegrityResult`

Recompute the chain from `events` and compare it with a declared seal. `seal`
may be the object returned by `seal_series`, its `as_dict()` mapping (so JSON
round-trips work), or a bare digest string for head-only verification.
`declared_digest` optionally overrides the declared head.

A declared-digest mismatch, a malformed declaration (including a seal without
a declared head) and an unsupported algorithm are **issues, not exceptions**:
`valid` becomes `False` and the reason code is recorded. Only unsupported
argument *types* raise `TypeError`. A bad `algorithm` field does not suppress
the other comparisons: if a chain is declared, `first_mismatch_index` still
points at the first divergent record.

When a chain is available, verification stops at the first divergent index:

| change | `first_mismatch_index` | reason |
| --- | --- | --- |
| edit record at `k` | `k` | `CHAIN_MISMATCH` |
| swap first two records | `0` | `CHAIN_MISMATCH` |
| delete record at `k` | `k` | `CHAIN_MISMATCH` |
| delete last record `N-1` | `N-1` | `RECORD_MISSING` |
| insert record at end | `N` | `RECORD_ADDED` |

Because each digest includes the previous one, a change at `k` also changes
every later digest; only `k` is meaningful and is reported once. An unchanged
series verifies with `valid=True` and `first_mismatch_index=None`.

## Hash construction

For every canonical record `r[i]` (deterministic JSON, sorted keys, copied from
the shared coercion), with `L` the 8-byte big-endian length of its bytes:

```
state[0]   = SHA256(b"garbage-series-integrity-v1\x00")
chain[i]   = "sha256:" + hex(SHA256(state[i] + L(r[i]) + r[i]))
state[i+1] = SHA256(state[i] + L(r[i]) + r[i])
head       = chain[n-1]  (or the initial state for an empty series)
```

The domain separator prevents collisions with unrelated hashes; length
prefixing makes record boundaries unambiguous. No wall-clock value, random
salt or secret is used.

## Reason codes

Issues produced here are `scope[key]: reason=<CODE> detail=...` strings; codes
are upper snake case and listed in `REASON_CODES`. Issues forwarded from
`series_common.validate_events` keep that module's own `CODE: detail` form and
are documented in `SERIES_COMMON.md`.

| code | meaning |
| --- | --- |
| `EVENTS_TRUNCATED` | more than `MAX_EVENTS` entries; excess ignored |
| `RECORD_SKIPPED` | non-mapping or otherwise malformed record skipped |
| `EVENTS_COERCION_FAILED` | shared coercion rejected the supplied data |
| `ALGORITHM_INVALID` | declared algorithm is not `sha256` |
| `HEAD_INVALID` | declared head is missing or is not `sha256:<64 hex>` |
| `HEAD_MISMATCH` | declared head differs from the recomputed head |
| `DECLARED_DIGEST_INVALID` | `declared_digest` argument is not a valid digest |
| `CHAIN_INVALID` | declared chain is not a list of valid digests |
| `CHAIN_MISMATCH` | record digest differs at the first divergent index |
| `RECORD_MISSING` | declared chain is longer than the recomputed chain |
| `RECORD_ADDED` | recomputed chain is longer than the declared chain |
| `COUNT_INVALID` / `COUNT_MISMATCH` | declared count is malformed or differs |
| `SERIES_ID_INVALID` / `SERIES_ID_MISMATCH` | declared id is malformed or differs |

## Example

```python
from garbage_intel.series_integrity import (
    seal_series, verify_series_seal, series_digest,
)

events = [
    {"ts": "2026-01-01T00:00:00Z", "value": 1},
    {"ts": "2026-01-01T00:01:00Z", "value": 5},
]
seal = seal_series(events)
assert seal.valid and series_digest(events) == seal.head

tampered = [dict(events[0]), {"ts": events[1]["ts"], "value": 99}]
report = verify_series_seal(tampered, seal.as_dict())
assert not report.valid
assert report.first_mismatch_index == 1
```

## Limits

* At most 20 000 events (shared `MAX_EVENTS`); excess is truncated and
  reported, never silently accepted.
* At most 100 issues per result and 16 notes; a truncation note is appended
  when the issue cap is hit.
* No people, username, attribution or identity field is read or inferred.
* No comparison with an external truth source and no causal claim is made.

## Verification

```sh
python3 -m unittest tests.test_series_integrity -v
```
