# Persistent sidecar series index (ETAPA 003, P03)

`garbage_intel/series_index.py` closes the **indexar** verb for the
Anomalias / séries temporais domain. It builds a deterministic, JSON-ready
sidecar document from operator-supplied events and persists it to an explicit,
operator-supplied path. It is a pure, standard-library-only implementation:

* **no database change** — no `db.py` import, no SQL and no schema migration;
* no network, `subprocess`, `eval`/`exec` or other execution of supplied data;
* caller input is never mutated.

The shared `series_common` contract supplies `coerce_events`, `series_id`,
`Result`, `ValidationError`/`SeriesLimitError`, `normalise_timestamp`,
`event_totals`, `MAX_EVENTS`, `MAX_SERIES` and `MAX_INDEX_BYTES`. The verb result
(`IndexResult`) is derived from the contract `Result`: `valid`, `issues`,
`notes`, `totals` and `as_dict()` keep the shared shape, while `value` carries
the verb payload. `__len__`/`__iter__` delegate to a list/tuple `value`, so a
query result can be consumed directly as its sequence of entries.

## What the index is — and is not

The index is a **derived sidecar**, not a source of truth. Deleting it loses no
source data; rebuilding from the same events yields identical bytes. A stable
`series_id` is order-independent; `signature` is the SHA-256 of an event's
canonical payload and is deliberately independent of provenance and native
ids, so the same content from two systems forms one series with two provenance
entries. Provenance systems are kept as separate, sorted values — never fused.

`series_id` is derived from the same normalised payload (through the shared
`series_common.series_id` primitive when available), so it is independent of
provenance and native ids: the same content arriving from two systems keeps one
series identity. A matching signature is **content identity**, not authenticity:
it does not prove who produced an event, when, or why. No person or attribution
field is inferred.

Determinism is enforced in the payload itself: set/frozenset values are sorted
by their canonical form, so hash randomisation cannot change a signature between
rebuilds or between separate processes. Caller objects with a broken `__str__`
are rendered as a stable `<unserialisable:<type>>` marker; malformed entries are
counted in `totals['skipped']` instead of aborting the batch.

**Provenance is allowlisted, never stringified wholesale.** A declared
`provenance` mapping is read only through the same non-person field allowlist as
`series_catalog` (`system`, `source`, `source_name`, `channel`, `provider`,
`parser`, `origin`, `data_type`). The filter is applied recursively, including
nested mappings and list/set items. Person, username, account and contact fields
— plus padded, case-aliased and zero-width spellings such as `" author "`,
`EmailAddress`, `user\u200bname` and `e\u200dmail` — are neither emitted into the
index document nor used to compute a signature. This closes the R2-01 leak where
a nested provenance mapping reached HTTP 200 via `POST /api/series/index`. Only
the declared non-person fields survive; undeclared keys are ignored, never
inferred.

## Document format

```json
{
  "schema": "series-index/v1",
  "series": [
    {
      "series_id": "<stable sha256>",
      "signature": "<sha256 of canonical payload>",
      "provenance": ["alpha", "beta"],
      "first_seen": "2026-01-01T00:00:00.000000Z",
      "last_seen": "2026-01-02T00:00:00.000000Z",
      "event_count": 2
    }
  ],
  "totals": {
    "events": 2,
    "series": 1,
    "skipped": 0,
    "truncated": false
  }
}
```

Only the three top-level keys `schema`, `series` and `totals` are accepted;
each series entry must carry exactly the six fields above. `first_seen` and
`last_seen` are UTC ISO-8601 strings or `null`. Entries are emitted sorted by
`series_id`, provenance lists are sorted and deduplicated, and serialisation
uses `sort_keys=True`, `ensure_ascii=False` and compact separators. No wall
clock value is ever introduced, so the same input always produces the same
bytes.

## API

### `build_series_index(events) -> IndexResult`

Accepts a list/tuple, a `{"events": ...}` wrapper, JSON text or UTF-8/ASCII
bytes. `result.value` is the index document. Malformed entries — including
hostile mappings and values that cannot be stringified — are counted in
`totals['skipped']`; wrong source *types* raise `TypeError`; input beyond the
shared `MAX_EVENTS` bound is truncated and reported in `totals['truncated']`.
The document is validated against `MAX_INDEX_BYTES` before it is returned.

### `query_series_index(index, *, signature=None, provenance=None, since=None, until=None, limit=50) -> IndexResult`

`index` may be a document, an `IndexResult`, JSON text or JSON bytes. Filters:

| Filter | Semantics |
| --- | --- |
| `signature` | Exact match on the series signature. |
| `provenance` | A system string, or a list/tuple of systems; an entry matches when it carries **any** of them. |
| `since`, `until` | ISO text, epoch number or `datetime`; keep series whose observed `[first_seen, last_seen]` range overlaps the window. Undated series are excluded when a time filter is active. |

Results are sorted by `series_id` and capped at `limit` (clamped to
`MAX_QUERY_LIMIT = 1000`). `totals` reports `matched`, `returned`, `limit` and
the total `series` count. Both sides of a time comparison are normalised to the
canonical UTC form, so a valid non-canonical declaration in the index (for
example `+00:00` instead of `Z`) is compared correctly. Invalid filter arguments
— zero/negative limits, a non-string signature, a bad provenance value, bad
timestamps or an inverted window — raise `ValidationError`.

### `write_index(index, path, directory) -> IndexResult`

Serialises and persists the document. `directory` is the caller-supplied
containment root; `path` may be relative to it or absolute inside it. Any path
resolving outside the directory — including `..` escapes and symlinks — is
refused with `ValidationError`; hostile paths (embedded NUL bytes, symlink
loops) fail closed with the same error instead of leaking a raw OS exception.
The write uses a temporary file in the same
directory plus `os.replace`, with `fsync` and cleanup on failure, so readers
never observe a partially written index. `value` is the resolved path string;
`totals['bytes']` is the byte count written.

### `read_index(path, directory) -> IndexResult`

Applies the same containment check, then rejects with `ValidationError`:

* files larger than `MAX_INDEX_BYTES` (10 MiB) — checked from `stat()` before
  reading and again after reading;
* missing files, symlinks (checked on the unresolved path components, including
  links that point back inside the directory) and unreadable files;
* non-UTF-8 bytes, invalid JSON, schema/field mismatches, duplicate series ids,
  invalid or reversed timestamps, invalid counts and canonical re-serialisation
  above the byte cap.

Oversize failures raise `SeriesLimitError`, a `ValidationError` subclass, so
callers can catch either. A valid file returns the parsed document in `value`.

### `canonical_index_bytes(document) -> bytes`

The single serialisation path shared by build, write and validation. Useful to
check byte stability without touching the filesystem.

## Bounds

| Constant | Value | Source |
| --- | --- | --- |
| `MAX_INDEX_BYTES` | 10 485 760 | `series_common` |
| `MAX_EVENTS` | 20 000 | `series_common` |
| `MAX_SERIES` | 500 | `series_common` |
| `DEFAULT_QUERY_LIMIT` | 50 | this module |
| `MAX_QUERY_LIMIT` | 1000 | this module |

## Verification

```
python3 -m unittest tests.test_series_index -v
```

The 35 tests cover byte-identical round-trips (including set-valued payloads
across processes), input-order independence, provenance-independent series ids,
non-mutation, skipped/truncated accounting and hostile values, all query filters
and limits (including non-canonical timestamp forms), atomic `os.replace`
writes, directory containment (absolute paths, `..`, symlinks and NUL bytes),
oversize/malformed/reversed-timestamp rejection and the absence of database or
SQL usage. Three function-level regressions cover the R2-01 people-bearing
provenance leak (plain, aliased/padded/zero-width and nested/list forms); the
API-level regression is covered by reviewer R2.
