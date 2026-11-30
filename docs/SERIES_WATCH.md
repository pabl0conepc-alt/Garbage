# Offline series watch (ETAPA 003, P10)

`garbage_intel/series_watch.py` closes the **acompanhar** verb for the
Anomalias / séries temporais domain. It records manual observations of an
operator-supplied series, compares each observation with the previous one and
reports a `baseline`, `unchanged` or `changed` status together with the
`series_id` values that appeared and disappeared.

It is deliberately a **manual, offline** capability:

* every run is triggered by a caller; there is **no scheduler, no background
  thread, no webhook and no network access**;
* state is persisted **only** to an explicit operator-supplied `state_path`,
  atomically (temp file in the same directory, `fsync`, `os.replace`);
* every clock value comes from the caller's `now`, so results are reproducible;
* no source record is mutated and no people, username or e-mail field is read
  or stored.

The shared `series_common` contract supplies `coerce_events`, `series_id`,
`ValidationError`, `SeriesLimitError` and `Result`. Series identities come from
`series_catalog.inventory_series`, and an optional extra head digest comes from
`series_integrity.seal_series`, when those modules are on disk. Local
equivalents keep this module importable and testable before staged integration.
Cadence reimplements the pure rule of `garbage_intel.monitoring.next_slot_at`
instead of importing it, because that module pulls in the network and threading
stacks.

## Public API

### `watch_series(events, *, state_path, now=None, name=None, interval_minutes=60, max_history=50, max_diff=500, base_dir=None, notes=None) -> WatchResult`

`state_path` is **mandatory and keyword-only**. Events may be a list/tuple, a
`{"events": ...}` wrapper, JSON text or bytes, as accepted by `coerce_events`.
`now` is a `datetime` or an ISO-8601 UTC string; omitting it uses the current
UTC clock, which is the only case where wall-clock time enters the output.

| Argument | Meaning |
| --- | --- |
| `state_path` | Explicit destination for the watch state; no implicit or default path exists. |
| `now` | Observation time / cadence anchor, supplied by the caller. |
| `name` | Optional operator label (bounded to 200 characters); never read from records. |
| `interval_minutes` | Fixed cadence, 15 .. 43200 minutes (default 60). |
| `max_history` | Requested history length, clamped to 50. |
| `max_diff` | Requested diff length, clamped to 500. |
| `base_dir` | Optional operator directory; `state_path` must stay inside it (symlinks resolved). |
| `notes` | Optional caller notes, copied as cleaned, bounded strings. |

Behaviour:

1. the first observation creates a state file and returns `status="baseline"`;
2. an identical second observation returns `status="unchanged"`;
3. any other observation returns `status="changed"`, with `added` and `removed`
   lists of sorted `series_id` hashes; a change in canonical content with the
   same series identities is also `changed`;
4. `history` keeps at most 50 entries; the `added`/`removed` diff keeps at most
   500 ids (`truncated=True` and an `OUTPUT_BOUNDED` reason code when clipped);
5. an untrusted, malformed or oversized existing state file is **never
   overwritten** — the call fails with `ValidationError`/`SeriesLimitError`.

`WatchResult` is a JSON-ready `dict` subclass supporting `result["status"]`,
`result.status` and `result.as_dict()`. It always carries the shared fields
`valid`, `issues`, `notes` and `totals`, plus `status`, `watch_id`, `name`,
`series_ids`, `added`, `removed`, `history`, `head`, `seal_head`,
`next_due_at`, `state_path`, `reason_codes` and `format`.

### `due_series_watches(state_path, *, now=None, interval_minutes=None, limit=50, base_dir=None) -> WatchResult`

`state_path` may be one explicit path or an explicit sequence of paths. This
function performs a **cadence check only**: it does not run any watch and does
not contact anything. A watch whose `next_due_at` is at or before `now` gets
exactly one `catch-up` entry; the stored `next_due_at` is advanced to the next
future slot on the fixed cadence. If ten slots were missed, the caller still
gets one entry with `missed_slots=10`, never ten entries. Calling again at the
same `now` returns `status="none"` and an empty `due` list.

The returned `due` entries contain `watch_id`, `name`, `state_path`,
`status="catch-up"`, `previous_due_at`, `next_due_at` and `missed_slots`. Missing
or untrusted state files are reported in `skipped` and never created or
overwritten. `limit=0` disables catch-up emission entirely.

### State helpers

* `read_watch_state(state_path, *, base_dir=None) -> dict` — reads and validates
  a state file (format, version, history length, field types, mandatory state
  seal, integer `run_count`, 10 MiB cap).
* `write_watch_state(state, state_path, *, base_dir=None) -> str` — atomically
  writes a valid state document to an explicit path.
* `next_slot_at(previous, interval_minutes, now=None) -> str` — pure cadence
  helper: the first slot strictly after `now`, anchored at `previous`; an
  unusable anchor restarts the cadence at `now`.

## State document

```json
{
  "format": "series-watch-state",
  "format_version": 1,
  "watch_id": "<sha256 of label and explicit path>",
  "name": "",
  "interval_minutes": 60,
  "status": "changed",
  "head": "<sha256 of canonical events>",
  "seal_head": "sha256:<chain head from series_integrity>",
  "series_ids": ["<sha256>", "..."],
  "added": ["<sha256>"],
  "removed": ["<sha256>"],
  "run_count": 3,
  "last_run_at": "2026-01-01T02:00:00Z",
  "next_due_at": "2026-01-01T03:00:00Z",
  "history": [
    {
      "run": 2,
      "at": "2026-01-01T02:00:00Z",
      "status": "changed",
      "head": "<sha256>",
      "series_count": 2,
      "added": ["<sha256>"],
      "removed": ["<sha256>"],
      "truncated": false
    }
  ],
  "truncated": false,
  "totals": {"events": 2, "series": 2, "added": 1, "removed": 0, "history": 3, "run": 2, "skipped": 0},
  "issues": [],
  "notes": ["Manual offline observation; ..."],
  "state_seal": "<sha256 over canonical history>"
}
```

Serialisation uses `sort_keys=True`, `ensure_ascii=False`, compact separators
and a trailing newline. The temporary file is created with `mkstemp` in the
same directory, mode `0600`, then moved with `os.replace`; no partial file is
ever visible at the destination and no temporary residue remains on failure.
`state_seal` is a plain digest of the canonical history, so manual edits to a
state file are rejected on the next read. It is required: a state whose seal is
missing, blank, non-string or does not match the history is rejected as
untrusted (removing the seal is itself treated as tampering). It is tamper
evidence, not a digital signature or a trusted timestamp. `run_count` must be a
non-negative integer; a malformed value fails closed with `ValidationError`.

## Bounds

| Constant | Value | Meaning |
| --- | --- | --- |
| `MAX_HISTORY` | 50 | Maximum retained runs (`MAX_DIFF` alias mirrors `series_common`). |
| `MAX_DIFF_ITEMS` / `MAX_DIFF` | 500 | Maximum combined added/removed ids. |
| `MAX_DUE_WATCHES` | 50 | Maximum catch-up entries per cadence check. |
| `MIN_INTERVAL_MINUTES` | 15 | Lower bound of the fixed cadence. |
| `MAX_INDEX_BYTES` | 10 MiB | Maximum state file size, shared with `series_common`. |

Requested bounds above the hard caps are clamped and recorded in `notes`;
non-positive bounds and wrong types raise `ValidationError`/`TypeError`.

## Guarantees and limitations

* A changed `head` means the supplied canonical events differ; it does **not**
  explain why, attribute responsibility, or imply causality.
* Series ids are identities derived from supplied data, not live objects; this
  module never polls, contacts a source or executes caller data.
* The digest chain is integrity evidence only: it proves that stored history
  changed, not who changed it, and it is not a digital signature or an
  authoritative timestamp.
* Only paths supplied by the operator are written; a `base_dir` may be supplied
  to confine all state paths to one directory.

## Verification

```sh
python3 -m unittest tests.test_series_watch -v
```

The 36 tests cover baseline/unchanged/changed transitions, added and removed
series ids, content-only changes, history and diff caps, atomic explicit-path
writes, path-escape rejection, malformed/oversized/tampered state (including a
missing or malformed seal and a non-integer `run_count`), deterministic output
with an explicit clock, single catch-up after missed slots, and source checks
proving there is no network, threading, scheduler or database import.
