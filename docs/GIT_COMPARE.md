# Git compare, detect changes and correlate (ETAPA 002 / T005)

`garbage_intel/git_compare.py` closes three read-only verbs over analyst-supplied
Git sources: **comparar** (`compare_git_sources`), **detectar alterações**
(`detect_git_changes`) and **correlacionar** (`correlate_git_records`).

The module is pure standard library, synchronous and offline. It never opens a
socket, never starts a Git subprocess, never writes to disk and never executes
bytes from an object. Inputs are copied by `git_model.coerce_source`, so caller
data is never mutated. Oversized sources fail closed with `GitLimitError`;
invalid argument types fail closed with `TypeError`/`ValueError`; malformed
*content* is described by issues with stable reason codes instead of raising.

Correlation is strictly structural — objects, refs and commits. Commit
`author`/`committer` lines and annotated tag signatures are never parsed, so no
person, username, e-mail address or guessed identity can reach the output.

## Inputs

All three functions accept anything accepted by `git_model.coerce_source`:

* a `git_model.GitSource`;
* a plain mapping with `root`, `objects` (`dict[str, bytes]`), `refs`
  (`dict[str, str]`), `packed_refs` (`str | None`) and `packs`
  (`dict[str, bytes]`);
* a read-only filesystem path to a `.git` directory or a worktree pointing at
  one (the real `coerce_source` resolves it without writing).

Loose refs and `packed-refs` are merged before diffing/correlation: a loose ref
overrides a packed ref of the same name, and each edge records which storage it
came from. Packed-refs comments and peeled (`^`) lines are ignored, not guessed.

## `compare_git_sources(before, after, *, max_entries=1000)`

Diffs two supplied sources by stable string key and deterministic fingerprint.
The result maps `objects`, `refs` and `packs` to `added`, `removed` and
`changed` lists. Every entry is:

```json
{"key": "<object id or ref name>", "reason": "OBJECT_ADDED",
 "before": null, "after": "sha256:<digest>"}
```

Raw content is never echoed: byte payloads become `sha256:<hex>`, text becomes
`text:<hex>`, and structured values use the shared `canonical`/`stable_id`
helpers (or a sorted-JSON fallback). `before`/`after` are fingerprints, not
values.

Top-level fields:

| field | meaning |
| --- | --- |
| `summary.verdict` | `changed` when any key was added, removed or changed, else `unchanged` |
| `totals` | per-category added/removed/changed counts plus `entries_reported` |
| `issues`, `notes`, `valid` | shared `Result`-shaped surface |
| `objects`, `refs`, `packs` | the three grouped diffs |

`max_entries` caps each group (default 1000, maximum 1000). Full counts stay in
`totals`; omitted entries produce a `COMPARE_TRUNCATED` issue.

## `detect_git_changes(before, after, *, max_entries=1000)`

Returns a flat, bounded `changes` list with one verdict per key in either
snapshot:

```json
{"category": "ref", "key": "refs/heads/main",
 "before": "text:<digest>", "after": "text:<digest>",
 "verdict": "changed", "reason": "REF_CHANGED"}
```

`verdict` is one of `added`, `removed`, `changed`, `unchanged`. Changed keys are
reported before unchanged ones so an omission cap cannot hide a move. The
`verdicts` mapping gives per-category and `overall` outcomes computed from the
*full* data, before the cap; `totals` holds full counts plus
`verdicts_reported`/`verdicts_truncated`. A dropped verdict produces a
`DETECTION_TRUNCATED` issue.

This verb never infers who made a change: it compares supplied bytes and ref
targets only. Its notes state that no history was fetched and no Git command or
network request was executed.

## `correlate_git_records(source, *, max_links=2000)`

Builds direct structural edges between the records in one source. Each edge:

```json
{"from": "refs:refs/heads/main", "to": "object:<oid>",
 "kind": "ref_to_object", "field": "ref.target",
 "provenance": {"source": "refs", "key": "refs/heads/main",
                "field": "ref.target", "storage": "loose"},
 "reason": "REF_TARGET_PRESENT"}
```

Edge kinds and their provenance fields:

| kind | `field` | meaning |
| --- | --- | --- |
| `ref_to_object` | `ref.target` | a loose or packed ref points at an object id |
| `ref_to_commit` | `ref.target.commit` | that object is a commit (header-detected) |
| `commit_to_tree` | `commit.tree` | commit header `tree <oid>` |
| `commit_to_parent` | `commit.parent[n]` | commit header `parent <oid>` |
| `tag_to_object` | `tag.object` | annotated tag header `object <oid>` |
| `tree_to_entry` | `tree.entry[n]` | tree entry record (file/subtree oid) |

Tree entry names are deliberately not copied: a path may contain a person's
name, and correlation must not carry people data. Edges are direct only — no
transitive traversal, causality or identity fusion. A cyclic parent graph is
safe because nothing is followed recursively.

`max_links` caps reported edges (default 2000, maximum 2000). `totals` keeps
full counts, per-kind and per-field counts, the dangling-edge count and the
number omitted; omitted edges produce a `CORRELATION_TRUNCATED` issue.

## Reason codes

Codes are upper snake case and are exposed as `code`, `reason`, `reason_code`
and `issue` entries, with `subject`/`field` and `message`/`detail` for context,
so CLI, API and reports can filter them without parsing text.

| code | meaning |
| --- | --- |
| `OBJECT_ADDED`, `OBJECT_REMOVED`, `OBJECT_CHANGED` | object key diff verdict |
| `REF_ADDED`, `REF_REMOVED`, `REF_CHANGED` | merged ref key diff verdict |
| `PACK_ADDED`, `PACK_REMOVED`, `PACK_CHANGED` | pack key diff verdict |
| `OBJECT_UNCHANGED`, `REF_UNCHANGED`, `PACK_UNCHANGED` | no fingerprint change |
| `COMPARE_TRUNCATED`, `DETECTION_TRUNCATED`, `CORRELATION_TRUNCATED` | bounded output; totals remain complete |
| `PACKED_REF_INVALID`, `PACKED_REFS_TRUNCATED` | malformed or over-long `packed-refs` content |
| `REF_TARGET_MISSING`, `COMMIT_TREE_MISSING`, `COMMIT_PARENT_MISSING`, `TAG_TARGET_MISSING`, `TREE_ENTRY_MISSING` | dangling structural edge |
| `COMMIT_HEADER_INVALID`, `COMMIT_OID_INVALID`, `TAG_HEADER_INVALID`, `TAG_OID_INVALID`, `TREE_ENTRY_INVALID`, `TREE_ENTRY_TRUNCATED` | malformed object body |
| `OBJECT_VALUE_INVALID`, `REF_VALUE_INVALID`, `PACK_VALUE_INVALID`, `*_KEY_INVALID` | defensive checks used by the pre-integration fallback |

Codes with a missing target or malformed content set `valid` to false. Plain
add/remove/change findings are expected output and do not invalidate a result.

## Result surface

The functions return a `GitCompareResult`, a JSON-ready mapping that also
exposes the shared `Result` vocabulary: `valid`, `issues`, `notes`, `totals`,
attribute access for every payload key, `as_dict()` (a detached, deterministic
copy) and `to_result()` (a `git_model.Result` with the verb payload attached).
Consumers may therefore treat the value as a dict or as a `Result`-like object.

Limits on reported output are separate from the shared source bounds
(`MAX_OBJECTS=20000`, `MAX_BYTES=10485760`, `MAX_REFS=5000`) and are quoted in
`totals` whenever reached.

## Verification

```text
$ python3 -m unittest tests.test_git_compare -v
...
Ran 30 tests in 0.012s

OK
```

All fixtures are hand-crafted in memory (`tests/test_git_compare.py`): no
repository is created, no subprocess is started and no file outside the test
process is read or written. Tests include a malicious-looking commit body with
author/committer identities to assert that none of that data survives into the
output.
