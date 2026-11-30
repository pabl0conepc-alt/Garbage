# Git refs and annotated tags (ETAPA 002 / T003)

`garbage_intel/git_refs.py` reads Git refs from an already-coerced
`garbage_intel.git_model.GitSource`. It is standard-library-only and fully
offline: no `git` process, no socket, no path resolution outside the supplied
source and no write to the source. Ref files and packed-refs are treated as
untrusted text; malformed content becomes a reason-coded issue built with
`git_model.issue()`, never an executed instruction.

The companion tests are `tests/test_git_refs.py`
(`python3 -m unittest tests.test_git_refs -v`).

## Entry point

```python
from garbage_intel.git_refs import read_refs, refs_of

result = read_refs(source)          # source: GitSource, mapping or path
for ref in refs_of(result):         # deterministic, sorted by ref name
    print(ref.name, ref.oid, ref.provenance, ref.peeled_oid)
```

`read_refs` returns a `RefResult`, a subclass of the shared `git_model.Result`:

- `valid` is `True` only when no issue was recorded.
- `issues` is a sorted, deduplicated list of `CODE: detail` strings built with
  `git_model.issue()`; `git_model.reason()` returns the uppercase code.
- `notes` is a sorted, deduplicated list of informational `CODE: detail`
  strings. Ref records are **not** mixed into notes.
- `totals` contains the deterministic counts described below.
- `refs` holds typed `RefRecord` objects; `as_dict()` includes a `refs` list of
  dictionaries in addition to the shared `valid`/`issues`/`notes`/`totals`
  keys, so the inventory is available to JSON/API consumers.

`refs_of(result)` returns the typed records from a `RefResult` (an empty tuple
for other `Result` instances).

## Ref record

| Field | Meaning |
| --- | --- |
| `name` | `HEAD`, `refs/heads/*`, `refs/tags/*`, `refs/remotes/*` or another `refs/*`. |
| `kind` | `direct`, `symbolic` or `invalid` (malformed value). |
| `provenance` | `HEAD`, `loose` (from `refs`) or `packed` (from `packed-refs`). |
| `oid` | Object id named by the ref: the tag object for an annotated tag. |
| `target_oid` | Alias of `oid`, for callers that prefer that name. |
| `peeled_oid` | Final object an annotated tag points at, if known. |
| `resolved_oid` | `peeled_oid` when present, otherwise `oid`. |
| `symbolic_target` | First target of a `ref: ...` value. |
| `chain` | Ref names followed while resolving a symbolic ref (including the ref itself). |
| `tag_chain` | Tag object ids followed while peeling an annotated tag. |
| `peel_source` | `object` (parsed tag object) or `packed` (`^` hint only). |

Records are ordered by `name`. Ref names are validated conservatively before
they enter the inventory: control characters, spaces, `~ ^ : ? * [ \\`,
`//`, `..`, `@{`, leading dots, trailing `.lock`, trailing `/` and leading
`/` are refused with `REF_INVALID_NAME`.

## Resolution rules

1. **HEAD** is read from `refs["HEAD"]`. It may be detached (direct object id)
   or symbolic (`ref: refs/heads/main`). When absent, an informational
   `HEAD_ABSENT` note is recorded; no HEAD is invented.
2. **Loose refs** are all other entries of `refs`; values are strings (bytes
   are accepted by the low-level parser) and may include a trailing newline.
3. **packed-refs** is supplied as text on a `GitSource`. Comments (`#`), blank
   lines and `^<oid>` peeled hints are understood; CRLF is accepted. A
   name->oid mapping is also accepted by the low-level parser. A `^` line
   attaches only to the immediately preceding valid ref line; a skipped,
   malformed or invalid line clears that tracking, so a following `^` becomes
   an orphan-peel `REF_MALFORMED` issue instead of modifying an earlier ref.
   Duplicate declarations of one name are merged into one record: `HEAD` wins
   over `loose`, and `loose` wins over `packed`, with a `REF_DUPLICATE` issue.
4. **Symbolic refs** are followed through `refs` and `packed-refs` with a
   bound of `MAX_SYMBOLIC_HOPS = 8`. Repeated names produce
   `REF_SYMBOLIC_CYCLE`; a longer chain produces `REF_SYMBOLIC_DEPTH`; a
   missing or malformed target produces `REF_SYMBOLIC_UNRESOLVED`.
5. **Annotated tags** are peeled by parsing the `object <oid>` header of the
   tag object; the message and tagger lines are ignored. Loose objects may be
   given as raw object bytes or zlib-compressed on-disk bytes. Compressed
   input is inflated with `zlib.decompressobj` under the shared `MAX_BYTES`
   ceiling: the first small step reads the loose-object header so an
   oversized declared size is rejected before the body is decompressed
   (declared-size pre-check), and every later step is capped by the remaining
   budget. A bounded stream that still exceeds the ceiling produces
   `TAG_INFLATE_LIMIT` instead of allocating unbounded output; a declared
   size that merely disagrees with the stream is `TAG_MALFORMED`. A chain of
   tags is followed up to `MAX_TAG_DEPTH = 8` (exactly eight hops peel
   successfully); cycles produce `TAG_CYCLE` and a ninth or later tag produces
   `TAG_DEPTH`. A `^` hint is used when no object body is
   available; if it disagrees with the parsed tag object, `TAG_PEEL_MISMATCH`
   is noted and the parsed object wins.
6. **Object presence** is checked only when `objects` is non-empty. A ref to
   an absent object produces `REF_DANGLING`; a peeled tag target that is
   absent produces `TAG_DANGLING`. Symbolic refs defer that check to the ref
   they point at, so HEAD does not duplicate a dangling issue.

Malformed ref values are kept in the inventory as `kind="invalid"` records
with `oid=None` and reported as `REF_MALFORMED` issues.

## Reason codes

| Code | Meaning |
| --- | --- |
| `REF_INVALID_NAME` | Ref name fails the conservative name validation. |
| `REF_MALFORMED` | Empty, undecodable or non-object-id value; bad packed-refs line. |
| `REF_DUPLICATE` | One ref name declared more than once (loose + packed, etc.). |
| `REF_DANGLING` | Ref points at an object id not present in `objects`. |
| `REF_SYMBOLIC_UNRESOLVED` | Symbolic target missing or malformed. |
| `REF_SYMBOLIC_CYCLE` | Symbolic chain revisits a ref name. |
| `REF_SYMBOLIC_DEPTH` | Symbolic chain exceeds `MAX_SYMBOLIC_HOPS`. |
| `TAG_MALFORMED` | Tag object body is unreadable or has no `object` header. |
| `TAG_CYCLE` | Annotated tag chain revisits an object id. |
| `TAG_DEPTH` | Annotated tag chain exceeds `MAX_TAG_DEPTH`. |
| `TAG_DANGLING` | Peeled tag target is not present in `objects`. |
| `TAG_INFLATE_LIMIT` | Tag object inflation would exceed `MAX_BYTES` (decompression bomb). |

Informational note codes: `HEAD_ABSENT`, `OBJECTS_UNAVAILABLE`,
`TAG_PEEL_MISMATCH`.

## Totals

`totals` contains `refs`, `head`, `heads`, `tags`, `remotes`, `direct`,
`symbolic`, `HEAD`, `loose`, `packed`, `annotated_tags`, `dangling`,
`duplicates` and `issues`.

## Bounds and errors

- Ref count above `git_model.MAX_REFS` (5000) and ref text above
  `git_model.MAX_BYTES` (10485760) raise `GitLimitError` with `kind` set to
  `refs` or `bytes`. `coerce_source` enforces the shared bounds first.
- Wrong container types (`refs` not a mapping, `objects` not a mapping,
  `packed_refs` not text/mapping/None) raise `TypeError`; invalid input
  handled by `coerce_source` raises its documented `TypeError`/`ValueError`.
- The source is never mutated: tests assert equality with a `deepcopy` before
  and after `read_refs`.

## Limits / non-goals

This is a ref inventory, not a full `git fsck`. It does not verify object
hashes, read pack indices, check signatures, resolve abbreviated object ids,
or reconstruct history. Those belong to the object, inventory and validation
packages of ETAPA 002.
