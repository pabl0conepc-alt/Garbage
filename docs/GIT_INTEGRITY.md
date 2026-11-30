# Git validate and verify integrity (ETAPA 002, P06)

`garbage_intel/git_integrity.py` closes the **validar** and **verificar
integridade** verbs for an operator-supplied Git source. It is a pure,
standard-library-only reader: it hashes bytes and parses text. It never uses
`subprocess`, sockets, `eval`/`exec`, or any other execution of supplied data,
and it never writes to the source.

The source model (`GitSource`, `coerce_source`, `Result`, `stable_id`, the limit
constants and the typed errors) comes from the shared `git_model` contract.
Loose-object/pack decoding and ref resolution belong to `git_objects` and
`git_refs`; this module consumes their decoded fields. Compressed loose objects
(what a real `.git` directory stores) are inflated by the shared bounded reader
`git_objects.read_loose_object` instead of reimplementing zlib handling.
`bytes`, `bytearray` and `memoryview` payloads are accepted and copied; caller
data is never mutated.

## Meaning of a passing result

> **Tamper evidence only.** Recomputing a digest from supplied bytes can show
> that those bytes changed since a hash was declared. It is **not a signature,
> not an external trust anchor**, and it does not prove who produced the data,
> when, or why. No claim of authenticity, identity or provenance is made.

This statement is emitted in `notes` by both verbs (`INTEGRITY_NOTE`), together
with the offline/no-execution note. Callers must preserve it in any report.

## API

### `validate_git(source) -> Result`

Accepts a `GitSource`, a mapping with the shared field names (`root`, `objects`,
`refs`, `packed_refs`, `packs`), or a filesystem path passed to
`coerce_source`. An unsupported argument **type** raises `TypeError`. Malformed
**data** never raises: it is returned as issues.

The result is the shared `Result(valid, issues, notes, totals, as_dict())`.
`valid` is `True` only when no schema issue was found. Each issue is a stable,
single-line string:

```
scope[key]: reason=<code>[ detail=<clipped detail>]
```

Examples:

```
object[not-an-object-id]: reason=object_id_invalid
ref[refs/heads/main]: reason=ref_target_invalid detail=zzz
packed_refs[line 1]: reason=packed_refs_line_invalid detail=this-is-not-a-ref-line
source[objects]: reason=field_type_invalid detail=list
```

Stable reason codes are exported in `SCHEMA_REASONS` and `REASON_CODES`:

| Code | Meaning |
| --- | --- |
| `source_coercion_failed` | A supplied path could not be coerced read-only. |
| `field_missing` | Required `objects` or `refs` field absent. |
| `field_type_invalid` | A field is not the expected mapping/text type. |
| `object_count_exceeded`, `ref_count_exceeded` | More records than `MAX_OBJECTS` / `MAX_REFS`. |
| `object_id_invalid` | Object key is not a lowercase 40- or 64-hex object id. |
| `object_value_invalid` | Object value is not `bytes`. |
| `object_bytes_exceeded`, `total_bytes_exceeded` | Per-object or aggregate byte cap exceeded (`MAX_BYTES`). |
| `ref_name_invalid`, `ref_target_invalid` | Bad ref name or target (target may be `ref: <name>`). |
| `packed_refs_type_invalid`, `packed_refs_line_invalid`, `packed_refs_count_exceeded` | Malformed `packed-refs` text. |
| `pack_id_invalid`, `pack_value_invalid` | Unsafe pack key or non-bytes / oversized pack value. |

`totals` carries `objects_total`, `objects_valid`, `refs_total`, `refs_valid`,
`packs_total`, `packs_valid`, `packed_ref_lines_valid`, `invalid_records` and
`bytes_total`.

### `verify_git_integrity(source, declared_hashes=None, *, algorithm=None)`

Returns an `IntegrityResult` — a shared `Result` with one additional field,
`first_mismatch` — and the same `as_dict()` plus that field. It also stores the
mismatch under `totals["first_mismatch"]` for consumers that only read
`totals`.

What is checked, in deterministic order:

1. **Object digests.** For each object id, the *decoded* object bytes are
   hashed with SHA-1 (40-hex id) or SHA-256 (64-hex id), unless
   `algorithm="sha1"` or `"sha256"` forces one. Values that carry a zlib header
   (the normal loose-object format in a filesystem source) are inflated with
   `git_objects.read_loose_object`'s bounded inflater first; already-decoded
   bytes are hashed directly. A different result is `digest_mismatch`; a
   corrupt/truncated stream is `object_decode_failed`. A well-formed Git header
   (`<type> <size>\0`) with a wrong size is additionally reported as
   `object_size_mismatch`.
2. **Declared hashes.** `declared_hashes` maps an object id to a hex digest,
   optionally prefixed with `sha1:` or `sha256:`. A bare digest chooses its
   algorithm by length. Unknown prefix/length/characters produce
   `declared_hash_invalid`; a different computed value produces
   `declared_hash_mismatch`; a declaration without a corresponding object
   produces `declared_hash_missing`. Declared values are parsed as text only —
   never interpreted as code, paths or commands — and ASCII bytes-like values
   are accepted. Declared digests describe the decoded object bytes, not the
   compressed file.
3. **Ref targets.** Every loose ref and every `packed-refs` entry whose target
   is an object id must point to an object present in the source; otherwise
   `ref_target_missing`. Symbolic refs (`ref: <name>`) are counted but not
   required to resolve here — `git_refs` owns symbolic resolution.

`first_mismatch` is the first finding in that deterministic order:

```python
{
    "scope": "object",          # object | declared | ref | packed_ref
    "key": "<object id or ref name>",
    "reason": "digest_mismatch",
    "expected": "<declared value>",
    "actual": "<recomputed value>",
}
```

It is `None` when nothing mismatched. `valid` is `False` for any schema or
integrity issue. Invalid `algorithm` values raise `ValueError`; malformed
source or declarations are reported, not raised.

Additional integrity reason codes are in `INTEGRITY_REASONS` and
`REASON_CODES`: `digest_mismatch`, `object_size_mismatch`,
`declared_hash_invalid`, `declared_hash_mismatch`, `declared_hash_missing`,
`ref_target_missing`, `object_decode_failed`.

Extra `totals` keys: `objects_verified`, `objects_mismatched`,
`declared_total`, `declared_verified`, `declared_mismatched`, `refs_verified`,
`refs_symbolic`, `refs_missing`, `bytes_hashed`, `issues` and `first_mismatch`.
`bytes_hashed` measures the bytes actually fed to a digest (decoded object
bytes, or stored bytes when decoding failed).

## Bounds and determinism

- At most 100 issues are emitted; a `issue_limit_reached` note records
  truncation. Notes are capped at 16.
- Objects, refs and declarations are visited in sorted order (with a stable
  fallback ordering for invalid key types), so reinserting records in a
  different order does not change issues or `first_mismatch`. When two keys
  share a clipped prefix, `stable_id` of the full key is the final tie-breaker;
  shared reader reason codes break ties between findings for one record.
- Text in issues is clipped and stripped of control characters/newlines;
  ref names, keys and `packed-refs` lines have explicit length caps.
- Inputs are read only: no dict, byte string, `bytearray`, `memoryview` or
  `GitSource` is mutated; bytes-like payloads are copied to immutable `bytes`.
- No people, username, identity or profile data is produced.

## Example

```python
import hashlib
from garbage_intel.git_integrity import validate_git, verify_git_integrity

payload = b"blob 4\0test"
oid = hashlib.sha1(payload).hexdigest()
source = {"objects": {oid: payload}, "refs": {"refs/heads/main": oid}}

assert validate_git(source).valid
report = verify_git_integrity(source, {oid: "sha256:" + hashlib.sha256(payload).hexdigest()})
assert report.valid and report.first_mismatch is None
```

## Tests and integration status

```
python3 -m unittest tests.test_git_integrity -v
```

The suite uses hand-crafted object bytes, a temporary directory and an
in-memory, contract-faithful `git_model` stub **only when the real shared
module is not yet on disk**; when `git_model.py` lands, the real module is used
without changes to this test file. API/UI wiring and the end-to-end Git flow
are owned by later packages (P08–P10) and are deliberately not touched here.
