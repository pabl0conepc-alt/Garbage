# CTI bundle validation and integrity (ETAPA 004 / T005)

`garbage_intel/cti_bundle_integrity.py` closes the **validar** and **verificar
integridade** verbs for analyst-supplied cyber-threat-intelligence bundles
(STIX 2.1, MISP and OpenCTI exports normalised by the shared bundle model). It
is pure standard library, synchronous and offline: no socket, no subprocess,
no database, no file write and no execution of caller-supplied data.

> **This is tamper evidence, not authenticity.** The SHA-256 chain detects
> later changes to the supplied records. It is **not a digital signature** (no
> key, identity or non-repudiation) and **not a trusted timestamp** (no
> external clock). A matching head does not prove who produced the data, when,
> or why, and says nothing about external truth. Every result repeats these
> limits in its `notes`.

## Shared contract

The module reuses `garbage_intel.cti_bundle_model`:

* `CtiBundle` — the bounded, in-memory view of one export;
* `coerce_bundle` — accepts a `CtiBundle`, a mapping, a JSON text/bytes payload
  or a read-only filesystem path and returns a detached copy;
* `stable_id` — the shared stable identifier, used for per-object digests and
  as bundle metadata;
* `Result` — the `valid` / `issues` / `notes` / `totals` surface with
  `as_dict()`;
* `ValidationError` / `CtiLimitError` — shared typed errors.

A contract-faithful in-memory fallback is used only while the shared module is
not yet on disk. Downstream modules can hand in raw STIX wrappers too: a
read-only local reader handles shapes the strict shared model does not accept,
and records a `BUNDLE_COERCION_FAILED` note instead of losing the data.

## API

### `validate_cti(bundle, *, schema=None, max_issues=500, source=None) -> CtiValidationResult`

Validate each record without raising on malformed *data*. `bundle` may be a
`CtiBundle`, a mapping/sequence of records, an `{"objects": [...]}` wrapper,
JSON text/bytes or a readable path. Unsupported top-level argument types raise
`TypeError`; malformed records inside a supported container become issues.

Each issue is a stable, single-line string::

    record[<index>]: reason=<CODE> detail=<clipped detail>

Codes are upper snake case and exported in `REASON_CODES`. The result adds
`reason_counts` (deterministic counts by code), `records` and `bundle_id` to
the shared four fields; `as_dict()` is JSON-ready. Input is never mutated.
`unresolved_references` is counted against every declared id in the supplied
records, so a relationship may appear before the records it references
without changing the report.

`schema` is optional. By default required fields are `id` and `type`, all
other fields are tolerated, and declared timestamp fields are parsed. An
explicit `schema` may set `required`, `allowed`, `id_fields`, `type_fields` and
`time_fields`; `allowed` enables `UNKNOWN_FIELD` reporting. `source` is a
provenance label only (a note, never a file to open).

### `seal_cti(bundle, *, algorithm="sha256") -> CtiIntegrityResult`

Return a `Result`-shaped seal. `CtiIntegrityResult` adds these fields:

| field | meaning |
| --- | --- |
| `head` | final chain digest, `sha256:<hex>` |
| `chain` | one digest per accepted record, in input order |
| `count` | number of accepted records |
| `bundle_id` | shared stable identifier of the source bundle |
| `algorithm` | always `sha256` |
| `first_mismatch` / `first_mismatch_index` | always `None` for a seal |

`totals` holds `records`, `skipped`, `truncated`, `chain_entries`,
`bytes_hashed` and `issues`. The chain covers the top-level records of the
supplied bundle. Skipped or truncated records are issues (reported once), so a
seal made from incomplete input is not `valid`. The input is never mutated.

### `cti_digest(bundle, *, algorithm="sha256") -> str`

Return just the chain head. Same records with a different dict key order yield
the same head. Unsupported argument types raise `TypeError`/`ValueError`; bad
content is surfaced by `seal_cti`, not by an exception here.

### `verify_cti_integrity(bundle, seal=None, *, declared_digest=None, declared_digests=None, declared_hashes=None, algorithm="sha256") -> CtiIntegrityResult`

Recompute the chain and compare it with a declared seal. `seal` may be the
object returned by `seal_cti`, its `as_dict()` mapping (so JSON round-trips
work), a bare digest string for head-only verification, or a label-to-digest
mapping of shared `declared_digests`. `declared_digest` overrides the declared
head; `declared_digests` / `declared_hashes` accept declarations as keywords
(the read-only API form). With no seal, the bundle's own `declared_digests`
are used.

A mismatched or malformed declaration is an *issue*, not an exception:
`valid` becomes `False` and `first_mismatch` (mirrored as
`first_mismatch_index`) points at the first divergent record. An edit, swap or
removal inside the chain is reported as `CHAIN_MISMATCH`; a missing trailing
record as `RECORD_MISSING`; an added record as `RECORD_ADDED`. An invalid
`algorithm` field is itself an issue but does not hide record tampering.

Declared per-object digests are also compared with the shared `stable_id` of
each record. Numeric labels are treated as record positions; other labels are
matched to record stable ids even when the declared and supplied record counts
differ, so an extra or missing record is reported at its own position instead
of shifting the comparison.

## Hash construction

For every canonical record `r[i]` (deterministic JSON, sorted keys, copied
from the caller), with `L` the 8-byte big-endian length of its bytes:

```
state[0]   = SHA256(b"garbage-cti-bundle-integrity-v1\x00")
chain[i]   = "sha256:" + hex(SHA256(state[i] + L(r[i]) + r[i]))
state[i+1] = SHA256(state[i] + L(r[i]) + r[i])
head       = chain[n-1]  (or the initial state for an empty bundle)
```

The domain separator prevents collisions with unrelated hashes; length
prefixing makes record boundaries unambiguous. Cyclic containers are replaced
by a `<cycle>` marker and nesting is capped, so malformed data cannot exhaust
the interpreter stack. No wall clock, random salt or secret is used.

## Reason codes

Issues are `scope[key]: reason=<CODE> detail=...` strings; `reason()` extracts
the first code and `reason_counts()` aggregates them. Codes are upper snake
case and listed in `REASON_CODES`.

### Schema

| code | meaning |
| --- | --- |
| `INPUT_TRUNCATED` / `RECORDS_TRUNCATED` | more than `MAX_RECORDS` entries; excess ignored |
| `BUNDLE_COERCION_FAILED` | shared coercion rejected the data and no records were readable |
| `RECORD_TYPE_INVALID` | entry is not a mapping or a per-record check failed |
| `MISSING_REQUIRED_FIELD` | required `id` or `type` absent |
| `FIELD_TYPE_INVALID` | field has an unsupported type |
| `INVALID_ID` | id is malformed or its STIX prefix disagrees with `type` |
| `INVALID_TIMESTAMP` | a declared timestamp is not ISO-8601 parseable |
| `DUPLICATE_ID` | an id appears more than once |
| `INVALID_SPEC_VERSION` | declared STIX `spec_version` is not 2.0 or 2.1 |
| `UNKNOWN_FIELD` | field outside an explicitly supplied `schema['allowed']` |
| `PERSONAL_FIELD` | a people/username field was supplied |
| `RELATIONSHIP_CYCLE` | declared `source_ref`/`target_ref` edges contain a cycle |
| `ISSUE_LIMIT_REACHED` | issue cap hit; only the first issues are reported |

### Integrity

| code | meaning |
| --- | --- |
| `ALGORITHM_INVALID` | declared algorithm is not `sha256` |
| `HEAD_INVALID` | declared head is missing or not `sha256:<64 hex>` |
| `HEAD_MISMATCH` | declared head differs from the recomputed head |
| `DECLARED_DIGEST_INVALID` | `declared_digest` argument is not a valid digest |
| `CHAIN_INVALID` | declared chain is not a list of valid digests |
| `CHAIN_MISMATCH` | record digest differs at the first divergent index |
| `RECORD_MISSING` / `RECORD_ADDED` | declared and recomputed record counts differ at the boundary |
| `COUNT_INVALID` / `COUNT_MISMATCH` | declared count malformed or different |
| `BUNDLE_ID_INVALID` / `BUNDLE_ID_MISMATCH` | declared bundle id malformed or different |
| `RECORD_SKIPPED` | the shared model skipped a malformed entry |

## Example

```python
from garbage_intel.cti_bundle_integrity import (
    seal_cti, verify_cti_integrity, validate_cti, cti_digest,
)

records = [
    {"type": "indicator", "id": "indicator--11111111-1111-4111-8111-111111111111",
     "created": "2026-01-01T00:00:00Z", "name": "hash-a"},
    {"type": "indicator", "id": "indicator--22222222-2222-4222-8222-222222222222",
     "created": "2026-01-02T00:00:00Z", "name": "hash-b"},
]
bundle = {"objects": records}

report = validate_cti(bundle)
seal = seal_cti(bundle)
assert report.valid and seal.valid and cti_digest(bundle) == seal.head

tampered = [dict(records[0]), dict(records[1], name="changed")]
check = verify_cti_integrity(tampered, seal.as_dict())
assert not check.valid
assert check.first_mismatch == 1
assert any("not a signature" in note for note in check.notes)
```

## Limits

* At most 20 000 records (`MAX_RECORDS`); overload of a shared `CtiBundle`
  raises the shared `CtiLimitError` (fail closed), while a raw local source is
  truncated and the excess reported.
* At most 500 issues and 16 notes; a note is appended when the issue cap is
  hit.
* No people, username, attribution or identity field is read or inferred.
* No comparison with an external truth source and no causal claim is made.

## Verification

```sh
python3 -m unittest tests.test_cti_bundle_integrity -v
```
