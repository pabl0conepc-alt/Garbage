# CTI compare, detect changes and correlate (ETAPA 004 / T004)

`garbage_intel/cti_bundle_compare.py` closes three read-only verbs over
analyst-supplied CTI exports: **comparar** (`compare_cti_bundles`), **detectar
alterações** (`detect_cti_changes`) and **correlacionar**
(`correlate_cti_records`).

The module is pure standard library, synchronous and offline. It never opens a
socket, calls a TAXII/API endpoint, starts an external tool or executes bytes
from an input. Inputs are copied by `cti_bundle_model.coerce_bundle`, so caller
data is never mutated. Oversized sources fail closed with `CtiLimitError`;
invalid argument types fail closed with `TypeError`/`ValueError`; malformed
*content* is described by issues with stable reason codes.

Identity is never guessed. Two records are the "same" across snapshots only
when they declare the same identifier (a STIX id, a MISP uuid or an OpenCTI
`standard_id`/`id`) or, when no identifier is declared, when their *exact*
content fingerprint from the shared `stable_id` matches. There is no fuzzy
matching, no "same observable value, therefore same entity" inference and no
person-based correlation.

## Inputs

All three functions accept anything accepted by
`cti_bundle_model.coerce_bundle`:

* a `cti_bundle_model.CtiBundle`;
* a plain mapping with `source`, `objects` (`list[dict]`), `collections`
  (`dict[str, list[dict]]`) and `declared_digests` (`dict[str, str]`);
* JSON text or bytes carrying such a mapping;
* a read-only filesystem path to such a JSON file.

When a clearly marked raw export is supplied (a STIX 2.1 bundle, a MISP event
response or an OpenCTI GraphQL response), the module opportunistically uses the
corresponding reader from `cti_bundle_reader` (`read_stix_bundle`,
`read_misp_export`, `read_opencti_export`) so that the reader's per-field
provenance is preserved. Reader results are `CtiBundle` subclasses with extra
`provenance`/`issues`/`totals` fields; the module strips those extras before
coercion so a reader result can be passed straight into any verb. Readers are
optional at import time; a reader failure becomes a `READER_FAILED` issue and
coercion falls back to the shared model.

Records inside a bundle are classified by their own fields: a STIX id or
`type`, a MISP `Event` wrapper, or an OpenCTI `standard_id`/`entity_type`.
Correlation follows only fields that *declare* an edge.

## Stable identity

`_identity(record)` returns a stable key:

| source | key | `identity` |
| --- | --- | --- |
| declared STIX id (`<type>--<uuid>`) | `stix:<id>` | `declared` |
| declared MISP uuid | `misp:<uuid>` | `declared` |
| declared OpenCTI uuid / `standard_id` | `opencti:<id>` or `stix:<standard_id>` | `declared` |
| no declared identifier | `content:<stable_id(record)>` | `content` |

When several candidates exist, keys are sorted and the first is used, so key
order never changes the result. A duplicate key *inside the same scope*
produces an `OBJECT_DUPLICATE_ID` issue and the first record wins. A reader may
place the same entity in both `objects` and a typed collection; that is one
identity in two scopes, not a duplicate. A `content:` key is an exact
fingerprint, **not** a guessed identity.

## `compare_cti_bundles(before, after, *, max_entries=1000)`

Diffs two supplied exports by stable key. Top-level `objects` and each named
collection are diffed independently, so a report collection is not confused
with a bundle object. Every entry is:

```json
{"key": "stix:indicator--1111...", "id": "indicator--1111...",
 "identity": "declared", "reason": "OBJECT_CHANGED",
 "before": "<fingerprint>", "after": "<fingerprint>",
 "provenance": {"source": "objects", "scope": "objects", "key": "...",
                "identity": "declared"}}
```

`before`/`after` are fingerprints, never raw record content. Top-level fields:

| field | meaning |
| --- | --- |
| `objects` | `added` / `removed` / `changed` lists for top-level objects |
| `collections` | the same three groups for each collection name |
| `summary.verdict` | `changed` when any key was added, removed or changed, else `unchanged` |
| `totals` | per-group added/removed/changed counts plus `entries_reported` |
| `issues`, `notes`, `valid` | shared `Result`-shaped surface |

`max_entries` caps each group (default 1000, maximum 1000). Full counts stay in
`totals`; omitted entries produce a `COMPARE_TRUNCATED` issue.

## `detect_cti_changes(before, after, *, max_entries=1000)`

Returns a flat, bounded `changes` list with one verdict per stable key in
either export:

```json
{"category": "object", "key": "stix:malware--2222...",
 "id": "malware--2222...", "identity": "declared",
 "before": "<fingerprint>", "after": null,
 "verdict": "removed", "reason": "OBJECT_REMOVED",
 "provenance": {...}}
```

`verdict` is one of `added`, `removed`, `changed`, `unchanged` and `reason` is
the matching `OBJECT_*` or `COLLECTION_*` code. Changed keys are reported before
unchanged ones so a large unchanged export cannot hide a move. The `verdicts`
mapping gives `objects`, `collections` and `overall` outcomes computed from the
*full* data before the cap; `totals` holds full verdict counts plus
`verdicts_reported`/`verdicts_truncated`. A dropped verdict produces a
`DETECTION_TRUNCATED` issue.

A removed record is never paired with an added record by similar content: two
different declared ids remain `removed` + `added`, and `totals.changed` stays
zero. This is the "no guessed identities" rule.

## `correlate_cti_records(source, *, max_links=2000)`

Builds direct, provenance-carrying edges between the records in one export.
Each edge:

```json
{"from": "stix:indicator--1111...", "to": "stix:malware--2222...",
 "kind": "stix_relationship", "field": "relationship.source_ref->target_ref",
 "relationship_type": "indicates",
 "provenance": {"source": "objects", "scope": "objects",
                "key": "stix:relationship--3333...", "field": "...",
                "format": "stix", "identity": "declared"},
 "reason": "STIX_RELATIONSHIP_PRESENT"}
```

Edge kinds and their source fields:

| kind | field | meaning |
| --- | --- | --- |
| `stix_relationship` | `relationship.source_ref->target_ref` | declared STIX relationship, with `relationship_type` |
| `stix_ref` | `object_refs[n]`, `sighting_of_ref[n]`, `observed_data_refs[n]`, `where_sighted_refs[n]` | other declared STIX references |
| `misp_event_attribute` | `Event.Attribute[n].uuid` | MISP event to a declared attribute |
| `misp_event_object` | `Event.Object[n].uuid` | MISP event to a declared object |
| `misp_related_event` | `Event.RelatedEvent[n].uuid` | MISP event to a declared related event |
| `misp_object_reference` | `referenced_uuid[n]` | MISP object reference by declared uuid |
| `misp_event_attribute` / `misp_event_object` | `event_uuid` | reader-flattened MISP child to its declared event |
| `opencti_link` | `from`, `to`, `fromId`, `toId`, `source_ref`, `target_ref`, `objects[n]`, `x_opencti_stix_ids[n]` | declared OpenCTI link |

Every edge records `field` and a `provenance` mapping with the source scope,
record key, field, CTI format and identity scheme it came from. When the input
came from a reader, `provenance.reader_fields` also carries the reader's
per-field JSON paths (for example `$.objects[2].source_ref`). An endpoint that
*declares an identifier* but is not present in the supplied export still yields
an edge carrying that raw declared identifier, but with a `*_MISSING` reason and
a matching issue; the edge is counted in `totals.dangling` and makes `valid`
false. A value in a reference field that is not a declared identifier (a name,
an e-mail address or other free text) is `REF_INVALID` instead: no edge is
emitted and its raw text is never copied into the result.

### Never people

Correlation is between CTI objects only. Records typed `person`, `username`,
`profile`, `user`, `individual`, `identity` or `actor` are never endpoints and
never emit links, and any edge whose endpoint resolves to such a record is
dropped (`person_links_skipped`). Person-related fields (`created_by_ref`,
`author`, `email`, `username`, `creator`, `owner`, and similar) are never read
into an edge, and raw record values (names, addresses, patterns) are never
copied into a result. Edges are direct only: no traversal, identity fusion or
causal claim is made, so a cyclic relationship graph is safe.

`max_links` caps reported edges (default 2000, maximum 2000). `totals` keeps
full counts, per-kind and per-field counts, dangling and person-skip counts and
the number omitted; omitted edges produce a `CORRELATION_TRUNCATED` issue.

## Reason codes

Codes are upper snake case and are exposed as `code`, `reason`, `reason_code`
and `issue` entries, with `subject`/`field` and `message`/`detail` for context,
so CLI, API and reports can filter them without parsing text.

| code | meaning |
| --- | --- |
| `OBJECT_ADDED`, `OBJECT_REMOVED`, `OBJECT_CHANGED` | top-level object diff verdict |
| `COLLECTION_ADDED`, `COLLECTION_REMOVED`, `COLLECTION_CHANGED` | collection record diff verdict |
| `OBJECT_UNCHANGED`, `COLLECTION_UNCHANGED` | no fingerprint change |
| `COMPARE_TRUNCATED`, `DETECTION_TRUNCATED`, `CORRELATION_TRUNCATED` | bounded output; totals remain complete |
| `OBJECT_DUPLICATE_ID`, `OBJECT_INVALID`, `REF_INVALID`, `READER_FAILED` | malformed supplied content |
| `STIX_RELATIONSHIP_PRESENT`, `STIX_REF_PRESENT`, `MISP_EVENT_ATTRIBUTE_PRESENT`, `MISP_EVENT_OBJECT_PRESENT`, `MISP_RELATED_EVENT_PRESENT`, `OPENCTI_LINK_PRESENT` | declared edge found |
| `STIX_RELATIONSHIP_SOURCE_MISSING`, `STIX_RELATIONSHIP_TARGET_MISSING`, `STIX_REF_MISSING`, `MISP_EVENT_ATTRIBUTE_MISSING`, `MISP_EVENT_OBJECT_MISSING`, `MISP_RELATED_EVENT_MISSING`, `OPENCTI_LINK_MISSING` | dangling declared edge |

Codes with a missing target or malformed content set `valid` to false. Plain
add/remove/change findings are expected output and do not invalidate a result.

## Result surface

The functions return a `CtiCompareResult`, a JSON-ready mapping that also
exposes the shared `Result` vocabulary: `valid`, `issues`, `notes`, `totals`,
attribute access for every payload key, `as_dict()` (a detached, deterministic
copy) and `to_result()` (a shared `Result` with the verb payload attached).
Consumers may therefore treat the value as a dict or as a `Result`-like object.

Limits on reported output are separate from the shared source bounds
(`MAX_OBJECTS=20000`, `MAX_BYTES=10485760`, `MAX_NESTING=32`) and are quoted in
`totals` whenever reached.

## Verification

```text
$ python3 -m unittest tests.test_cti_bundle_compare -v
...
Ran 35 tests in 0.0xxs

OK
```

All fixtures are hand-crafted in memory (`tests/test_cti_bundle_compare.py`):
no repository, database, socket, subprocess or file outside the test process is
involved. Tests include identity objects with names and e-mail addresses and
assert that none of that data survives into any output. Reader integration
tests use the in-memory readers from T002 and are skipped if that module is not
available.
