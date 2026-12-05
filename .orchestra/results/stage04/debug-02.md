# D02 — ETAPA 004 (Fase B): adversarial audit and fix of CTI inventory/classify/index

Audit agent: D02. Exclusive edit scope honoured: only
`garbage_intel/cti_bundle_inventory.py`, `tests/test_cti_bundle_inventory.py`
and `docs/CTI_BUNDLE_INVENTORY.md` were changed. No `git add`/`git commit`.
No other project file was touched.

## Verdict

**11 real defects found and fixed; 53/53 targeted tests green, zero skips.**
Baseline was 43/43 green, so every regression below was latent and had to be
provoked with adversarial inputs. The audit covered all seven requested
vectors: declared-id vs content dedup, person-field filtering (including
nested/aliased keys and provenance keys), sidecar path containment, query
filters/limits, hash-seed determinism, duplicate/conflicting ids and
oversized bounds. All fixes are minimal, deterministic and privacy-first;
nothing was weakened.

## Method

Each candidate was first reproduced with a throwaway `python3 -` probe against
the unmodified module (declared id equal to a content digest, aliases such as
`e-mail`, nested `username` inside `extensions`, cross-field `field`/`value`
query, symlink sidecar path, mixed-type canonicalisation), then fixed in scope
and pinned with a regression test in a new `AdversarialAuditTests` class.

## Defects found and fixed

### D02-01 — Person-field aliases bypassed the filter (HIGH, privacy)

* Original `garbage_intel/cti_bundle_inventory.py:503-505`,
  `_is_person_key()` normalised `-` to `_` and compared raw markers.
* Failing input: keys `e-mail`, `e_mail`, `user_name`, `user-name`,
  `firstName`, `lastName`, `birth_date`, `contact_info`, `surname`.
* Observed: `_is_person_key("e-mail")` → `False` (`e_mail` matches neither
  `email` nor `e-mail`); the alias keys were allowlisted and their values were
  emitted. Expected: all person aliases filtered.
* Fix (`:517-540`): compare a compact alphanumeric form **and** individual
  separator-split tokens against compacted markers and `_PERSON_KEYS`; added
  `contact_info`, `surname`, `given_name`, `login` markers. Verified no field
  in `_FIELD_ALLOWLIST` is now falsely filtered.
* Test: `test_person_key_aliases_are_filtered`,
  `test_aliased_person_values_are_never_emitted`.

### D02-02 — Nested person fields leaked through allowed containers (HIGH, privacy)

* Original `:886`, `_project_record()` called `_jsonable(value)` for each
  allowlisted field; `_jsonable` copied nested mappings verbatim.
* Failing input: `{"type":"indicator","id":"indicator--1","extensions":
  {"username":"alice","e-mail":"a@private.test"},"external_references":
  [{"identity":{"full_name":"Bob"}}]}`.
* Observed: inventory, classification and index `as_dict()` all contained
  `alice`, `a@private.test`, `Bob` and the person key names, contradicting the
  module contract ("only non-person fields are read and emitted"). Expected:
  person keys stripped at every depth, non-person siblings (`note`,
  `source_name`) preserved.
* Fix (`:110-140`): `_jsonable` gained `drop_person_keys`, propagated through
  mappings, lists and sets; `_project_record` (`:924`), `classify_one`
  (`:1263`) and `_index_entry` (`:1323`) use it. Applied also to direct
  classification of raw records.
* Test: `test_nested_person_fields_are_never_emitted` (all three verbs, plus
  canary checks that `keep-me` and `declared.system:sys` survive).

### D02-03 — Person keys in declared per-field provenance leaked (MEDIUM, privacy)

* Original `_declared_field_provenance()` emitted `declared.<key>:<value>`
  labels for every non-person-value inner key.
* Failing input: `provenance={"description":{"email":"p@private.test",
  "system":"sys"}}` together with a `description` field.
* Observed: label `declared.email:p@private.test` emitted; expected only
  `declared.system:sys`.
* Fix (`:895`): skip inner keys satisfying `_is_person_key`.
* Test: covered by `test_nested_person_fields_are_never_emitted`.

### D02-04 — `field`/`value` query filters were independent (HIGH, correctness)

* Original `_query_matches()` (`:1498-1508`) checked that the entry had *some*
  named field and that *some* field had the value.
* Failing input: index with `A={name:"AAA", pattern:"[x]"}` and
  `B={value:"AAA"}`; query `field="pattern", value="AAA"`.
* Observed: `A` matched (because `B` supplied the value) → 1 hit. Expected: 0
  hits; `field="name", value="AAA"` → `A`; `value="AAA"` alone → both.
* Fix (`:1558-1574`): when both filters are present, compare `value` only
  against the cells of the named field(s); OR-list semantics preserved.
* Test: `test_field_and_value_filters_are_coupled`.

### D02-05 — Sidecar symlink rejection was dead code (MEDIUM, containment/robustness)

* Original `_safe_path()` (`:1516-1527`) called `realpath` first, then
  `target.is_symlink()` — always false for a resolved path.
* Failing input: `link.json -> out.json` inside the supplied directory;
  `read_cti_index(link, dir)` and `write_cti_index(index, link, dir)`.
* Observed: both silently succeeded; expected `ValidationError` with
  `INVALID_FILE_TYPE` (the check exists and is documented).
* Fix (`:1584-1601`): check the *supplied* path for symlinks after the
  realpath/commonpath containment check (so escaping symlinks still yield
  `PATH_ESCAPE`), reject `path == directory`, and reject non-regular read
  targets (`:1633`). Write serialisation also canonicalises (D02-08).
* Test: `test_symlink_and_directory_targets_are_rejected`.

### D02-06 — Declared id equal to a content digest collapsed two entries (HIGH, integrity)

* Original `inventory_cti()` (`:979-1046`) keyed groups by declared id or
  content digest, but used the raw declared value as `object_id`.
* Failing input: `plain={"type":"domain-name","value":"z.test"}` and
  `dict(plain, id=<content_digest of plain>)`.
* Observed: two catalog entries shared one `object_id`; `by_id` had 1 key
  (silent loss) and `query_cti_index(object_id=...)` returned 2 hits. Expected:
  two distinct ids, complete `by_id`, one hit per id, deterministic tie-break.
* Fix (`:1027-1052`): track used ids and, on collision, append a suffix derived
  from a hash of the *group key* (never input position); emit
  `OBJECT_ID_COLLISION` and expose it in `REASON_CODES`.
* Test: `test_declared_id_colliding_with_content_digest_is_disambiguated`.

### D02-07 — Declared id that sanitises to empty produced an empty `object_id` (MEDIUM)

* Original `_project_record()` (`:912-913`) used `_safe_text(declared_id)`
  directly; `_safe_text` deletes NUL characters.
* Failing input: `{"type":"domain-name","value":"x","id":"\x00\x00"}`.
* Observed: `object_id=""` while the dedup key fell back to content — id and
  identity disagreed and multiple such objects collided. Expected: treat as
  undeclared and use the digest.
* Fix (`:949-953`): `safe_declared_id or digest` / `safe_declared_id or None`.
* Test: `test_sanitized_empty_declared_id_uses_content_digest`.

### D02-08 — Sidecar bytes depended on `PYTHONHASHSEED` for crafted documents (LOW, determinism)

* Original `write_cti_index()` (`:1534`) used `json.dumps(document, ...,
  default=str)`, so a `set` value was written as hash-ordered `str(set)`.
* Failing input: a validated document whose object carries `{"alpha","beta","gamma"}`.
* Observed: file bytes/digests vary across seeds; expected canonical bytes.
* Fix (`:1609`): serialise `_jsonable(document)` (sets → sorted lists).
* Test: `test_nested_sets_are_canonical_across_hash_seeds` (3 seeds, nested
  `set`/`frozenset`) plus the pre-existing hash-seed probe.

### D02-09 — Derived reports bypassed `MAX_OBJECTS` (MEDIUM, bounds)

* Original derived branch of `inventory_cti()` (`:943-967`) accepted any
  catalogue length; only `index_cti()` checked `MAX_OBJECTS`.
* Failing input: `{"schema":"cti-inventory/v1","catalog":[{...} * 20001]}`.
* Observed: inventory/classification happily built >20000 entries. Expected:
  `CtiLimitError`, as for raw bundles.
* Fix (`:987`): bound derived entries before building indexes.
* Test: `test_oversized_derived_catalog_raises`.

### D02-10 — Emitted issue codes missing from `REASON_CODES` (LOW, contract)

* `PATH_ESCAPE`, `INVALID_FILE_TYPE`, `UNREADABLE_FILE`, `INVALID_JSON`,
  `INVALID_SOURCE`, `NOT_OBJECT`, `UNKNOWN_FIELD` were emitted but absent from
  the documented vocabulary; docs claimed all emitted codes were declared.
* Fix (`:376-386`): declared all seven. Test:
  `test_every_emitted_issue_code_is_declared` scans the module source for
  `issue("CODE"` literals and asserts the set is a subset of `REASON_CODES`.

### D02-11 — Documentation drift (LOW)

* `docs/CTI_BUNDLE_INVENTORY.md` updated: test count, recursive/aliased person
  filtering, collision handling, coupled `field`/`value`, symlink/directory
  rejection, canonical writes, derived `MAX_OBJECTS`, and the complete code
  vocabulary.

## Verified non-bugs (probed, no change needed)

* `..` path escape and external symlinks: already rejected by
  realpath + `commonpath` (`PATH_ESCAPE`).
* Query `limit`: bool/non-int/out-of-range rejected; truncation note and
  `totals["matches"]` count before slicing are correct.
* Duplicate declared id with differing content: `DUPLICATE_OBJECT_ID` +
  `ID_CONFLICT` already correct; identical content under two ids:
  `CONTENT_DUPLICATE_IDS`.
* Canonicalisation of plain input, including sets, was already hash-seed
  stable; the gap was only in hand-crafted document *serialisation* (D02-08).
* Oversized JSON source/bytes and index document limits already raise
  `CtiLimitError`.

## Verification

```
$ python3 -m unittest tests.test_cti_bundle_inventory -q
Ran 53 tests in 1.155s
OK
```

No full `discover` run was performed (as instructed). Other agents' files in
the working tree were left untouched.
