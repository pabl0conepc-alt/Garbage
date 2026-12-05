# ETAPA 004 (Fase B) — debug agent D01 — CTI bundle model/reader

Scope (exclusive edits): `garbage_intel/cti_bundle_model.py`,
`tests/test_cti_bundle_model.py`, `garbage_intel/cti_bundle_reader.py`,
`tests/test_cti_bundle_reader.py`, `docs/CTI_BUNDLE_MODEL.md`,
`docs/CTI_BUNDLE_READER.md`. Plus this report. No `git add`/`git commit`;
no other file touched.

## Verdict

**PASS after fixes.** Baseline suite passed (61 tests) but adversarial probes
found 11 real defects, including the two medium people-field leaks handed over
by D09 (V1/V2). All are fixed in scope with regression tests; final suite:
73 tests, OK. Determinism, bounds, path containment and input immutability
were re-probed after the fixes.

## Bugs fixed

| ID | Location | Failing input | Observed → expected | Minimal fix |
| --- | --- | --- | --- | --- |
| M1 | `cti_bundle_model.py:692-706`, `:726` | `canonical({"v": b"\x00\xff"})` vs `canonical({"v": {"__cti_bundle_model_bytes__": "00ff"}})` | Identical text and `stable_id`; expected distinct — a caller could forge a tagged value | `_escape_key()`: escape reserved tag keys and keys starting with `~` in every normalised mapping (injective) |
| M2 | `cti_bundle_model.py:756-768` | `@dataclass Node; n.next = n; canonical(n)` | `CtiLimitError depth 33 > 32`; expected `ValueError` (cycle), as for dict/list | Add/remove the dataclass `id()` in `seen` like other containers |
| M3 | `cti_bundle_model.py:428-429` | `coerce_bundle({"collections": {"abcdef": []}})` with `MAX_BYTES=4` | Passes; expected `CtiLimitError(kind="bytes")` | Charge collection-name UTF-8 bytes in `check_limits` |
| M4 | `cti_bundle_model.py:814-817` | `bundle_totals({"declared_digests": {"é": "é"}})["total_bytes"]` | `2`; expected `4` UTF-8 bytes, consistent with `check_limits` | Encode digest labels/values before summing |
| V2 | `cti_bundle_model.py:96-124`, `:295-346` | `coerce_bundle({"objects":[{"author":C,"description":{"owner":C}}]})` | Emits `author` and nested `owner`; expected no person fields at any depth, input untouched | Shared `_normalise_key_text`/`_is_person_key` + `drop_people=True` in `_plain_copy`, wired through `_copy_objects` (objects and collections) |
| V1 | `cti_bundle_reader.py:245-273`, `:404` | nested keys `" user name "`, `auth\u200bor`, `firstName`, `e-mail`, `owner` inside `extensions`/`external_references` | Leaked into emitted objects with no `PERSON_FIELD_DROPPED` note; expected withheld at every depth and noted | NFKC + whitespace/separator/zero-width removal + camelCase split + token alias match; same predicate as the model; `_person_key_names` reports nested aliases (`:420-451`) |
| R3 | `cti_bundle_reader.py:684-701` | symlink swapped in after `islink()` check (`mock.patch(islink, False)`) | `open()` followed it and read outside data; expected `SOURCE_PATH_INVALID` | `os.open(..., O_NOFOLLOW)`, `fstat()` regular-file check and fresh size check on the descriptor |
| R4 | `cti_bundle_reader.py:725-766` | mapping value with `__deepcopy__` returning `"HOOK-RAN"` | Hook executed during `_load_source`; expected no caller code executed | `_safe_copy()` uses container iteration and scalar construction only, with depth/cycle bounds |
| R5 | `cti_bundle_reader.py:822-864` | `reader._estimated_bytes({"s": set(range(100000))})` | `41`; expected size reflecting the set | Include `set`/`frozenset` in `_is_container`, `_depth` and `_estimated_bytes` |
| R6 | `cti_bundle_reader.py:1399`, `:1412-1414` | `data={"aaa":{"edges":[…]},"zzz":{"entity_type":"Malware",…}}` | Only `aaa` node emitted; expected both entities | Compare node count before/after each container instead of against the global list |
| R7 | `cti_bundle_reader.py:579`, `:597-603` | `confidence: float("inf")`, text field with `NaN` | `BUNDLE_COERCION_FAILED` / text `"inf"`; expected `FIELD_TYPE_INVALID` | Reject non-finite floats in `number` and `text` field kinds |

Exclusions kept deliberately (verified by tests): STIX/OpenCTI object
references `created_by_ref`, `x_opencti_created_by_ref` and CTI observables
`user-account`, `email-addr`, `email-message` are not person fields.

### Model path/symlink controls re-checked (no change needed)

`coerce_bundle` directory tree: `_walk_json_files` skips symlinks with
`follow_symlinks=False`, `_assert_within` uses `realpath` + `commonpath`,
`_read_file` uses `O_RDONLY|O_NOFOLLOW` and verifies `st_size` vs bytes read;
`..`, absolute targets and escaping symlinks yield `PATH_ESCAPE`. Hash-seed
determinism: sets are sorted by canonical JSON, reader keys/nodes/provenance
are sorted — unchanged and re-probed.

## Commands

```sh
python3 -m unittest tests.test_cti_bundle_model tests.test_cti_bundle_reader -q
```

Exact output (final run):

```
----------------------------------------------------------------------
Ran 73 tests in 0.792s

OK
```

Baseline before fixes (same command): `Ran 61 tests in 0.717s — OK`.

No full discovery run, no `git add`, no `git commit`.
