# ETAPA 004 (Fase B) — Debug agent D03 — CTI bundle compare & integrity

Agent: D03. Exclusive scope: `garbage_intel/cti_bundle_compare.py`,
`tests/test_cti_bundle_compare.py`, `garbage_intel/cti_bundle_integrity.py`,
`tests/test_cti_bundle_integrity.py`, `docs/CTI_BUNDLE_COMPARE.md`,
`docs/CTI_BUNDLE_INTEGRITY.md`. No `git add`/`git commit`, no full
`unittest discover`, no other file changed.

## Verdict

**Four real bugs found and fixed**, four regression tests added, and two stale
documentation statements corrected. Targeted suite: **68/68 pass**
(35 compare + 33 integrity). Cross-module sanity check
`tests.test_cti_bundle_integration`: **9/9 pass**.

## Bugs fixed

### B1 — Raw text from a malformed reference leaks into a correlation edge

- **file:line**: `garbage_intel/cti_bundle_compare.py:909-924` (`_resolve`;
  fix at `:917-922`).
- **Failing input**: a STIX relationship with
  `source_ref="ana@example.com"` (or any free text/name) and a valid
  `target_ref`.
- **Observed**: `_resolve` returned `status="missing"` for *any* non-empty
  unresolved string, so `add()`/the relationship branch emitted a dangling
  edge whose `from` was the raw string `"ana@example.com"`, with a
  `STIX_RELATIONSHIP_SOURCE_MISSING` issue. A person-related value was copied
  verbatim into the result, contradicting the module's "person-related fields
  never copied" / "no raw record values in results" contract.
- **Expected**: only a *declared identifier* that is absent from the export is
  a dangling edge (`*_MISSING`); a value that is not a STIX id or UUID is
  malformed data (`REF_INVALID`), emits no edge and is never echoed.
- **Minimal fix**: in `_resolve`, when a value has no alias, reject it as
  `invalid` unless it matches `_STIX_ID_RE` or `_UUID_RE`; resolvable values
  and valid-but-absent identifiers keep their existing behaviour.
- **Regression test**: `tests/test_cti_bundle_compare.py:469`
  `test_malformed_reference_is_rejected_and_never_copied` (`REF_INVALID`,
  zero links, no e-mail address in `as_dict()`).

### B2 — `unresolved_references` depended on record order

- **file:line**: `garbage_intel/cti_bundle_integrity.py:1094-1113`
  (`validate_cti`; fix at `:1118-1132`).
- **Failing input**: `[relationship, target_a, target_b]` where the
  relationship's `source_ref`/`target_ref` declare the two later records.
- **Observed**: `totals["unresolved_references"] == 2`; the same bundle with
  the relationship last reported `0`. Refs were checked against `known_ids`,
  a set populated incrementally during the single record pass.
- **Expected**: a declared id anywhere in the supplied records resolves a
  reference; the count must be independent of record order.
- **Minimal fix**: keep collecting `known_ids` and per-record issues in the
  existing pass, then do a second, issue-free pass over the records that
  counts string refs not present in the finished `known_ids` set.
- **Regression test**: `tests/test_cti_bundle_integrity.py:349`
  `test_unresolved_references_are_order_independent` (forward/backward zero,
  truly missing refs still two).

### B3 — Verify emitted `RECORDS_TRUNCATED`/`RECORD_SKIPPED` twice

- **file:line**: `garbage_intel/cti_bundle_integrity.py:1509-1516`
  (`verify_cti_integrity`, removed).
- **Failing input**: `MAX_RECORDS + 1` records passed to
  `verify_cti_integrity` with a declared head.
- **Observed**: issues contained two identical `reason=RECORDS_TRUNCATED`
  lines (the same for `RECORD_SKIPPED`), because `_records` already reports
  both and `verify_cti_integrity` reported them again.
- **Expected**: one issue per finding; `seal_cti` already reported once.
- **Minimal fix**: delete the duplicate emission in `verify_cti_integrity`.
- **Regression test**: `tests/test_cti_bundle_integrity.py:521`
  `test_verify_reports_truncation_once`.

### B4 — Stable-id declared digests misaligned when counts differ

- **file:line**: `garbage_intel/cti_bundle_integrity.py:1420-1441`
  (`_compare_objects`; fix at `:1429-1495`).
- **Failing input**: `declared_digests` keyed by two shared `stable_id` values
  plus one extra label whose digest is wrong (label sorts before the stable
  ids); verify the unchanged two records.
- **Observed**: `first_mismatch=1` with `RECORD_ADDED` — the extra declared
  value shifted the positional comparison and blamed a valid record. With a
  third supplied record, a mismatched value at index 0 was reported instead
  of the added record at index 2. Cause: the stable-id matching branch was
  gated on `len(declared) == len(computed)`.
- **Expected**: non-numeric labels are matched to records by stable id even
  when counts differ; an unmatched declared value is `RECORD_MISSING` and an
  undeclared supplied record is `RECORD_ADDED`, each at its own index.
- **Minimal fix**: build a label→position map and align by stable id whenever
  every record's stable id is declared; keep the numeric-position branch and
  the positional fallback; compare over `max(len(values), len(computed))`
  with `None` for a missing side.
- **Regression test**: `tests/test_cti_bundle_integrity.py:533`
  `test_object_digests_align_by_stable_id_when_counts_differ`
  (`RECORD_MISSING`, `first_mismatch == 2`).

## Checklist probes with no defect found

| Probe | Result |
| --- | --- |
| Headless seal: `{}`, `None`, `{"chain": seal.chain}`, `{"count": 3}`, `{"head": None}`, empty `declared_digests` | `valid=False`, `HEAD_INVALID`; no fail-open |
| `algorithm="md5"` + edited record | `ALGORITHM_INVALID` **and** `HEAD_MISMATCH`/`CHAIN_MISMATCH`, `first_mismatch` = edited index |
| Invalid `declared_digest` + tampered records | `DECLARED_DIGEST_INVALID` plus real mismatch; override never suppresses tamper |
| Edit at index 0/1/2, delete middle, insert middle, swap | `first_mismatch` = first divergent index; `CHAIN_MISMATCH` / `RECORD_MISSING` / `RECORD_ADDED` as documented |
| Bare head (digest string only) + tamper | `HEAD_MISMATCH`, `valid=False`, `first_mismatch=None` — no per-record chain exists, so no index can be attributed |
| Cyclic `source_ref`/`target_ref` graph | two direct edges, no traversal, no recursion; missing endpoints counted as dangling |
| Cyclic nested record (`record["self"] = record`) | shared coercion raises `CtiLimitError` (depth) — fail-closed as documented |
| Guessed identities: same value/different declared ids; added/removed declared id; nested MISP attribute uuid | only declared ids or exact content fingerprints match; no value-based or child-id guessing |
| Person endpoints / person fields / MISP nested person attribute | person records skipped, no person values in any result after B1 fix |
| `max_entries`, `max_links`, `max_issues`, `algorithm`, `schema` and seal argument matrices (bool, float, str, negative, over-ceiling, bad types) | fail closed with the documented `TypeError`/`ValueError` |
| `PYTHONHASHSEED` in {0,1,5,42,777,999} with unordered collections and forward refs | byte-identical digests, ids and JSON reports |

Investigated but **not changed**: integrity verbs hash/validate top-level
`objects` only. The cross-module contract in
`tests/test_cti_bundle_integration.py:470-497` fixes the exact validation
totals, seal count, head and bundle id for a fixture with an extra collection
record. Extending the chain to collections broke those integration assertions,
so the behaviour was left intact (collection tampering still changes
`bundle_id`, which is sealed as bundle metadata).

## Verification

Run from `/home/pablo/Documentos/Projeto Padrão/Garbage` exactly as requested:

```text
python3 -m unittest tests.test_cti_bundle_compare tests.test_cti_bundle_integrity -q
Ran 68 tests in 2.062s
OK
```

Additional sanity (not a full `discover`):
`python3 -m unittest tests.test_cti_bundle_integration -q` → 9/9 OK.
No staging or commit operations performed.
