# D06 — ETAPA 004 CTI integration/negative matrix: adversarial audit and fix

Audit agent: D06 (Fase B). Exclusive edit scope: `tests/test_cti_bundle_integration.py`
only. No project file other than that test was edited; no `git add`/`git commit`
was run. This report is the only additional file written.

## Verdict

**PASS after hardening — 9/9 tests green, zero skips.** The suite genuinely
composes all ten CTI verbs and its negatives fail closed, but it contained one
silent-skip escape hatch, several weak/`assertGreaterEqual` checks, an
under-proven socket guard, and truthiness assertions that could not detect a
regression. Every defect was fixed by strengthening; nothing was weakened.
Mutation checks (in-memory mocks, no file edits) confirm each major hardened
gate now fails when its subject is broken.

## What was verified

| Check | Result | Evidence |
| --- | --- | --- |
| Ten verbs composed end-to-end | PASS | `_flow()` steps 1–13: coerce/canonical, inventory, classify, index+query+write/read, compare, detect, correlate, validate, seal/verify, explain, export, report, track. |
| Documented input shapes at the boundary | PASS | Mapping, JSON text, UTF-8 bytes and `CtiBundle` compared; key/record-order invariance checked for inventory, classify, index, compare and report; caller bundle checked against `deepcopy` after every verb. |
| Exact expected values / canaries | PASS | Full `totals` mappings, pinned bundle id / seal head / stable id / index digest, byte counts, reason-code sequences, provenance tuples, statement counts, nested link fields. |
| Negatives fail closed | PASS | Malformed JSON/records, cyclic relationship (two declared edges, no unbounded walk), oversized source (bytes and objects), unknown fields at module and HTTP boundaries, disabled `cti-exchange` module, tampered seal. |
| No network / subprocess / execution | PASS | Static scan of six CTI modules including the optional reader, dynamic-import target allowlist, and a guard with a canary for every patched entry point plus a post-condition that global patches are restored. |
| Writes confined to caller directory | PASS | Exact file set inside `workspace/`; sibling `outside/` and container root asserted empty; exact write/read byte totals. |

## Defects found and fixed (all strengthening)

1. **D06-01 — Silent skip of the whole HTTP negative (HIGH).**
   `test_api_unknown_fields_fail_closed` began with
   `if not registered: self.skipTest(...)`. Because `api.ROUTES` already carries
   all nine CTI handlers the skip was latent, but any route removal/rename would
   have deleted the HTTP negative while `unittest` still reported "OK".
   Fix: removed the skip entirely. Route presence is now a hard
   `assertEqual(registered, {f"api_cti_bundle_{name}" ...})` against the live
   route table; the module docstring was corrected to say the HTTP negative
   fails hard.

2. **D06-02 — Socket guard was not fully armed or proven (HIGH).**
   The guard patched four callables and ran canaries for only two of them; it
   did not intercept `__import__` (which `cti_bundle_reporting` legitimately uses
   for sibling modules) and never proved it restored the globals.
   Fix: the guard now patches `socket.socket`, `create_connection`,
   `getaddrinfo`, `socketpair`, `create_server`, `urllib.request.urlopen` **and**
   `builtins.__import__` with a denylist for `socket/subprocess/urllib/requests/http`.
   Every one of the seven entry points has its own `assertRaisesRegex(...,
   "forbidden")` canary before the flow runs, `assert_restored()` verifies each
   original is put back after the block, and the source scan now rejects
   dynamic imports outside `garbage_intel.cti_bundle_*` and extra tokens
   (`socketpair`, `create_server`, `HTTPConnection`). `cti_bundle_reader` was
   added to the scanned modules because inventory uses it as an optional adapter.

3. **D06-03 — Weak limit assertions (MEDIUM).**
   `assertGreaterEqual(valid_records, 3)` and `assertGreaterEqual(seal.count, 3)`
   were replaced with exact values (3 and 3) plus exact full `totals`, pinned
   seal head and `chain_entries`/`bytes_hashed`. A mutation probe exposed a
   subtler gap: the single query fixture has only one indicator, so an
   implementation ignoring `limit` still passed. Added a genuinely truncating
   query (`family="stix", limit=2` over four matches) asserting
   `matches=4, returned=2, limit=2` and the exact first two ids.

4. **D06-04 — Truthiness assertions that could not detect regressions (MEDIUM).**
   Replaced `assertTrue(changes["changes"])`, `assertTrue(correlation["links"])`,
   `assertTrue(all(link["provenance"] ...))`, `assertTrue(explanation["statements"])`,
   `assertTrue(tracked["changes"])`, `assertTrue(reported.issues)` and
   `assertTrue(any("MISMATCH" ...))` with exact counts and exact structures:
   five detect verdicts and their full totals, one correlation link with exact
   `from`/`to`/`kind`/`field`/`reason`/provenance, six explanation statements with
   their exact per-statement reason codes and field sets, seven tracking changes,
   three malformed-record issues with exact reason-code order, and tamper
   reason codes `HEAD_MISMATCH, BUNDLE_ID_MISMATCH, CHAIN_MISMATCH`.

5. **D06-05 — Bare exception checks (LOW-MEDIUM).**
   Bare `assertRaises` now use `assertRaisesRegex` naming the offending token
   (`future_api_field`, `not-a-section`, `xml`); malformed JSON and unknown
   fields assert exact messages; byte/object limit errors now assert `value` as
   well as `kind` and `limit`; tamper asserts `first_mismatch == 0`,
   `records_verified == 0` and a changed head. Five nested HTTP-boundary gates
   were added (index query, report sections, export format, track snapshots,
   integrity algorithm), each checking the exception token and the exact
   `["cti-exchange"]` module probe trace.

6. **D06-06 — Weak containment assertion and missing end-state check (LOW).**
   The write test now asserts the exact relative file list under `workspace/`
   (keeping the sibling/root emptiness checks). A final `assertEqual(data,
   original)` after verb 13 catches mutation introduced by any verb, not just
   coercion and explanation.

## Commands

All run from `/home/pablo/Documentos/Projeto Padrão/Garbage`.

1. Baseline: `python3 -m unittest tests.test_cti_bundle_integration -v` → 9
   tests, OK (the HTTP test already executed; the skip was latent).
2. Read-only behaviour probes to capture exact totals, digests, byte counts,
   reason-code order, statement/track counts and exception messages, plus live
   `api.ROUTES` registration.
3. Mutation checks with `unittest.mock` (no file edits): removing CTI routes,
   forcing `query_cti_index` to ignore `limit`, making `write_cti_index` escape
   the directory, corrupting `valid_records`, and replacing the guard's
   `blocked` callable with a no-op. Each mutation made the corresponding
   strengthened test fail (`ALL MUTATIONS CAUGHT: True`).
4. Final: `python3 -m unittest tests.test_cti_bundle_integration -q` →
   `Ran 9 tests ... OK`.
5. `python3 -m py_compile tests/test_cti_bundle_integration.py` → OK;
   skip-token grep → no `skipTest`/`skipUnless`/`skipIf`; `git diff --check` → OK.

## Recommendation

Keep the suite as a permanent CI guard. The pinned digest canaries
(`_EXPECTED_BUNDLE_ID`, `_EXPECTED_HEAD`, `_EXPECTED_INDICATOR_ID`, index digest)
are intentional: if the fixture or the shared canonical form changes, update them
deliberately in the same change rather than letting a regression pass silently.
If the CTI HTTP surface is reorganised, update `_CTI_API_HANDLERS` deliberately —
the test now fails hard instead of silently skipping.
